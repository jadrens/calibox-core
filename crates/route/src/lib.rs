#![doc = include_str!("../README.md")]

mod cache;
mod dns;
mod domain_set;
mod geo;
mod ip_set;
mod lua;
mod parser;
mod predicate;
mod ruleset;
pub mod store;
#[cfg(test)]
mod tests;

pub use dns::{dns_matcher, dns_router};
pub use geo::{GeoFileKind, validate_geo_file};
pub use store::{
    BOTTOM_SLOT, CreateRouteRule, DEFAULT_SLOT, DynamicRouteRule, InactiveRouteRule,
    RouteRulesView, RouteStore, UpdateRouteRule, extract_slots, is_valid_slot_name,
    merge_route_rules, orphaned_slot_rules, parse_slot_directive,
};

pub(crate) use domain_set::{DomainSet, DomainSetBuilder};
#[cfg(test)]
pub(crate) use ip_set::{Dir24_8, HUGE_PAGE_BYTES, HugeBitset};
pub(crate) use ip_set::{DIR24_8_MIN_RANGES, IpSet, canonicalize_ipnet};
pub(crate) use predicate::{Flow, MatchOutcome, Pattern, Predicate, prepare_flow};

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};

/// IPv4 lookup algorithm for `IpSet` matchers, resolved once at construction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpMatcher {
    #[default]
    BinarySearch,
    Dir24_8,
}

/// Multi-pattern domain matching algorithm for `DomainSet`, resolved once at construction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DomainMatcher {
    Compact,
    #[default]
    Fast,
}

/// Startup-resolved routing performance options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoutePerf {
    pub ip_matcher: IpMatcher,
    pub domain_matcher: DomainMatcher,
    pub dir24_8_min_ranges: usize,
    pub huge_pages: bool,
    pub route_cache_min: usize,
    pub route_cache_max: usize,
    pub route_cache_ttl: Duration,
    pub dynamic_scaling: bool,
}

impl Default for RoutePerf {
    fn default() -> Self {
        Self {
            ip_matcher: IpMatcher::default(),
            domain_matcher: DomainMatcher::default(),
            dir24_8_min_ranges: DIR24_8_MIN_RANGES,
            huge_pages: false,
            route_cache_min: 0,
            route_cache_max: 0,
            route_cache_ttl: Duration::from_secs(300),
            dynamic_scaling: false,
        }
    }
}

/// Metadata supplied by the caller. The router performs no DNS or process lookup.
#[derive(Debug, Clone)]
pub struct Context {
    pub host: String,
    pub ip: Option<IpAddr>,
    pub source: SocketAddr,
    pub port: u16,
    pub inbound: String,
    pub user: Option<String>,
    pub user_id: Option<String>,
    pub network: String,
    pub process: Option<PathBuf>,
}

/// Highest level of local socket metadata needed by the compiled rules.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OwnerLookup {
    #[default]
    None,
    Uid,
    Process,
}

enum Rule {
    Static(Predicate),
    Script(mlua::Function),
}

pub struct RuleInfo {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub qos: Option<calibox_qos::RuleTag>,
}

pub struct Router {
    lookup: OwnerLookup,
    rules: Vec<(Rule, Arc<RuleInfo>)>,
    scripts: Option<lua::Scripts>,
    #[cfg(test)]
    pub(crate) cache: Option<cache::AdaptiveRouteCache>,
    #[cfg(not(test))]
    cache: Option<cache::AdaptiveRouteCache>,
}

impl Router {
    /// Compile all rules and read the referenced files once using default performance settings.
    pub fn new(rules: &[String], data_dir: &Path) -> Result<Self> {
        Self::new_with_perf(rules, data_dir, RoutePerf::default())
    }

    /// Compile all rules and read the referenced files once with explicit performance settings.
    pub fn new_with_perf(rules: &[String], data_dir: &Path, perf: RoutePerf) -> Result<Self> {
        // Validate any SLOT,<name> directives (syntax + no duplicates).
        let _ = store::extract_slots(rules)?;
        let mut parser = parser::Parser::new(data_dir, perf);
        let mut compiled = Vec::new();
        let mut scripts = None;
        for (index, line) in rules.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if store::parse_slot_directive(line)
                .with_context(|| format!("rule {}", index + 1))?
                .is_some()
            {
                continue;
            }
            let mut lua_qos = None;
            let compiled_rule = if let Some((kind, spec)) = line.split_once(',')
                && kind.trim().eq_ignore_ascii_case("LUA")
            {
                if scripts.is_none() {
                    scripts = Some(lua::Scripts::new()?);
                }
                let (spec, qos) = parser::split_qos(spec.trim())
                    .with_context(|| format!("rule {}", index + 1))?;
                lua_qos = qos;
                scripts
                    .as_mut()
                    .unwrap()
                    .load(data_dir, spec.trim(), &mut parser.lookup)
                    .map(|(function, target)| (Rule::Script(function), target))
            } else {
                parser
                    .rule(line)
                    .map(|(predicate, target)| (Rule::Static(predicate), target))
            };
            let (rule, target) = compiled_rule.with_context(|| format!("rule {}", index + 1))?;
            let (kind, rest) = line.split_once(',').context("missing rule type")?;
            let kind = kind.trim().to_ascii_uppercase();
            let (payload, qos) = if kind == "LUA" {
                let payload = parser::split_qos(rest)?
                    .0
                    .rsplit_once(',')
                    .context("missing Lua target")?
                    .0
                    .trim();
                (payload, lua_qos)
            } else {
                let fields = parser::fields(&kind, rest.trim(), true)?;
                (fields.value, fields.qos)
            };
            let qos = qos.map(|qos| calibox_qos::RuleTag::new(qos, &kind, payload, &target));
            compiled.push((
                rule,
                Arc::new(RuleInfo {
                    kind,
                    payload: payload.into(),
                    target,
                    qos,
                }),
            ));
        }
        let mut has_lua = false;
        let mut mask = cache::CacheKeyMask::default();
        for (rule, _) in &compiled {
            match rule {
                Rule::Static(predicate) => mask.include_predicate(predicate),
                Rule::Script(_) => has_lua = true,
            }
        }
        let cache = (!has_lua && !mask.src_port && perf.route_cache_max > 0).then(|| {
            cache::AdaptiveRouteCache::new(
                perf.route_cache_min,
                perf.route_cache_max,
                perf.route_cache_ttl,
                perf.dynamic_scaling,
                mask,
            )
        });
        Ok(Self {
            scripts,
            rules: compiled,
            lookup: parser.lookup,
            cache,
        })
    }

    pub fn owner_lookup(&self) -> OwnerLookup {
        self.lookup
    }

    /// Return the target of the first matching rule, if any.
    pub fn select(&self, ctx: &Context) -> Option<String> {
        let name = ctx
            .process
            .as_ref()
            .and_then(|path| path.file_name()?.to_str());
        self.select_with_owner(ctx, name, None)
    }

    /// An Android process name can differ from the basename of its executable.
    pub fn select_with_owner(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
    ) -> Option<String> {
        self.try_select(ctx, name, uid).unwrap_or_else(|error| {
            tracing::warn!(%error, "route evaluation failed, falling back to REJECT");
            Some("REJECT".into())
        })
    }

    pub fn try_select(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
    ) -> Result<Option<String>> {
        Ok(self.matched(ctx, name, uid)?.map(|(target, _)| target))
    }

    pub fn rules(&self) -> impl Iterator<Item = &RuleInfo> {
        self.rules.iter().map(|(_, info)| info.as_ref())
    }

    /// Whether any rule asks for a weighted share of the bandwidth.
    pub fn has_qos_weight(&self) -> bool {
        self.rules()
            .any(|info| info.qos.as_ref().is_some_and(|tag| tag.qos.weight.is_some()))
    }

    pub fn has_lua(&self) -> bool {
        self.rules.iter().any(|(rule, _)| matches!(rule, Rule::Script(_)))
    }

    /// Lua can override the declared target. Evaluate exactly once for routing and reporting.
    pub fn matched(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
    ) -> Result<Option<(String, Arc<RuleInfo>)>> {
        self.matched_with_resolver(ctx, name, uid, |_| None)
    }

    /// Run cache expiration, idle eviction, and dynamic capacity shrinking.
    /// Returns `true` only when the backing container capacity actually shrank.
    pub fn maintain_cache(&self, idle_timeout: Duration) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.maintain(Instant::now(), idle_timeout))
    }

    /// Return `(entries, current_cap, hits, misses)` for the route decision cache.
    pub fn cache_metrics(&self) -> (usize, usize, u64, u64) {
        self.cache
            .as_ref()
            .map_or((0, 0, 0, 0), cache::AdaptiveRouteCache::metrics)
    }

    /// Evaluate routing rules, invoking `resolve` on-demand (at most once per flow)
    /// when a destination IP-based rule without `no-resolve` is reached.
    pub fn matched_with_resolver<F>(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
        mut resolve: F,
    ) -> Result<Option<(String, Arc<RuleInfo>)>>
    where
        F: FnMut(&str) -> Option<IpAddr>,
    {
        let (domain, ip) = prepare_flow(ctx);
        let cache_key = self
            .cache
            .as_ref()
            .map(|cache| cache.build_key(ctx, domain.as_deref(), ip, name, uid));
        let now = cache_key.as_ref().map(|_| Instant::now());
        if let (Some(cache), Some(key), Some(now)) = (&self.cache, &cache_key, now)
            && let Some(hit) = cache.get(key, now)
        {
            return Ok(Some(hit));
        }
        let mut flow = Flow {
            ctx,
            name,
            uid,
            domain: domain.as_deref(),
            ip,
            resolved: false,
        };
        for (rule, info) in &self.rules {
            match rule {
                Rule::Static(predicate) => match predicate.eval(&flow, true) {
                    MatchOutcome::Matched => {
                        if !flow.resolved
                            && let (Some(cache), Some(key), Some(now)) =
                                (&self.cache, cache_key, now)
                        {
                            cache.insert(key, &info.target, Arc::clone(info), now);
                        }
                        return Ok(Some((info.target.clone(), info.clone())));
                    }
                    MatchOutcome::NotMatched => {}
                    MatchOutcome::NeedResolve => {
                        flow.resolved = true;
                        if let Some(host) = flow.domain {
                            flow.ip = resolve(host).map(|ip| ip.to_canonical());
                        }
                        if matches!(predicate.eval(&flow, true), MatchOutcome::Matched) {
                            return Ok(Some((info.target.clone(), info.clone())));
                        }
                    }
                },
                Rule::Script(function) => {
                    let scripts = self.scripts.as_ref().context("missing Lua runtime")?;
                    if let Some(name) = scripts.select(function, &flow, &info.target)? {
                        return Ok(Some((name, info.clone())));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Async variant of `matched_with_resolver` for on-demand DNS resolution without blocking.
    pub async fn matched_async<F, Fut>(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
        mut resolve: F,
    ) -> Result<Option<(String, Arc<RuleInfo>)>>
    where
        F: FnMut(&str) -> Fut,
        Fut: std::future::Future<Output = Option<IpAddr>>,
    {
        let (domain, ip) = prepare_flow(ctx);
        let cache_key = self
            .cache
            .as_ref()
            .map(|cache| cache.build_key(ctx, domain.as_deref(), ip, name, uid));
        let now = cache_key.as_ref().map(|_| Instant::now());
        if let (Some(cache), Some(key), Some(now)) = (&self.cache, &cache_key, now)
            && let Some(hit) = cache.get(key, now)
        {
            return Ok(Some(hit));
        }
        let mut flow = Flow {
            ctx,
            name,
            uid,
            domain: domain.as_deref(),
            ip,
            resolved: false,
        };
        for (rule, info) in &self.rules {
            match rule {
                Rule::Static(predicate) => match predicate.eval(&flow, true) {
                    MatchOutcome::Matched => {
                        if !flow.resolved
                            && let (Some(cache), Some(key), Some(now)) =
                                (&self.cache, cache_key, now)
                        {
                            cache.insert(key, &info.target, Arc::clone(info), now);
                        }
                        return Ok(Some((info.target.clone(), info.clone())));
                    }
                    MatchOutcome::NotMatched => {}
                    MatchOutcome::NeedResolve => {
                        flow.resolved = true;
                        if let Some(host) = flow.domain {
                            flow.ip = resolve(host).await.map(|ip| ip.to_canonical());
                        }
                        if matches!(predicate.eval(&flow, true), MatchOutcome::Matched) {
                            return Ok(Some((info.target.clone(), info.clone())));
                        }
                    }
                },
                Rule::Script(function) => {
                    let scripts = self.scripts.as_ref().context("missing Lua runtime")?;
                    if let Some(name) = scripts.select(function, &flow, &info.target)? {
                        return Ok(Some((name, info.clone())));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Distinct targets in declaration order, including unreachable rules.
    pub fn targets(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.rules()
            .filter(|info| seen.insert(&info.target))
            .map(|info| info.target.clone())
            .collect()
    }
}
