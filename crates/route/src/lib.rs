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

use std::collections::{HashMap, HashSet};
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
    /// Leave out the rules that need the ASN database.
    pub ignore_asn: bool,
    /// Load the ASN database even if no rule needs it.
    pub preload_asn: bool,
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
            ignore_asn: false,
            preload_asn: false,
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
    pub origin: Origin,
}

/// Where a connection came from. Unknown values match no rule.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    /// Port of the inbound.
    pub port: Option<u16>,
    /// Network interface on which the connection arrived.
    pub interface: Option<String>,
    pub dscp: Option<u8>,
    pub mark: Option<u32>,
    /// Group of the local process.
    pub gid: Option<u32>,
    /// Application protocol that the sniffer found.
    pub protocol: Option<&'static str>,
}

/// What has to be known about the local socket of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnerLookup {
    /// The name and the path of the process.
    pub process: bool,
    pub uid: bool,
    pub gid: bool,
    /// The mark that the application set on the socket.
    pub mark: bool,
}

impl OwnerLookup {
    pub fn any(self) -> bool {
        self.process || self.uid || self.gid || self.mark
    }
}

enum Rule {
    Static(Predicate),
    Script(mlua::Function),
    /// Rules of another file, checked if the condition matches.
    Sub(Predicate, Arc<[Entry]>),
}

type Entry = (Rule, Arc<RuleInfo>);

pub struct RuleInfo {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub qos: Option<calibox_qos::RuleTag>,
}

pub struct Router {
    lookup: OwnerLookup,
    ingress: bool,
    protocol: bool,
    ignored: Vec<String>,
    /// Only kept in memory here. The rules have their own reference.
    _asn: Option<Arc<geo::Database>>,
    rules: Vec<Entry>,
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
        let mut compiler = Compiler {
            parser: &mut parser,
            data_dir,
            scripts: None,
            files: HashMap::new(),
            open: Vec::new(),
        };
        let compiled = compiler.rules(rules)?;
        let scripts = compiler.scripts;
        let asn = if perf.preload_asn {
            Some(parser.asn_database()?)
        } else {
            None
        };
        let mut has_lua = false;
        let mut mask = cache::CacheKeyMask::default();
        visit(&compiled, &mut |(rule, _)| match rule {
            Rule::Static(predicate) | Rule::Sub(predicate, _) => mask.include_predicate(predicate),
            Rule::Script(_) => has_lua = true,
        });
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
            ignored: parser.ignored,
            _asn: asn,
            ingress: parser.ingress || has_lua,
            protocol: parser.protocol || has_lua,
            cache,
        })
    }

    pub fn owner_lookup(&self) -> OwnerLookup {
        self.lookup
    }

    /// The rules left out because of [`RoutePerf::ignore_asn`], also those of files.
    pub fn ignored(&self) -> &[String] {
        &self.ignored
    }

    /// Whether the rules use the interface, the DSCP or the mark of [`Origin`].
    pub fn uses_ingress(&self) -> bool {
        self.ingress
    }

    /// Whether the rules use the protocol of [`Origin`].
    pub fn uses_protocol(&self) -> bool {
        self.protocol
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

    /// The top-level rules. The target of a `SUB-RULE` is its file.
    pub fn rules(&self) -> impl Iterator<Item = &RuleInfo> {
        self.rules.iter().map(|(_, info)| info.as_ref())
    }

    /// Whether any rule asks for a weighted share of the bandwidth.
    pub fn has_qos_weight(&self) -> bool {
        let mut found = false;
        visit(&self.rules, &mut |(_, info)| {
            found |= info.qos.as_ref().is_some_and(|tag| tag.qos.weight.is_some());
        });
        found
    }

    pub fn has_lua(&self) -> bool {
        self.scripts.is_some()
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
        let mut walk = Walk::new(self);
        loop {
            match walk.next(&flow)? {
                Step::Matched(target, info, cacheable) => {
                    if cacheable
                        && !flow.resolved
                        && let (Some(cache), Some(key), Some(now)) = (&self.cache, cache_key, now)
                    {
                        cache.insert(key, &target, Arc::clone(info), now);
                    }
                    return Ok(Some((target, info.clone())));
                }
                Step::Resolve => {
                    flow.resolved = true;
                    if let Some(host) = flow.domain {
                        flow.ip = resolve(host).map(|ip| ip.to_canonical());
                    }
                }
                Step::End => return Ok(None),
            }
        }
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
        let mut walk = Walk::new(self);
        loop {
            match walk.next(&flow)? {
                Step::Matched(target, info, cacheable) => {
                    if cacheable
                        && !flow.resolved
                        && let (Some(cache), Some(key), Some(now)) = (&self.cache, cache_key, now)
                    {
                        cache.insert(key, &target, Arc::clone(info), now);
                    }
                    return Ok(Some((target, info.clone())));
                }
                Step::Resolve => {
                    flow.resolved = true;
                    if let Some(host) = flow.domain {
                        flow.ip = resolve(host).await.map(|ip| ip.to_canonical());
                    }
                }
                Step::End => return Ok(None),
            }
        }
    }

    /// Distinct targets in declaration order, including unreachable rules.
    pub fn targets(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        visit(&self.rules, &mut |(rule, info)| {
            if !matches!(rule, Rule::Sub(..)) && seen.insert(info.target.clone()) {
                targets.push(info.target.clone());
            }
        });
        targets
    }
}

/// All rules, including those of `SUB-RULE` files.
fn visit(rules: &[Entry], f: &mut impl FnMut(&Entry)) {
    for entry in rules {
        f(entry);
        if let Rule::Sub(_, rules) = &entry.0 {
            visit(rules, f);
        }
    }
}

enum Step<'a> {
    /// The target, its rule, and whether equal connections have the same result.
    Matched(String, &'a Arc<RuleInfo>, bool),
    /// Look up the domain, then continue.
    Resolve,
    End,
}

/// Goes through the rules in order, into and out of `SUB-RULE` files.
struct Walk<'a> {
    router: &'a Router,
    /// The rest of each file that is being checked.
    files: Vec<&'a [Entry]>,
}

impl<'a> Walk<'a> {
    fn new(router: &'a Router) -> Self {
        Self {
            router,
            files: vec![&router.rules],
        }
    }

    fn next(&mut self, flow: &Flow<'_>) -> Result<Step<'a>> {
        while let Some(rest) = self.files.last_mut() {
            let Some(((rule, info), tail)) = rest.split_first() else {
                self.files.pop();
                continue;
            };
            if let Rule::Static(predicate) | Rule::Sub(predicate, _) = rule {
                match predicate.eval(flow, true) {
                    MatchOutcome::Matched => {}
                    MatchOutcome::NotMatched => {
                        *rest = tail;
                        continue;
                    }
                    // The same rule is checked again afterwards.
                    MatchOutcome::NeedResolve => return Ok(Step::Resolve),
                }
            }
            *rest = tail;
            match rule {
                Rule::Static(_) => return Ok(Step::Matched(info.target.clone(), info, true)),
                Rule::Sub(_, rules) => self.files.push(rules),
                Rule::Script(function) => {
                    let scripts = self.router.scripts.as_ref().context("missing Lua runtime")?;
                    if let Some(name) = scripts.select(function, flow, &info.target)? {
                        return Ok(Step::Matched(name, info, false));
                    }
                }
            }
        }
        Ok(Step::End)
    }
}

struct Compiler<'p, 'd> {
    parser: &'p mut parser::Parser<'d>,
    data_dir: &'d Path,
    scripts: Option<lua::Scripts>,
    files: HashMap<PathBuf, Arc<[Entry]>>,
    /// The `SUB-RULE` files being read, to find loops.
    open: Vec<PathBuf>,
}

impl Compiler<'_, '_> {
    fn rules(&mut self, lines: &[String]) -> Result<Vec<Entry>> {
        let mut compiled = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let entry = self
                .rule(line)
                .with_context(|| format!("rule {}", index + 1))?;
            compiled.extend(entry);
        }
        Ok(compiled)
    }

    fn rule(&mut self, line: &str) -> Result<Option<Entry>> {
        if store::parse_slot_directive(line)?.is_some() {
            anyhow::ensure!(self.open.is_empty(), "SLOT is not supported in a SUB-RULE file");
            return Ok(None);
        }
        let (kind, rest) = line
            .split_once(',')
            .context("missing rule payload or target")?;
        let kind = kind.trim().to_ascii_uppercase();
        let (rule, payload, target, qos) = match kind.as_str() {
            "LUA" => {
                let (spec, qos) = parser::split_qos(rest.trim())?;
                if self.scripts.is_none() {
                    self.scripts = Some(lua::Scripts::new()?);
                }
                let (function, target) = self.scripts.as_mut().unwrap().load(
                    self.data_dir,
                    spec.trim(),
                    &mut self.parser.lookup,
                )?;
                let payload = spec.rsplit_once(',').context("missing Lua target")?.0.trim();
                (Rule::Script(function), payload, target, qos)
            }
            "SUB-RULE" => {
                let fields = parser::fields(&kind, rest.trim(), true)?;
                anyhow::ensure!(
                    fields.qos.is_none(),
                    "set the QoS parameters on the rules in the SUB-RULE file"
                );
                let mut condition = self.parser.condition(fields.value)?;
                if self.parser.take_ignored(line) {
                    return Ok(None);
                }
                if fields.no_resolve {
                    condition = Predicate::NoResolve(Box::new(condition));
                }
                let rules = self.file(fields.target).context("SUB-RULE file")?;
                (Rule::Sub(condition, rules), fields.value, fields.target.to_owned(), None)
            }
            _ => {
                let (predicate, target) = self.parser.rule(line)?;
                if self.parser.take_ignored(line) {
                    return Ok(None);
                }
                let fields = parser::fields(&kind, rest.trim(), true)?;
                (Rule::Static(predicate), fields.value, target, fields.qos)
            }
        };
        let info = RuleInfo {
            qos: qos.map(|qos| calibox_qos::RuleTag::new(qos, &kind, payload, &target)),
            payload: payload.into(),
            kind,
            target,
        };
        Ok(Some((rule, Arc::new(info))))
    }

    fn file(&mut self, name: &str) -> Result<Arc<[Entry]>> {
        let (path, lines) = ruleset::sub_rules(self.data_dir, name)?;
        if let Some(rules) = self.files.get(&path) {
            return Ok(rules.clone());
        }
        anyhow::ensure!(!self.open.contains(&path), "the file refers to itself");
        anyhow::ensure!(self.open.len() < 16, "SUB-RULE files nested too deeply");
        self.open.push(path.clone());
        let rules: Arc<[Entry]> = self.rules(&lines)?.into();
        self.open.pop();
        self.files.insert(path, rules.clone());
        Ok(rules)
    }
}
