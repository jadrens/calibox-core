#![doc = include_str!("../README.md")]

mod app;
mod cache;
mod dns;
mod domain_set;
mod geo;
mod ip_set;
mod lua;
mod parser;
mod pipeline;
mod predicate;
mod ruleset;
pub mod store;
#[cfg(test)]
mod tests;

pub use dns::{dns_matcher, dns_router};
pub use geo::{GeoFileKind, Load, MissingGeoFile, validate_geo_file};
pub use pipeline::{Evaluation, Owner, Step};
pub use store::{
    BOTTOM_SLOT, CreateRouteRule, DEFAULT_SLOT, DynamicRouteRule, InactiveRouteRule,
    RouteRulesView, RouteStore, UpdateRouteRule, extract_slots, is_valid_slot_name,
    merge_route_rules, orphaned_slot_rules, parse_slot_directive,
};

pub(crate) use domain_set::{DomainSet, DomainSetBuilder};
pub(crate) use ip_set::{DIR24_8_MIN_RANGES, IpSet, canonicalize_ipnet};
#[cfg(test)]
pub(crate) use ip_set::{Dir24_8, HUGE_PAGE_BYTES, HugeBitset};
pub(crate) use pipeline::Block;
pub(crate) use predicate::{Flow, MatchOutcome, Pattern, Predicate};

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use calibox_sniffer::{Protocol, ProtocolSet};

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

/// When the data of a rule is loaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoadTime {
    /// With the rules.
    #[default]
    Always,
    /// When a connection reaches the rule, see [`Step::Load`]. Missing files and groups are still
    /// errors at the start.
    OnDemand,
    /// Never. The rules that need it are left out.
    Off,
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
    pub load_asndata: LoadTime,
    pub load_geoip: LoadTime,
    pub load_geosite: LoadTime,
    /// Keep only the addresses of the countries in the rules, not the whole MMDB, and no DIR24-8.
    pub geoip_low_mem: bool,
    /// Keep a hash instead of each name.
    pub geosite_low_mem: bool,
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
            load_asndata: LoadTime::default(),
            load_geoip: LoadTime::default(),
            load_geosite: LoadTime::default(),
            geoip_low_mem: false,
            geosite_low_mem: false,
        }
    }
}

/// Metadata supplied by the caller. The router performs no DNS or process lookup, see [`Step`].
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
    /// The name in `X-Calibox-Mark` of a request to an HTTP proxy.
    pub label: Option<String>,
    /// Group of the local process.
    pub gid: Option<u32>,
    /// Application protocol, if it is known before the rules are checked. See [`Step::Detect`].
    pub protocol: Option<Protocol>,
}

/// What has to be known about the local socket of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OwnerLookup {
    /// The name and the path of the process.
    pub process: bool,
    pub uid: bool,
    pub gid: bool,
    /// The mark that the application set on the socket.
    pub mark: bool,
}

impl OwnerLookup {
    pub const ALL: Self = Self {
        process: true,
        uid: true,
        gid: true,
        mark: true,
    };

    pub fn without(self, other: Self) -> Self {
        Self {
            process: self.process && !other.process,
            uid: self.uid && !other.uid,
            gid: self.gid && !other.gid,
            mark: self.mark && !other.mark,
        }
    }

    pub fn any(self) -> bool {
        self.process || self.uid || self.gid || self.mark
    }
}

impl std::ops::BitOr for OwnerLookup {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self {
            process: self.process || other.process,
            uid: self.uid || other.uid,
            gid: self.gid || other.gid,
            mark: self.mark || other.mark,
        }
    }
}

impl std::ops::BitAnd for OwnerLookup {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        Self {
            process: self.process && other.process,
            uid: self.uid && other.uid,
            gid: self.gid && other.gid,
            mark: self.mark && other.mark,
        }
    }
}

enum Rule {
    Static(Predicate),
    Script(mlua::Function),
    /// Rules of another file, checked if the condition matches.
    Sub(Predicate, Arc<Block>),
}

type Entry = (Rule, Arc<RuleInfo>);

pub struct RuleInfo {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub qos: Option<calibox_qos::RuleTag>,
}

/// A rule that is left out because its data is not loaded ([`LoadTime::Off`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignored {
    pub rule: String,
    /// The setting, such as `load-geoip`.
    pub setting: &'static str,
}

pub struct Router {
    lookup: OwnerLookup,
    ingress: bool,
    protocols: ProtocolSet,
    ignored: Vec<Ignored>,
    rules: Block,
    scripts: Option<lua::Scripts>,
    asn: Option<Arc<geo::Lazy<geo::Database>>>,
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
        let mut has_lua = false;
        let mut mask = cache::CacheKeyMask::default();
        visit(&compiled, &mut |(rule, _)| match rule {
            Rule::Static(predicate) | Rule::Sub(predicate, _) => mask.include_predicate(predicate),
            Rule::Script(_) => has_lua = true,
        });
        let cache = (!mask.src_port && perf.route_cache_max > 0).then(|| {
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
            rules: Block::new(compiled),
            lookup: parser.lookup,
            ignored: parser.ignored,
            asn: parser.geo.loaded_asn(data_dir),
            ingress: parser.ingress || has_lua,
            protocols: if has_lua {
                ProtocolSet::ALL
            } else {
                parser.protocols
            },
            cache,
        })
    }

    pub fn owner_lookup(&self) -> OwnerLookup {
        self.lookup
    }

    /// The number and the name of the autonomous system of `ip`, if the database is loaded.
    pub fn autonomous_system(&self, ip: IpAddr) -> Option<(u32, Option<String>)> {
        geo::autonomous_system(self.asn.as_ref()?.get()?, ip)
    }

    /// Also those of files.
    pub fn ignored(&self) -> &[Ignored] {
        &self.ignored
    }

    /// Whether the rules use the interface, the DSCP or the mark of [`Origin`].
    pub fn uses_ingress(&self) -> bool {
        self.ingress
    }

    /// The protocols that the rules ask for. A script can ask for every one.
    pub fn protocols(&self) -> ProtocolSet {
        self.protocols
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
        self.rules.entries.iter().map(|(_, info)| info.as_ref())
    }

    /// Whether any rule asks for a weighted share of the bandwidth.
    pub fn has_qos_weight(&self) -> bool {
        let mut found = false;
        visit(&self.rules.entries, &mut |(_, info)| {
            found |= info
                .qos
                .as_ref()
                .is_some_and(|tag| tag.qos.weight.is_some());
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
            .is_some_and(|cache| cache.maintain(cache::coarse_now(), idle_timeout))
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
        let owner = Owner {
            name: name.map(str::to_owned),
            path: ctx.process.clone(),
            uid,
            gid: ctx.origin.gid,
            mark: ctx.origin.mark,
        };
        let mut evaluation = self.evaluate(ctx, owner, OwnerLookup::ALL);
        loop {
            match evaluation.step()? {
                Step::Matched(target, info) => return Ok(Some((target, info))),
                Step::Resolve => {
                    let ip = evaluation.domain().and_then(&mut resolve);
                    evaluation.set_ip(ip);
                }
                Step::Detect => evaluation.set_detected(None, None),
                Step::Load(load) => load.run()?,
                Step::Owner(_) => anyhow::bail!("the owner is known"),
                Step::End => return Ok(None),
            }
        }
    }

    /// The targets of rules that only match one network, with that network.
    pub fn network_targets(&self) -> Vec<(&str, &RuleInfo)> {
        let mut targets = Vec::new();
        collect_network_targets(&self.rules.entries, &mut targets);
        targets
    }

    /// Distinct targets in declaration order, including unreachable rules.
    pub fn targets(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        visit(&self.rules.entries, &mut |(rule, info)| {
            if !matches!(rule, Rule::Sub(..)) && seen.insert(info.target.clone()) {
                targets.push(info.target.clone());
            }
        });
        targets
    }
}

fn collect_network_targets<'a>(rules: &'a [Entry], targets: &mut Vec<(&'a str, &'a RuleInfo)>) {
    for (rule, info) in rules {
        match rule {
            Rule::Static(condition) => {
                targets.extend(condition.network().map(|network| (network, &**info)));
            }
            Rule::Sub(_, rules) => collect_network_targets(&rules.entries, targets),
            Rule::Script(_) => {}
        }
    }
}

/// All rules, including those of `SUB-RULE` files.
fn visit(rules: &[Entry], f: &mut impl FnMut(&Entry)) {
    for entry in rules {
        f(entry);
        if let Rule::Sub(_, rules) = &entry.0 {
            visit(&rules.entries, f);
        }
    }
}

struct Compiler<'p, 'd> {
    parser: &'p mut parser::Parser<'d>,
    data_dir: &'d Path,
    scripts: Option<lua::Scripts>,
    files: HashMap<PathBuf, Arc<Block>>,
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
            anyhow::ensure!(
                self.open.is_empty(),
                "SLOT is not supported in a SUB-RULE file"
            );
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
                let payload = spec
                    .rsplit_once(',')
                    .context("missing Lua target")?
                    .0
                    .trim();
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
                (
                    Rule::Sub(condition, rules),
                    fields.value,
                    fields.target.to_owned(),
                    None,
                )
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

    fn file(&mut self, name: &str) -> Result<Arc<Block>> {
        let (path, lines) = ruleset::sub_rules(self.data_dir, name)?;
        if let Some(rules) = self.files.get(&path) {
            return Ok(rules.clone());
        }
        anyhow::ensure!(!self.open.contains(&path), "the file refers to itself");
        anyhow::ensure!(self.open.len() < 16, "SUB-RULE files nested too deeply");
        self.open.push(path.clone());
        let rules = Arc::new(Block::new(self.rules(&lines)?));
        self.open.pop();
        self.files.insert(path, rules.clone());
        Ok(rules)
    }
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;

    pub fn fuzz_rule(text: &str) {
        let mut parser = parser::Parser::new(Path::new("/nonexistent"), RoutePerf::default());
        for line in text.lines().take(32) {
            let _ = parse_slot_directive(line);
            let _ = parser.rule(line);
            let _ = parser.condition(line);
            let _ = parser.set_entry(line);
        }
    }
}
