#![doc = include_str!("../README.md")]

mod cache;
mod geo;
mod lua;
mod parser;
mod ruleset;
pub mod store;

pub use geo::{GeoFileKind, validate_geo_file};
pub use store::{
    BOTTOM_SLOT, CreateRouteRule, DEFAULT_SLOT, DynamicRouteRule, InactiveRouteRule,
    RouteRulesView, RouteStore, UpdateRouteRule, extract_slots, is_valid_slot_name,
    merge_route_rules, orphaned_slot_rules, parse_slot_directive,
};

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{Context as _, Result};
use ipnet::IpNet;
use regex::{Regex, RegexSet};

use geo::GeoIp;
use ruleset::RuleSet;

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
}

pub struct Router {
    lookup: OwnerLookup,
    rules: Vec<(Rule, Arc<RuleInfo>)>,
    scripts: Option<lua::Scripts>,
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
            let compiled_rule = if let Some((kind, spec)) = line.split_once(',')
                && kind.trim().eq_ignore_ascii_case("LUA")
            {
                if scripts.is_none() {
                    scripts = Some(lua::Scripts::new()?);
                }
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
            let payload = if kind == "LUA" {
                rest.rsplit_once(',')
                    .context("missing Lua target")?
                    .0
                    .trim()
            } else {
                parser::fields(&kind, rest.trim(), true)?.0
            };
            compiled.push((
                rule,
                Arc::new(RuleInfo {
                    kind,
                    payload: payload.into(),
                    target,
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

fn prepare_flow(ctx: &Context) -> (Option<Cow<'_, str>>, Option<IpAddr>) {
    let literal = ctx.host.parse::<IpAddr>().ok();
    let trimmed = ctx.host.trim_end_matches('.');
    let domain = (literal.is_none() && !trimmed.is_empty()).then(|| {
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        }
    });
    let ip = ctx.ip.or(literal).map(|ip| ip.to_canonical());
    (domain, ip)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchOutcome {
    Matched,
    NotMatched,
    NeedResolve,
}

impl MatchOutcome {
    fn from_bool(matched: bool) -> Self {
        if matched {
            Self::Matched
        } else {
            Self::NotMatched
        }
    }
}

struct Flow<'a> {
    name: Option<&'a str>,
    uid: Option<u32>,
    ctx: &'a Context,
    domain: Option<&'a str>,
    ip: Option<IpAddr>,
    resolved: bool,
}

enum Predicate {
    Match,
    Domain(String),
    Suffix(String),
    Keyword(String),
    DomainRegex(Regex),
    GeoSite(Arc<DomainSet>, bool),
    Cidr {
        net: IpNet,
        source: bool,
        no_resolve: bool,
    },
    GeoIp {
        matcher: GeoIp,
        source: bool,
        no_resolve: bool,
    },
    Port {
        ranges: Vec<RangeInclusive<u16>>,
        source: bool,
    },
    Inbound(Vec<String>),
    InboundUser(Vec<String>),
    InboundUserId(Vec<String>),
    Uid(Vec<RangeInclusive<u32>>),
    Network(String),
    Process {
        path: bool,
        pattern: Pattern,
    },
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
    NoResolve(Box<Self>),
    Set {
        set: Arc<RuleSet>,
        no_resolve: bool,
    },
}

enum Pattern {
    Exact(String),
    Regex(Regex),
}

impl Predicate {
    fn eval(&self, flow: &Flow<'_>, allow_resolve: bool) -> MatchOutcome {
        let ctx = flow.ctx;
        match self {
            Self::Match => MatchOutcome::Matched,
            Self::Domain(name) => MatchOutcome::from_bool(flow.domain == Some(name)),
            Self::Suffix(suffix) => MatchOutcome::from_bool(flow.domain.is_some_and(|d| {
                d.strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
            })),
            Self::Keyword(keyword) => {
                MatchOutcome::from_bool(flow.domain.is_some_and(|d| d.contains(keyword)))
            }
            Self::DomainRegex(regex) => {
                MatchOutcome::from_bool(flow.domain.is_some_and(|d| regex.is_match(d)))
            }
            Self::GeoSite(set, invert) => {
                MatchOutcome::from_bool(flow.domain.is_some_and(|d| set.contains(d) != *invert))
            }
            Self::Cidr {
                net,
                source,
                no_resolve,
            } => {
                if let Some(ip) = flow.address(*source) {
                    MatchOutcome::from_bool(net.contains(&ip))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::NeedResolve
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::GeoIp {
                matcher,
                source,
                no_resolve,
            } => {
                if let Some(ip) = flow.address(*source) {
                    MatchOutcome::from_bool(matcher.contains(ip))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::NeedResolve
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::Port { ranges, source } => {
                let port = if *source { ctx.source.port() } else { ctx.port };
                MatchOutcome::from_bool(ranges.iter().any(|range| range.contains(&port)))
            }
            Self::Inbound(names) => MatchOutcome::from_bool(names.contains(&ctx.inbound)),
            Self::InboundUser(users) => MatchOutcome::from_bool(
                ctx.user.as_ref().is_some_and(|user| users.contains(user)),
            ),
            Self::InboundUserId(ids) => MatchOutcome::from_bool(
                ctx.user_id.as_ref().is_some_and(|id| ids.contains(id)),
            ),
            Self::Network(network) => {
                MatchOutcome::from_bool(ctx.network.eq_ignore_ascii_case(network))
            }
            Self::Uid(ranges) => MatchOutcome::from_bool(
                flow.uid
                    .is_some_and(|uid| ranges.iter().any(|r| r.contains(&uid))),
            ),
            Self::Process { path, pattern } => {
                let value = if *path {
                    ctx.process.as_deref().and_then(Path::to_str)
                } else {
                    flow.name
                };
                MatchOutcome::from_bool(value.is_some_and(|s| match pattern {
                    Pattern::Exact(name) => s.eq_ignore_ascii_case(name),
                    Pattern::Regex(regex) => regex.is_match(s),
                }))
            }
            Self::All(rules) => {
                let mut need_resolve = false;
                for rule in rules {
                    match rule.eval(flow, allow_resolve) {
                        MatchOutcome::Matched => {}
                        MatchOutcome::NotMatched => return MatchOutcome::NotMatched,
                        MatchOutcome::NeedResolve => need_resolve = true,
                    }
                }
                if need_resolve {
                    MatchOutcome::NeedResolve
                } else {
                    MatchOutcome::Matched
                }
            }
            Self::Any(rules) => {
                let mut need_resolve = false;
                for rule in rules {
                    match rule.eval(flow, allow_resolve) {
                        MatchOutcome::Matched => return MatchOutcome::Matched,
                        MatchOutcome::NotMatched => {}
                        MatchOutcome::NeedResolve => need_resolve = true,
                    }
                }
                if need_resolve {
                    MatchOutcome::NeedResolve
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::Not(rule) => match rule.eval(flow, allow_resolve) {
                MatchOutcome::Matched => MatchOutcome::NotMatched,
                MatchOutcome::NotMatched => MatchOutcome::Matched,
                MatchOutcome::NeedResolve => MatchOutcome::NeedResolve,
            },
            Self::NoResolve(rule) => rule.eval(flow, false),
            Self::Set { set, no_resolve } => set.eval(flow, allow_resolve && !*no_resolve),
        }
    }
}

impl Flow<'_> {
    fn can_resolve(&self) -> bool {
        self.ip.is_none() && !self.resolved && self.domain.is_some()
    }

    fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.ctx.source.ip().to_canonical())
        } else {
            self.ip.map(|ip| ip.to_canonical())
        }
    }
}

#[derive(Default)]
pub(crate) struct DomainSetBuilder {
    pub(crate) full: HashSet<String>,
    pub(crate) suffix: HashSet<String>,
    pub(crate) strict_suffix: HashSet<String>,
    pub(crate) keywords: Vec<String>,
    pub(crate) regex_patterns: Vec<String>,
}

fn shrink_str_set(set: HashSet<String>) -> HashSet<Box<str>> {
    let mut out: HashSet<Box<str>> = set.into_iter().map(String::into_boxed_str).collect();
    out.shrink_to_fit();
    out
}

impl DomainSetBuilder {
    pub(crate) fn build(self, mode: DomainMatcher) -> Result<DomainSet> {
        match mode {
            DomainMatcher::Compact => {
                let mut regexes = self
                    .regex_patterns
                    .iter()
                    .map(|p| Regex::new(p))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                regexes.shrink_to_fit();
                let keywords: Box<[Box<str>]> = self
                    .keywords
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect();
                Ok(DomainSet {
                    full: shrink_str_set(self.full),
                    suffix: shrink_str_set(self.suffix),
                    strict_suffix: shrink_str_set(self.strict_suffix),
                    keywords,
                    regexes,
                    ac: None,
                    regex_set: None,
                    domain_lookup: lookup_domain_compact,
                })
            }
            DomainMatcher::Fast => {
                let ac = if self.keywords.is_empty() {
                    None
                } else {
                    Some(
                        AhoCorasick::builder()
                            .match_kind(MatchKind::Standard)
                            .build(&self.keywords)?,
                    )
                };
                let (regex_set, mut regexes, domain_lookup) = if self.regex_patterns.is_empty() {
                    (None, Vec::new(), lookup_domain_fast as DomainLookupFn)
                } else {
                    match RegexSet::new(&self.regex_patterns) {
                        Ok(set) => (Some(set), Vec::new(), lookup_domain_fast as DomainLookupFn),
                        Err(regex::Error::CompiledTooBig(_)) => {
                            let compiled = self
                                .regex_patterns
                                .iter()
                                .map(|p| Regex::new(p))
                                .collect::<std::result::Result<Vec<_>, _>>()?;
                            (
                                None,
                                compiled,
                                lookup_domain_fast_fallback_regex as DomainLookupFn,
                            )
                        }
                        Err(err) => return Err(err.into()),
                    }
                };
                regexes.shrink_to_fit();
                Ok(DomainSet {
                    full: shrink_str_set(self.full),
                    suffix: shrink_str_set(self.suffix),
                    strict_suffix: shrink_str_set(self.strict_suffix),
                    keywords: Box::default(),
                    regexes,
                    ac,
                    regex_set,
                    domain_lookup,
                })
            }
        }
    }
}

type DomainLookupFn = fn(&DomainSet, &str) -> bool;

struct DomainSet {
    full: HashSet<Box<str>>,
    suffix: HashSet<Box<str>>,
    strict_suffix: HashSet<Box<str>>,
    keywords: Box<[Box<str>]>,
    regexes: Vec<Regex>,
    ac: Option<AhoCorasick>,
    regex_set: Option<RegexSet>,
    domain_lookup: fn(&DomainSet, &str) -> bool,
}

impl DomainSet {
    #[inline]
    fn contains(&self, domain: &str) -> bool {
        (self.domain_lookup)(self, domain)
    }

    #[inline]
    fn matches_exact_or_suffix(&self, domain: &str) -> bool {
        if self.full.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        let mut rest = domain;
        while let Some((_, suffix)) = rest.split_once('.') {
            if self.suffix.contains(suffix) || self.strict_suffix.contains(suffix) {
                return true;
            }
            rest = suffix;
        }
        false
    }
}

fn lookup_domain_compact(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.keywords.iter().any(|k| domain.contains(&**k))
        || set.regexes.iter().any(|r| r.is_match(domain))
}

fn lookup_domain_fast(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regex_set.as_ref().is_some_and(|rs| rs.is_match(domain))
}

fn lookup_domain_fast_fallback_regex(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regexes.iter().any(|r| r.is_match(domain))
}

pub(crate) fn canonicalize_ipnet(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.addr().to_ipv4_mapped()
                && let Ok(v4_net) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net.trunc());
            }
            IpNet::V6(v6)
        }
        other => other,
    }
}

const HUGE_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// Zero-initialized 2 MiB bitset backing `Dir24_8::full`.
/// On Linux/Android it tries a 2 MiB-aligned anonymous `mmap` with `MADV_HUGEPAGE`,
/// falling back to a boxed heap slice if mapping fails.
enum HugeBitset {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Mmap(std::ptr::NonNull<u64>),
    Heap(Box<[u64]>),
}

// SAFETY: `HugeBitset` exclusively owns its mapped or boxed 2 MiB region,
// and exposes it only through standard `&[u64]` / `&mut [u64]` borrows.
unsafe impl Send for HugeBitset {}
// SAFETY: Shared references only allow immutable reads from the owned region.
unsafe impl Sync for HugeBitset {}

impl HugeBitset {
    const WORDS: usize = HUGE_PAGE_BYTES / std::mem::size_of::<u64>();

    #[cfg(test)]
    fn new_zeroed() -> Self {
        Self::new(true)
    }

    fn new(use_huge_pages: bool) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if use_huge_pages {
            const RESERVE_BYTES: usize = 2 * HUGE_PAGE_BYTES;
            // SAFETY: Anonymous private mapping of 4 MiB with no file descriptor.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    RESERVE_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw != libc::MAP_FAILED {
                let raw_addr = raw as usize;
                let aligned = (raw_addr + HUGE_PAGE_BYTES - 1) & !(HUGE_PAGE_BYTES - 1);
                let head = aligned - raw_addr;
                if head > 0 {
                    // SAFETY: `raw_addr..aligned` is an unused leading prefix of our mapping.
                    unsafe {
                        libc::munmap(raw, head);
                    }
                }
                let tail_start = aligned + HUGE_PAGE_BYTES;
                let tail = (raw_addr + RESERVE_BYTES) - tail_start;
                if tail > 0 {
                    // SAFETY: `tail_start..raw_addr + RESERVE_BYTES` is an unused trailing suffix.
                    unsafe {
                        libc::munmap(tail_start as *mut libc::c_void, tail);
                    }
                }
                if let Some(ptr) = std::ptr::NonNull::new(aligned as *mut u64) {
                    // SAFETY: `aligned..aligned + HUGE_PAGE_BYTES` is mapped, page-aligned, and writable.
                    // Hinting THP is best-effort; ignore return code.
                    let _ = unsafe {
                        libc::madvise(
                            aligned as *mut libc::c_void,
                            HUGE_PAGE_BYTES,
                            libc::MADV_HUGEPAGE,
                        )
                    };
                    return Self::Mmap(ptr);
                }
                // SAFETY: Unreachable on Linux/Android, unmap if address 0 were ever returned.
                unsafe {
                    libc::munmap(aligned as *mut libc::c_void, HUGE_PAGE_BYTES);
                }
            }
        }
        let _ = use_huge_pages;
        Self::Heap(vec![0u64; Self::WORDS].into_boxed_slice())
    }
}

impl std::ops::Deref for HugeBitset {
    type Target = [u64];

    #[inline]
    fn deref(&self) -> &[u64] {
        match self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Mmap(ptr) => {
                // SAFETY: `ptr` points to a valid, exclusively owned, zero-initialized,
                // 2 MiB-aligned region of `Self::WORDS` `u64` elements.
                unsafe { std::slice::from_raw_parts(ptr.as_ptr(), Self::WORDS) }
            }
            Self::Heap(buf) => buf,
        }
    }
}

impl std::ops::DerefMut for HugeBitset {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u64] {
        match self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Mmap(ptr) => {
                // SAFETY: `&mut self` grants exclusive access to `Self::WORDS` initialized `u64`s.
                unsafe { std::slice::from_raw_parts_mut(ptr.as_ptr(), Self::WORDS) }
            }
            Self::Heap(buf) => buf,
        }
    }
}

impl Drop for HugeBitset {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Self::Mmap(ptr) = self {
            // SAFETY: `ptr` is the retained 2 MiB-aligned mapping of length `HUGE_PAGE_BYTES`.
            unsafe {
                libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), HUGE_PAGE_BYTES);
            }
        }
    }
}

const _: () = assert!(Dir24_8::FULL_WORDS * std::mem::size_of::<u64>() == HUGE_PAGE_BYTES);

/// Compact 2-level DIR-24-8 table for IPv4 O(1) lookup:
/// - `full`: 2^24-bit (2 MiB) bitset marking fully covered `/24` prefixes.
/// - `partial_l16`: 2^16-bit (8 KiB) L1-cached summary marking `/16` blocks with `/25..=/32` entries.
/// - `partial`: sorted `(prefix24, [u64; 4])` bitmasks for partially covered `/24` prefixes.
struct Dir24_8 {
    full: HugeBitset,
    partial_l16: Box<[u64; 1024]>,
    partial: Vec<(u32, [u64; 4])>,
}

impl Dir24_8 {
    const FULL_WORDS: usize = 1 << 18; // 2^24 / 64 = 262,144 u64s = 2 MiB

    fn build(v4: &[(u32, u32)], use_huge_pages: bool) -> Self {
        let mut full = HugeBitset::new(use_huge_pages);
        let mut partial_map: HashMap<u32, [u64; 4]> = HashMap::new();

        #[inline]
        fn set_full_bit(full: &mut [u64], p24: u32) {
            let idx = p24 as usize;
            full[idx >> 6] |= 1u64 << (idx & 63);
        }

        fn set_full_range(full: &mut [u64], start_p24: u32, end_p24_exclusive: u32) {
            if start_p24 >= end_p24_exclusive {
                return;
            }
            let mut cur = start_p24 as usize;
            let end = end_p24_exclusive as usize;
            let head_end = (cur.div_ceil(64) * 64).min(end);
            while cur < head_end {
                full[cur >> 6] |= 1u64 << (cur & 63);
                cur += 1;
            }
            let bulk_end = end & !63;
            if cur < bulk_end {
                full[cur >> 6..bulk_end >> 6].fill(u64::MAX);
                cur = bulk_end;
            }
            while cur < end {
                full[cur >> 6] |= 1u64 << (cur & 63);
                cur += 1;
            }
        }

        fn mark_partial(map: &mut HashMap<u32, [u64; 4]>, p24: u32, lo: u8, hi: u8) {
            let mask = map.entry(p24).or_insert([0u64; 4]);
            for host in lo..=hi {
                let h = host as usize;
                mask[h >> 6] |= 1u64 << (h & 63);
            }
        }

        for &(start, end) in v4 {
            let start_p24 = start >> 8;
            let end_p24 = end >> 8;
            let start_host = (start & 0xff) as u8;
            let end_host = (end & 0xff) as u8;
            if start_p24 == end_p24 {
                if start_host == 0 && end_host == 255 {
                    set_full_bit(&mut full, start_p24);
                } else {
                    mark_partial(&mut partial_map, start_p24, start_host, end_host);
                }
            } else {
                if start_host == 0 {
                    set_full_bit(&mut full, start_p24);
                } else {
                    mark_partial(&mut partial_map, start_p24, start_host, 255);
                }
                set_full_range(&mut full, start_p24 + 1, end_p24);
                if end_host == 255 {
                    set_full_bit(&mut full, end_p24);
                } else {
                    mark_partial(&mut partial_map, end_p24, 0, end_host);
                }
            }
        }

        let mut partial_l16 = Box::new([0u64; 1024]);
        let mut partial = Vec::with_capacity(partial_map.len());
        for (p24, mask) in partial_map {
            if mask == [u64::MAX; 4] {
                set_full_bit(&mut full, p24);
            } else {
                let p16 = (p24 >> 8) as usize;
                partial_l16[p16 >> 6] |= 1u64 << (p16 & 63);
                partial.push((p24, mask));
            }
        }
        partial.sort_unstable_by_key(|&(p24, _)| p24);
        partial.shrink_to_fit();

        Self {
            full,
            partial_l16,
            partial,
        }
    }

    #[inline]
    fn contains(&self, ip: u32) -> bool {
        let p24 = (ip >> 8) as usize;
        if (self.full[p24 >> 6] >> (p24 & 63)) & 1 != 0 {
            return true;
        }
        let p16 = (ip >> 16) as usize;
        if (self.partial_l16[p16 >> 6] >> (p16 & 63)) & 1 == 0 {
            return false;
        }
        let p24_u32 = p24 as u32;
        if let Ok(idx) = self.partial.binary_search_by_key(&p24_u32, |&(k, _)| k) {
            let host = (ip & 0xff) as usize;
            (self.partial[idx].1[host >> 6] >> (host & 63)) & 1 != 0
        } else {
            false
        }
    }
}

fn lookup_v4_binary_search(set: &IpSet, ip: u32) -> bool {
    let idx = set.v4.partition_point(|&(start, _)| start <= ip);
    idx > 0 && ip <= set.v4[idx - 1].1
}

fn lookup_v4_dir24_8(set: &IpSet, ip: u32) -> bool {
    set.dir24_8
        .as_deref()
        .is_some_and(|table| table.contains(ip))
}

const DIR24_8_MIN_RANGES: usize = 64;

struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    dir24_8: Option<Box<Dir24_8>>,
    v4_lookup: fn(&IpSet, u32) -> bool,
}

impl IpSet {
    #[cfg(test)]
    fn new(nets: Vec<IpNet>) -> Self {
        Self::new_with_mode(nets, IpMatcher::BinarySearch)
    }

    fn new_with_mode(nets: Vec<IpNet>, mode: IpMatcher) -> Self {
        Self::new_with_opts(nets, mode, DIR24_8_MIN_RANGES, true)
    }

    #[allow(dead_code)]
    pub(crate) fn new_with_perf(nets: Vec<IpNet>, perf: &RoutePerf) -> Self {
        Self::new_with_opts(
            nets,
            perf.ip_matcher,
            perf.dir24_8_min_ranges,
            perf.huge_pages,
        )
    }

    fn new_with_opts(
        nets: Vec<IpNet>,
        mode: IpMatcher,
        dir24_8_min_ranges: usize,
        huge_pages: bool,
    ) -> Self {
        let nets: Vec<IpNet> = nets.into_iter().map(canonicalize_ipnet).collect();
        // Aggregation removes overlaps and sorts canonical prefixes.
        let aggregated = IpNet::aggregate(&nets);
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for net in aggregated {
            match net {
                IpNet::V4(n) => {
                    let start = u32::from(n.network());
                    let end = u32::from(n.broadcast());
                    if let Some(last) = v4.last_mut()
                        && last.1.saturating_add(1) >= start
                    {
                        last.1 = last.1.max(end);
                    } else {
                        v4.push((start, end));
                    }
                }
                IpNet::V6(n) => {
                    let start = u128::from(n.network());
                    let end = u128::from(n.broadcast());
                    if let Some(last) = v6.last_mut()
                        && last.1.saturating_add(1) >= start
                    {
                        last.1 = last.1.max(end);
                    } else {
                        v6.push((start, end));
                    }
                }
            }
        }
        v6.shrink_to_fit();
        let (dir24_8, v4_lookup) = if mode == IpMatcher::Dir24_8 && v4.len() >= dir24_8_min_ranges
        {
            let table = Box::new(Dir24_8::build(&v4, huge_pages));
            v4 = Vec::new();
            (Some(table), lookup_v4_dir24_8 as fn(&IpSet, u32) -> bool)
        } else {
            v4.shrink_to_fit();
            (None, lookup_v4_binary_search as fn(&IpSet, u32) -> bool)
        };
        Self {
            v4,
            v6,
            dir24_8,
            v4_lookup,
        }
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.dir24_8.is_none() && self.v6.is_empty()
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => (self.v4_lookup)(self, u32::from(v4)),
            IpAddr::V6(v6) => {
                let addr = u128::from(v6);
                let idx = self.v6.partition_point(|&(start, _)| start <= addr);
                idx > 0 && addr <= self.v6[idx - 1].1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with(host: &str, ip: Option<IpAddr>, source: &str) -> Context {
        Context {
            host: host.into(),
            ip,
            source: source.parse().unwrap(),
            port: 443,
            inbound: "tproxy".into(),
            user: None,
            user_id: None,
            network: "tcp".into(),
            process: None,
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_rules_and_ipset() {
        let dir = tempfile::tempdir().unwrap();
        let router = Router::new(
            &[
                "SRC-IP-CIDR,10.0.0.0/8,SRC_MATCH".into(),
                "IP-CIDR,198.51.100.0/24,DST_MATCH".into(),
                "SRC-GEOIP,LAN,LAN_MATCH".into(),
                "MATCH,DIRECT".into(),
            ],
            dir.path(),
        )
        .unwrap();

        assert_eq!(
            router.select(&ctx_with("example.com", None, "[::ffff:10.1.2.3]:54321")),
            Some("SRC_MATCH".into())
        );
        assert_eq!(
            router.select(&ctx_with(
                "::ffff:198.51.100.7",
                None,
                "[::ffff:203.0.113.5]:54321"
            )),
            Some("DST_MATCH".into())
        );
        assert_eq!(
            router.select(&ctx_with(
                "example.com",
                None,
                "[::ffff:192.168.1.2]:54321"
            )),
            Some("LAN_MATCH".into())
        );

        let ipset = IpSet::new(vec!["198.51.100.0/24".parse().unwrap()]);
        assert!(ipset.contains("::ffff:198.51.100.42".parse().unwrap()));
        assert!(!ipset.contains("::ffff:203.0.113.42".parse().unwrap()));
    }

    #[test]
    fn clash_domain_suffix_leading_dot_and_ruleset_dot_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("wild.list"),
            ".*.example.net\n.sub.example.org\n",
        )
        .unwrap();

        let router = Router::new(
            &[
                "DOMAIN-SUFFIX,.example.com,PROXY".into(),
                "RULE-SET,wild,WILD".into(),
                "MATCH,DIRECT".into(),
            ],
            dir.path(),
        )
        .unwrap();

        assert_eq!(
            router.select(&ctx_with("example.com", None, "127.0.0.1:1000")),
            Some("PROXY".into())
        );
        assert_eq!(
            router.select(&ctx_with("a.example.com", None, "127.0.0.1:1000")),
            Some("PROXY".into())
        );
        assert_eq!(
            router.select(&ctx_with("notexample.com", None, "127.0.0.1:1000")),
            Some("DIRECT".into())
        );

        assert_eq!(
            router.select(&ctx_with("a.b.example.net", None, "127.0.0.1:1000")),
            Some("WILD".into())
        );
        assert_eq!(
            router.select(&ctx_with("a.b.c.example.net", None, "127.0.0.1:1000")),
            Some("WILD".into())
        );
        assert_eq!(
            router.select(&ctx_with("b.example.net", None, "127.0.0.1:1000")),
            Some("DIRECT".into())
        );
        assert_eq!(
            router.select(&ctx_with("example.net", None, "127.0.0.1:1000")),
            Some("DIRECT".into())
        );
        assert_eq!(
            router.select(&ctx_with("x.sub.example.org", None, "127.0.0.1:1000")),
            Some("WILD".into())
        );
        assert_eq!(
            router.select(&ctx_with("sub.example.org", None, "127.0.0.1:1000")),
            Some("DIRECT".into())
        );
    }

    #[test]
    fn no_resolve_preserved_and_on_demand_resolution_cached() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cidrs.list"),
            "IP-CIDR,203.0.113.0/24,no-resolve\n198.51.100.0/24\n",
        )
        .unwrap();

        let router = Router::new(
            &[
                "DOMAIN-SUFFIX,skip-dns.test,DOMAIN_HIT".into(),
                "IP-CIDR,198.51.100.0/24,NO_RES_CIDR,no-resolve".into(),
                "GEOIP,LAN,NO_RES_LAN,no-resolve".into(),
                "RULE-SET,cidrs,NO_RES_SET,no-resolve".into(),
                "GEOIP,LAN,LAN_RESOLVED".into(),
                "IP-CIDR,198.51.100.0/24,CIDR_RESOLVED".into(),
                "MATCH,FALLBACK".into(),
            ],
            dir.path(),
        )
        .unwrap();

        // Earlier domain rule matches without invoking DNS resolver.
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("a.skip-dns.test", None, "127.0.0.1:1000"),
                None,
                None,
                |_| {
                    calls += 1;
                    Some("192.168.1.5".parse().unwrap())
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("DOMAIN_HIT"));
        assert_eq!(calls, 0);

        // Skips all no-resolve rules, resolves once at GEOIP,LAN, and matches LAN_RESOLVED.
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("domestic.test", None, "127.0.0.1:1000"),
                None,
                None,
                |host| {
                    assert_eq!(host, "domestic.test");
                    calls += 1;
                    Some("192.168.1.5".parse().unwrap())
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("LAN_RESOLVED"));
        assert_eq!(calls, 1);

        // Resolves once at GEOIP,LAN (miss), reuses cached IP for IP-CIDR (hit).
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("target.test", None, "127.0.0.1:1000"),
                None,
                None,
                |_| {
                    calls += 1;
                    Some("198.51.100.9".parse().unwrap())
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("CIDR_RESOLVED"));
        assert_eq!(calls, 1);

        // If IP is already known in ctx, no-resolve rules match without invoking resolver.
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("already-ip.test", Some("198.51.100.9".parse().unwrap()), "127.0.0.1:1000"),
                None,
                None,
                |_| {
                    calls += 1;
                    None
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("NO_RES_CIDR"));
        assert_eq!(calls, 0);
    }

    #[test]
    fn not_geoip_resolves_on_demand_unless_no_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let router = Router::new(
            &[
                "NOT,(GEOIP,LAN),PROXY".into(),
                "MATCH,DIRECT".into(),
            ],
            dir.path(),
        )
        .unwrap();

        // Domestic/LAN domain resolves to LAN IP -> GEOIP,LAN is true -> NOT is false -> DIRECT.
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("local.example", None, "127.0.0.1:1000"),
                None,
                None,
                |_| {
                    calls += 1;
                    Some("192.168.10.20".parse().unwrap())
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("DIRECT"));
        assert_eq!(calls, 1);

        // External domain resolves to public IP -> GEOIP,LAN is false -> NOT is true -> PROXY.
        let mut calls = 0;
        let hit = router
            .matched_with_resolver(
                &ctx_with("foreign.example", None, "127.0.0.1:1000"),
                None,
                None,
                |_| {
                    calls += 1;
                    Some("8.8.8.8".parse().unwrap())
                },
            )
            .unwrap()
            .map(|(t, _)| t);
        assert_eq!(hit.as_deref(), Some("PROXY"));
        assert_eq!(calls, 1);

        // Both inner and outer no-resolve suppress DNS resolution on NOT,(GEOIP,...).
        for rule in [
            "NOT,(GEOIP,LAN,no-resolve),PROXY",
            "NOT,(GEOIP,LAN),PROXY,no-resolve",
        ] {
            let no_res_router = Router::new(&[rule.into(), "MATCH,DIRECT".into()], dir.path()).unwrap();
            let mut calls = 0;
            let hit = no_res_router
                .matched_with_resolver(
                    &ctx_with("local.example", None, "127.0.0.1:1000"),
                    None,
                    None,
                    |_| {
                        calls += 1;
                        Some("192.168.10.20".parse().unwrap())
                    },
                )
                .unwrap()
                .map(|(t, _)| t);
            assert_eq!(hit.as_deref(), Some("PROXY"), "rule={rule}");
            assert_eq!(calls, 0, "rule={rule}");
        }
    }

    #[test]
    fn ipset_dir24_8_matches_binary_search_across_prefix_edge_cases() {
        let nets: Vec<IpNet> = [
            "0.0.0.0/32",
            "10.0.0.0/8",
            "10.1.2.128/25",
            "100.64.0.0/24",
            "100.64.1.0/25",
            "100.64.1.128/25",
            "100.64.2.0/25",
            "100.64.2.192/26",
            "192.0.2.10/31",
            "192.0.2.255/32",
            "198.51.100.0/24",
            "203.0.113.7/32",
            "255.255.255.254/31",
            "2001:db8::/32",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let bs = IpSet::new_with_mode(nets.clone(), IpMatcher::BinarySearch);
        let dir_small = IpSet::new_with_mode(nets.clone(), IpMatcher::Dir24_8);
        assert!(bs.dir24_8.is_none());
        assert!(dir_small.dir24_8.is_none());

        let mut large_nets = nets;
        for i in 0..DIR24_8_MIN_RANGES {
            large_nets.push(format!("198.18.{}.0/24", i * 2).parse().unwrap());
        }
        let bs_large = IpSet::new_with_mode(large_nets.clone(), IpMatcher::BinarySearch);
        let dir_large = IpSet::new_with_mode(large_nets, IpMatcher::Dir24_8);
        assert!(bs_large.dir24_8.is_none());
        assert!(dir_large.dir24_8.is_some());
        assert!(dir_large.v4.is_empty());
        assert!(!dir_large.is_empty());

        let probes = [
            "0.0.0.0",
            "0.0.0.1",
            "9.255.255.255",
            "10.0.0.0",
            "10.1.2.128",
            "10.255.255.255",
            "11.0.0.0",
            "100.64.0.0",
            "100.64.0.255",
            "100.64.1.0",
            "100.64.1.127",
            "100.64.1.128",
            "100.64.1.255",
            "100.64.2.0",
            "100.64.2.127",
            "100.64.2.128",
            "100.64.2.191",
            "100.64.2.192",
            "100.64.2.255",
            "100.64.3.0",
            "192.0.2.9",
            "192.0.2.10",
            "192.0.2.11",
            "192.0.2.12",
            "192.0.2.254",
            "192.0.2.255",
            "198.51.100.0",
            "198.51.100.42",
            "198.51.100.255",
            "198.51.101.0",
            "203.0.113.6",
            "203.0.113.7",
            "203.0.113.8",
            "255.255.255.253",
            "255.255.255.254",
            "255.255.255.255",
            "::ffff:100.64.2.200",
            "2001:db8::1",
            "2001:db9::1",
        ];
        for raw in probes {
            let ip: IpAddr = raw.parse().unwrap();
            assert_eq!(
                dir_small.contains(ip),
                bs.contains(ip),
                "mismatch for {raw}: dir24_8 fallback vs binary_search"
            );
            assert_eq!(
                dir_large.contains(ip),
                bs_large.contains(ip),
                "mismatch for {raw}: dir24_8 vs binary_search"
            );
        }
        assert!(dir_large.contains("198.18.0.1".parse().unwrap()));
        assert!(!dir_large.contains("198.18.1.1".parse().unwrap()));

        // Verify /0 full-space edge case (small set falls back; also test Dir24_8 directly).
        let all_bs = IpSet::new_with_mode(vec!["0.0.0.0/0".parse().unwrap()], IpMatcher::BinarySearch);
        let all_dir = IpSet::new_with_mode(vec!["0.0.0.0/0".parse().unwrap()], IpMatcher::Dir24_8);
        let full_table = Dir24_8::build(&[(0, u32::MAX)], false);
        for raw in ["0.0.0.0", "1.2.3.4", "127.0.0.1", "255.255.255.255"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(all_bs.contains(ip));
            assert!(all_dir.contains(ip));
            if let IpAddr::V4(v4) = ip {
                assert!(full_table.contains(u32::from(v4)));
            }
        }

        // Verify empty IPv4 set skips 2 MiB table allocation.
        let v6_only = IpSet::new_with_mode(vec!["2001:db8::/32".parse().unwrap()], IpMatcher::Dir24_8);
        assert!(v6_only.dir24_8.is_none());
        assert!(v6_only.contains("2001:db8::abcd".parse().unwrap()));
        assert!(!v6_only.contains("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn huge_bitset_is_zeroed_aligned_and_writable() {
        let mut bits = HugeBitset::new_zeroed();
        assert_eq!(bits.len(), Dir24_8::FULL_WORDS);
        assert_eq!(bits.len() * std::mem::size_of::<u64>(), HUGE_PAGE_BYTES);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let HugeBitset::Mmap(ptr) = &bits {
            assert_eq!(ptr.as_ptr() as usize % HUGE_PAGE_BYTES, 0);
        }
        assert!(bits.iter().all(|&w| w == 0));
        let last = bits.len() - 1;
        bits[0] = 0xdead_beef_cafe_babe;
        bits[last] = 0x0123_4567_89ab_cdef;
        assert_eq!(bits[0], 0xdead_beef_cafe_babe);
        assert_eq!(bits[last], 0x0123_4567_89ab_cdef);
        drop(bits);
    }

    #[test]
    fn domain_set_compact_and_fast_match_identically_including_strict_suffix() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("domains.list"),
            "\
exact.example.test
+.plus.example.test
.strict.example.org
.*.wild.example.net
DOMAIN-KEYWORD,tracker
",
        )
        .unwrap();

        let make_builder = || {
            let mut b = DomainSetBuilder::default();
            b.full.insert("exact.example.test".into());
            b.suffix.insert("plus.example.test".into());
            b.strict_suffix.insert("strict.example.org".into());
            b.keywords.push("tracker".into());
            b.keywords.push("telemetry".into());
            b.regex_patterns.push(r"^api-[0-9]+\.svc\.test$".into());
            b.regex_patterns.push(r"^.+\.[^.]+\.wild\.example\.net$".into());
            b
        };
        let compact = make_builder().build(DomainMatcher::Compact).unwrap();
        let fast = make_builder().build(DomainMatcher::Fast).unwrap();
        assert!(compact.ac.is_none() && compact.regex_set.is_none());
        assert!(fast.ac.is_some() && fast.regex_set.is_some());

        let cases = [
            ("exact.example.test", true),
            ("sub.exact.example.test", false),
            ("plus.example.test", true),
            ("a.b.plus.example.test", true),
            ("strict.example.org", false),
            ("a.strict.example.org", true),
            ("a.b.strict.example.org", true),
            ("notstrict.example.org", false),
            ("ads.tracker.net", true),
            ("my-telemetry-host.io", true),
            ("api-42.svc.test", true),
            ("api-xx.svc.test", false),
            ("a.b.wild.example.net", true),
            ("b.wild.example.net", false),
            ("unrelated.example.com", false),
        ];
        for (host, expected) in cases {
            assert_eq!(compact.contains(host), expected, "compact failed on {host}");
            assert_eq!(fast.contains(host), expected, "fast failed on {host}");
        }

        // Also verify end-to-end Router with RULE-SET in both Compact and Fast modes.
        for mode in [DomainMatcher::Compact, DomainMatcher::Fast] {
            let router = Router::new_with_perf(
                &["RULE-SET,domains,HIT".into(), "MATCH,DIRECT".into()],
                dir.path(),
                RoutePerf {
                    ip_matcher: IpMatcher::BinarySearch,
                    domain_matcher: mode,
                    ..RoutePerf::default()
                },
            )
            .unwrap();
            assert_eq!(
                router.select(&ctx_with("sub.strict.example.org", None, "127.0.0.1:1000")),
                Some("HIT".into())
            );
            assert_eq!(
                router.select(&ctx_with("strict.example.org", None, "127.0.0.1:1000")),
                Some("DIRECT".into())
            );
            assert_eq!(
                router.select(&ctx_with("foo.tracker.org", None, "127.0.0.1:1000")),
                Some("HIT".into())
            );
        }
    }

    #[test]
    fn route_cache_hits_and_misses_and_dns_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let perf = RoutePerf {
            route_cache_min: 4,
            route_cache_max: 64,
            route_cache_ttl: Duration::from_secs(60),
            dynamic_scaling: true,
            ..RoutePerf::default()
        };
        let router = Router::new_with_perf(
            &[
                "DOMAIN-SUFFIX,static.test,STATIC_HIT".into(),
                "GEOIP,LAN,LAN_RESOLVED".into(),
                "MATCH,FALLBACK".into(),
            ],
            dir.path(),
            perf,
        )
        .unwrap();

        // Static domain match is populated on miss and served from cache on hit.
        let ctx_static = ctx_with("a.static.test", None, "127.0.0.1:1000");
        assert_eq!(
            router
                .matched(&ctx_static, None, None)
                .unwrap()
                .map(|(t, _)| t),
            Some("STATIC_HIT".into())
        );
        assert_eq!(router.cache_metrics(), (1, 4, 0, 1));
        assert_eq!(
            router
                .matched(&ctx_static, None, None)
                .unwrap()
                .map(|(t, _)| t),
            Some("STATIC_HIT".into())
        );
        assert_eq!(router.cache_metrics(), (1, 4, 1, 1));

        // On-demand DNS resolution must NOT be cached so resolver stays invoked each time.
        let ctx_dns = ctx_with("dynamic.test", None, "127.0.0.1:1000");
        for expected_ip in ["192.168.1.10", "8.8.8.8"] {
            let mut calls = 0;
            let hit = router
                .matched_with_resolver(&ctx_dns, None, None, |_| {
                    calls += 1;
                    Some(expected_ip.parse().unwrap())
                })
                .unwrap()
                .map(|(t, _)| t);
            assert_eq!(calls, 1);
            let expected_target = if expected_ip == "192.168.1.10" {
                "LAN_RESOLVED"
            } else {
                "FALLBACK"
            };
            assert_eq!(hit.as_deref(), Some(expected_target));
        }
        assert_eq!(router.cache_metrics().0, 1);
        assert!(router.maintain_cache(Duration::from_secs(0)));
        assert_eq!(router.cache_metrics().0, 0);
    }

    #[test]
    fn route_cache_disabled_for_lua_and_src_port() {
        let dir = tempfile::tempdir().unwrap();
        let perf = RoutePerf {
            route_cache_min: 4,
            route_cache_max: 64,
            route_cache_ttl: Duration::from_secs(60),
            dynamic_scaling: true,
            ..RoutePerf::default()
        };

        let src_port_router = Router::new_with_perf(
            &["SRC-PORT,12345,SRC".into(), "MATCH,DIRECT".into()],
            dir.path(),
            perf,
        )
        .unwrap();
        assert!(src_port_router.cache.is_none());
        assert_eq!(
            src_port_router.select(&ctx_with("example.com", None, "127.0.0.1:12345")),
            Some("SRC".into())
        );
        assert_eq!(
            src_port_router.select(&ctx_with("example.com", None, "127.0.0.1:54321")),
            Some("DIRECT".into())
        );
        assert_eq!(src_port_router.cache_metrics(), (0, 0, 0, 0));

        let script = dir.path().join("route.lua");
        std::fs::write(&script, "return function(_) return true end").unwrap();
        let lua_router = Router::new_with_perf(
            &["LUA,route.lua,LUA_TARGET".into(), "MATCH,DIRECT".into()],
            dir.path(),
            perf,
        )
        .unwrap();
        assert!(lua_router.cache.is_none());
        assert_eq!(
            lua_router.select(&ctx_with("example.com", None, "127.0.0.1:1000")),
            Some("LUA_TARGET".into())
        );
        assert_eq!(lua_router.cache_metrics(), (0, 0, 0, 0));
    }

    #[test]
    fn huge_bitset_disabled_uses_heap() {
        let mut bits = HugeBitset::new(false);
        assert!(matches!(bits, HugeBitset::Heap(_)));
        assert_eq!(bits.len(), Dir24_8::FULL_WORDS);
        assert!(bits.iter().all(|&w| w == 0));
        bits[0] = 42;
        assert_eq!(bits[0], 42);
    }
}
