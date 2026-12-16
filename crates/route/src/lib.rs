#![doc = include_str!("../README.md")]

mod geo;
mod lua;
mod parser;
mod ruleset;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use ipnet::IpNet;
use regex::Regex;

use geo::GeoIp;
use ruleset::RuleSet;

/// Metadata supplied by the caller. The router performs no DNS or process lookup.
#[derive(Debug, Clone)]
pub struct Context {
    pub host: String,
    pub ip: Option<IpAddr>,
    pub source: SocketAddr,
    pub port: u16,
    pub inbound: String,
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
}

impl Router {
    /// Compile all rules and read the referenced files once.
    pub fn new(rules: &[String], data_dir: &Path) -> Result<Self> {
        let mut parser = parser::Parser::new(data_dir);
        let mut compiled = Vec::new();
        let mut scripts = None;
        for (index, line) in rules.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let compiled_rule = if let Some(spec) = line.strip_prefix("LUA,") {
                if scripts.is_none() {
                    scripts = Some(lua::Scripts::new()?);
                }
                scripts
                    .as_mut()
                    .unwrap()
                    .load(data_dir, spec, &mut parser.lookup)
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
        Ok(Self {
            scripts,
            rules: compiled,
            lookup: parser.lookup,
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
        self.try_select(ctx, name, uid)
            .unwrap_or_else(|_| Some("REJECT".into()))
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

    /// Lua can override the declared target. Evaluate exactly once for routing and reporting.
    pub fn matched(
        &self,
        ctx: &Context,
        name: Option<&str>,
        uid: Option<u32>,
    ) -> Result<Option<(String, Arc<RuleInfo>)>> {
        let literal = ctx.host.parse::<IpAddr>().ok();
        let domain = (literal.is_none() && !ctx.host.is_empty())
            .then(|| ctx.host.trim_end_matches('.').to_ascii_lowercase());
        let flow = Flow {
            ctx,
            name,
            uid,
            domain: domain.as_deref(),
            ip: ctx.ip.or(literal),
        };
        for (rule, info) in &self.rules {
            match rule {
                Rule::Static(predicate) if predicate.matches(&flow) => {
                    return Ok(Some((info.target.clone(), info.clone())));
                }
                Rule::Static(_) => {}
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

struct Flow<'a> {
    name: Option<&'a str>,
    uid: Option<u32>,
    ctx: &'a Context,
    domain: Option<&'a str>,
    ip: Option<IpAddr>,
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
    },
    GeoIp {
        matcher: GeoIp,
        source: bool,
    },
    Port {
        ranges: Vec<RangeInclusive<u16>>,
        source: bool,
    },
    Inbound(Vec<String>),
    Uid(Vec<RangeInclusive<u32>>),
    Network(String),
    Process {
        path: bool,
        pattern: Pattern,
    },
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
    Set(Arc<RuleSet>),
}

enum Pattern {
    Exact(String),
    Regex(Regex),
}

impl Predicate {
    fn matches(&self, flow: &Flow<'_>) -> bool {
        let ctx = flow.ctx;
        match self {
            Self::Match => true,
            Self::Domain(name) => flow.domain == Some(name),
            Self::Suffix(suffix) => flow.domain.is_some_and(|d| {
                d.strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
            }),
            Self::Keyword(keyword) => flow.domain.is_some_and(|d| d.contains(keyword)),
            Self::DomainRegex(regex) => flow.domain.is_some_and(|d| regex.is_match(d)),
            Self::GeoSite(set, invert) => flow.domain.is_some_and(|d| set.contains(d) != *invert),
            Self::Cidr { net, source } => flow.address(*source).is_some_and(|ip| net.contains(&ip)),
            Self::GeoIp { matcher, source } => {
                flow.address(*source).is_some_and(|ip| matcher.contains(ip))
            }
            Self::Port { ranges, source } => {
                let port = if *source { ctx.source.port() } else { ctx.port };
                ranges.iter().any(|range| range.contains(&port))
            }
            Self::Inbound(names) => names.contains(&ctx.inbound),
            Self::Network(network) => ctx.network.eq_ignore_ascii_case(network),
            Self::Uid(ranges) => flow
                .uid
                .is_some_and(|uid| ranges.iter().any(|r| r.contains(&uid))),
            Self::Process { path, pattern } => {
                let value = if *path {
                    ctx.process.as_deref().and_then(Path::to_str)
                } else {
                    flow.name
                };
                value.is_some_and(|s| match pattern {
                    Pattern::Exact(name) => s.eq_ignore_ascii_case(name),
                    Pattern::Regex(regex) => regex.is_match(s),
                })
            }
            Self::All(rules) => rules.iter().all(|rule| rule.matches(flow)),
            Self::Any(rules) => rules.iter().any(|rule| rule.matches(flow)),
            Self::Not(rule) => !rule.matches(flow),
            Self::Set(set) => set.matches(flow),
        }
    }
}

impl Flow<'_> {
    fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.ctx.source.ip())
        } else {
            self.ip
        }
    }
}

#[derive(Default)]
struct DomainSet {
    full: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
}

impl DomainSet {
    fn contains(&self, domain: &str) -> bool {
        if self.full.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        let mut rest = domain;
        while let Some((_, suffix)) = rest.split_once('.') {
            if self.suffix.contains(suffix) {
                return true;
            }
            rest = suffix;
        }
        self.keywords.iter().any(|k| domain.contains(k))
            || self.regexes.iter().any(|r| r.is_match(domain))
    }
}

struct IpSet(Vec<IpNet>);

impl IpSet {
    fn new(nets: Vec<IpNet>) -> Self {
        // Aggregation removes overlaps, so only the closest preceding start can match.
        Self(IpNet::aggregate(&nets))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let end = self.0.partition_point(|net| net.network() <= ip);
        end > 0 && self.0[end - 1].contains(&ip)
    }
}
