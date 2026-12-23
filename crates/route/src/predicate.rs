use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

use ipnet::IpNet;
use regex::Regex;

use crate::Context;
use crate::domain_set::DomainSet;
use crate::geo::{Asn, GeoIp};
use crate::ruleset::RuleSet;

pub(crate) fn prepare_flow(ctx: &Context) -> (Option<Cow<'_, str>>, Option<IpAddr>) {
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

pub(crate) struct Flow<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) uid: Option<u32>,
    pub(crate) ctx: &'a Context,
    pub(crate) domain: Option<&'a str>,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) resolved: bool,
}

pub(crate) enum Predicate {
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
    Ip {
        test: IpTest,
        source: bool,
        no_resolve: bool,
    },
    Origin(OriginTest),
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

pub(crate) enum IpTest {
    /// The low bits that `mask` selects.
    Suffix { bits: u128, mask: u128, v6: bool },
    Asn(Asn),
    Version6(bool),
}

impl IpTest {
    fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Suffix { bits, mask, v6 } => {
                ip.is_ipv6() == *v6 && ip_bits(ip) & mask == *bits
            }
            Self::Asn(asn) => asn.contains(ip),
            Self::Version6(v6) => ip.is_ipv6() == *v6,
        }
    }
}

pub(crate) fn ip_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_bits().into(),
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

/// Conditions on [`Origin`](crate::Origin).
pub(crate) enum OriginTest {
    Port(Vec<RangeInclusive<u16>>),
    Interface(Vec<String>),
    Dscp(Vec<RangeInclusive<u8>>),
    Mark(Vec<RangeInclusive<u32>>),
    Gid(Vec<RangeInclusive<u32>>),
    Protocol(Vec<String>),
}

impl OriginTest {
    fn matches(&self, origin: &crate::Origin) -> bool {
        fn within<T: PartialOrd>(ranges: &[RangeInclusive<T>], value: Option<T>) -> bool {
            value.is_some_and(|value| ranges.iter().any(|range| range.contains(&value)))
        }
        match self {
            Self::Port(ranges) => within(ranges, origin.port),
            Self::Interface(names) => origin.interface.as_ref().is_some_and(|i| names.contains(i)),
            Self::Dscp(ranges) => within(ranges, origin.dscp),
            Self::Mark(ranges) => within(ranges, origin.mark),
            Self::Gid(ranges) => within(ranges, origin.gid),
            Self::Protocol(names) => origin.protocol.is_some_and(|p| names.iter().any(|n| n == p)),
        }
    }
}

pub(crate) enum Pattern {
    Exact(String),
    Regex(Regex),
}

impl Predicate {
    pub(crate) fn eval(&self, flow: &Flow<'_>, allow_resolve: bool) -> MatchOutcome {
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
            Self::Ip {
                test,
                source,
                no_resolve,
            } => {
                if let Some(ip) = flow.address(*source) {
                    MatchOutcome::from_bool(test.matches(ip))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::NeedResolve
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::Origin(test) => MatchOutcome::from_bool(test.matches(&ctx.origin)),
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

impl Predicate {
    /// The result for every connection to the domain of `flow`, or `None` if it also depends on
    /// something else, such as the address, the port or the process.
    pub(crate) fn known(&self, flow: &Flow<'_>) -> Option<bool> {
        match self {
            Self::Match
            | Self::Domain(_)
            | Self::Suffix(_)
            | Self::Keyword(_)
            | Self::DomainRegex(_)
            | Self::GeoSite(..) => Some(self.eval(flow, false) == MatchOutcome::Matched),
            Self::Cidr { .. }
            | Self::GeoIp { .. }
            | Self::Ip { .. }
            | Self::Origin(_)
            | Self::Port { .. }
            | Self::Inbound(_)
            | Self::InboundUser(_)
            | Self::InboundUserId(_)
            | Self::Uid(_)
            | Self::Network(_)
            | Self::Process { .. } => None,
            Self::All(rules) => decide(rules.iter().map(|rule| rule.known(flow)), false),
            Self::Any(rules) => decide(rules.iter().map(|rule| rule.known(flow)), true),
            Self::Not(rule) => rule.known(flow).map(|matched| !matched),
            Self::NoResolve(rule) => rule.known(flow),
            Self::Set { set, .. } => set.known(flow),
        }
    }
}

/// One `decisive` result settles a combination, even if others are unknown.
pub(crate) fn decide(
    results: impl Iterator<Item = Option<bool>>,
    decisive: bool,
) -> Option<bool> {
    let mut outcome = Some(!decisive);
    for result in results {
        match result {
            Some(result) if result == decisive => return Some(decisive),
            Some(_) => {}
            None => outcome = None,
        }
    }
    outcome
}

impl Flow<'_> {
    pub(crate) fn can_resolve(&self) -> bool {
        self.ip.is_none() && !self.resolved && self.domain.is_some()
    }

    pub(crate) fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.ctx.source.ip().to_canonical())
        } else {
            self.ip.map(|ip| ip.to_canonical())
        }
    }
}
