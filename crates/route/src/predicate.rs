use std::borrow::Cow;
use std::cell::Cell;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

use calibox_sniffer::ProtocolSet;
use ipnet::IpNet;
use regex::Regex;

use crate::app::AppSet;
use crate::domain_set::{DomainSet, Labels};
use crate::geo::{Asn, GeoIp, Lazy, Load};
use crate::ruleset::RuleSet;
use crate::{Context, Owner, OwnerLookup};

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
    /// Not known yet. No condition that is known rules it out.
    Need(Need),
}

/// What has to be looked up to go on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Need {
    pub(crate) owner: OwnerLookup,
    /// The first data of the client, for the protocol or the domain.
    pub(crate) detection: bool,
    pub(crate) address: bool,
    /// Some data of the rule, see [`Flow::loaded`].
    pub(crate) data: bool,
}

impl Need {
    const NOTHING: Self = Self {
        owner: OwnerLookup {
            process: false,
            uid: false,
            gid: false,
            mark: false,
        },
        detection: false,
        address: false,
        data: false,
    };
    const DATA: Self = Self {
        data: true,
        ..Self::NOTHING
    };
    const DETECTION: Self = Self {
        detection: true,
        ..Self::NOTHING
    };
    const ADDRESS: Self = Self {
        address: true,
        ..Self::NOTHING
    };

    pub(crate) fn add(&mut self, other: Self) {
        self.owner = self.owner | other.owner;
        self.detection |= other.detection;
        self.address |= other.address;
        self.data |= other.data;
    }

    pub(crate) fn any(self) -> bool {
        self.address || self.detection || self.data || self.owner.any()
    }
}

impl MatchOutcome {
    /// `None` if some data has to be loaded first.
    fn with_data(matches: Option<bool>) -> Self {
        matches.map_or(Self::Need(Need::DATA), Self::from_bool)
    }

    /// `matches`, or what has to be looked up first if `missing` has anything.
    fn of_owner(missing: OwnerLookup, matches: impl FnOnce() -> bool) -> Self {
        if missing.any() {
            Self::Need(Need {
                owner: missing,
                ..Need::NOTHING
            })
        } else {
            Self::from_bool(matches())
        }
    }

    fn from_bool(matched: bool) -> Self {
        if matched {
            Self::Matched
        } else {
            Self::NotMatched
        }
    }
}

pub(crate) struct Flow<'a> {
    pub(crate) ctx: &'a Context,
    /// As it was given: a domain in any spelling or an address.
    pub(crate) host: &'a str,
    pub(crate) owner: &'a Owner,
    /// What was looked up of the owner, found or not.
    pub(crate) known: OwnerLookup,
    /// The protocols that were looked for, found or not.
    pub(crate) detected: ProtocolSet,
    /// The one that was found, if any.
    pub(crate) protocol: ProtocolSet,
    pub(crate) domain: Option<&'a str>,
    /// The first data of the client can still show another domain.
    pub(crate) domain_pending: bool,
    pub(crate) labels: &'a Labels,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) resolved: bool,
    /// The number of the autonomous system of `ip`, once a rule asked for it.
    pub(crate) asn: &'a Cell<Option<Option<u32>>>,
    /// The first data that was needed but is not loaded.
    pub(crate) load: &'a Cell<Option<Load>>,
}

pub(crate) enum Predicate {
    Match,
    Domain(String),
    Suffix(String),
    Keyword(String),
    DomainRegex(Regex),
    GeoSite(Arc<Lazy<DomainSet>>, bool),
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
    Protocol(ProtocolSet),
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
    /// The flag inverts it.
    App(Arc<AppSet>, bool),
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
    NoResolve(Box<Self>),
    Set {
        set: Arc<RuleSet>,
        no_resolve: bool,
    },
}

impl Predicate {
    /// The only network that this can match, if there is just one.
    pub(crate) fn network(&self) -> Option<&str> {
        match self {
            Self::Network(network) => Some(network),
            Self::NoResolve(rule) => rule.network(),
            Self::All(rules) => rules.iter().find_map(Self::network),
            Self::Any(rules) => {
                let first = rules.first()?.network()?;
                let same = rules.iter().all(|rule| rule.network() == Some(first));
                same.then_some(first)
            }
            _ => None,
        }
    }
}

pub(crate) enum IpTest {
    /// The low bits that `mask` selects.
    Suffix {
        bits: u128,
        mask: u128,
        v6: bool,
    },
    Asn(Asn),
    Version6(bool),
}

impl IpTest {
    /// `None` if the data is not loaded yet.
    fn matches(&self, ip: IpAddr, flow: &Flow<'_>, source: bool) -> Option<bool> {
        Some(match self {
            Self::Suffix { bits, mask, v6 } => ip.is_ipv6() == *v6 && ip_bits(ip) & mask == *bits,
            Self::Asn(asn) if source => asn.contains(Asn::number(flow.loaded(&asn.db)?, ip)),
            // All rules use the same database.
            Self::Asn(asn) => {
                let number = match flow.asn.get() {
                    Some(number) => number,
                    None => Asn::number(flow.loaded(&asn.db)?, ip),
                };
                flow.asn.set(Some(number));
                asn.contains(number)
            }
            Self::Version6(v6) => ip.is_ipv6() == *v6,
        })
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
    Label(Vec<String>),
}

impl OriginTest {
    /// What the condition needs to know of the owner of the connection.
    fn owner(&self) -> OwnerLookup {
        OwnerLookup {
            gid: matches!(self, Self::Gid(_)),
            mark: matches!(self, Self::Mark(_)),
            ..Default::default()
        }
    }

    fn matches(&self, origin: &crate::Origin, owner: &Owner) -> bool {
        fn within<T: PartialOrd>(ranges: &[RangeInclusive<T>], value: Option<T>) -> bool {
            value.is_some_and(|value| ranges.iter().any(|range| range.contains(&value)))
        }
        match self {
            Self::Port(ranges) => within(ranges, origin.port),
            Self::Interface(names) => origin.interface.as_ref().is_some_and(|i| names.contains(i)),
            Self::Dscp(ranges) => within(ranges, origin.dscp),
            Self::Mark(ranges) => within(ranges, origin.mark.or(owner.mark)),
            Self::Gid(ranges) => within(ranges, origin.gid.or(owner.gid)),
            Self::Label(names) => origin.label.as_ref().is_some_and(|l| names.contains(l)),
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
            Self::Domain(_)
            | Self::Suffix(_)
            | Self::Keyword(_)
            | Self::DomainRegex(_)
            | Self::GeoSite(..)
                if flow.domain_pending =>
            {
                MatchOutcome::Need(Need::DETECTION)
            }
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
            Self::GeoSite(set, invert) => match flow.domain {
                Some(domain) => MatchOutcome::with_data(
                    flow.loaded(set)
                        .map(|set| set.matches(domain, flow.labels) != *invert),
                ),
                None => MatchOutcome::NotMatched,
            },
            Self::Cidr {
                net,
                source,
                no_resolve,
            } => {
                if let Some(ip) = flow.address(*source) {
                    MatchOutcome::from_bool(net.contains(&ip))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::Need(flow.address_need())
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
                    MatchOutcome::with_data(matcher.contains(ip, flow))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::Need(flow.address_need())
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
                    MatchOutcome::with_data(test.matches(ip, flow, *source))
                } else if !*source && allow_resolve && !*no_resolve && flow.can_resolve() {
                    MatchOutcome::Need(flow.address_need())
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::Origin(test) => {
                let mut missing = test.owner().without(flow.known);
                missing.mark &= ctx.origin.mark.is_none();
                missing.gid &= ctx.origin.gid.is_none();
                MatchOutcome::of_owner(missing, || test.matches(&ctx.origin, flow.owner))
            }
            Self::Protocol(wanted) => {
                if !(*wanted & flow.protocol).is_empty() {
                    MatchOutcome::Matched
                } else if wanted.without(flow.detected).is_empty() {
                    MatchOutcome::NotMatched
                } else {
                    MatchOutcome::Need(Need::DETECTION)
                }
            }
            Self::Port { ranges, source } => {
                let port = if *source { ctx.source.port() } else { ctx.port };
                MatchOutcome::from_bool(ranges.iter().any(|range| range.contains(&port)))
            }
            Self::Inbound(names) => MatchOutcome::from_bool(names.contains(&ctx.inbound)),
            Self::InboundUser(users) => {
                MatchOutcome::from_bool(ctx.user.as_ref().is_some_and(|user| users.contains(user)))
            }
            Self::InboundUserId(ids) => {
                MatchOutcome::from_bool(ctx.user_id.as_ref().is_some_and(|id| ids.contains(id)))
            }
            Self::Network(network) => {
                MatchOutcome::from_bool(ctx.network.eq_ignore_ascii_case(network))
            }
            Self::Uid(ranges) => {
                let uid = OwnerLookup {
                    uid: true,
                    ..Default::default()
                };
                MatchOutcome::of_owner(uid.without(flow.known), || {
                    flow.owner
                        .uid
                        .is_some_and(|uid| ranges.iter().any(|r| r.contains(&uid)))
                })
            }
            Self::Process { path, pattern } => {
                let process = OwnerLookup {
                    process: true,
                    ..Default::default()
                };
                MatchOutcome::of_owner(process.without(flow.known), || {
                    let value = if *path {
                        flow.owner.path.as_deref().and_then(Path::to_str)
                    } else {
                        flow.owner.name.as_deref()
                    };
                    value.is_some_and(|s| match pattern {
                        Pattern::Exact(name) => s.eq_ignore_ascii_case(name),
                        Pattern::Regex(regex) => regex.is_match(s),
                    })
                })
            }
            Self::App(set, invert) => {
                let process = OwnerLookup {
                    process: true,
                    ..Default::default()
                };
                MatchOutcome::of_owner(process.without(flow.known), || {
                    // An unknown program is not one of the others either.
                    let known = flow.owner.name.is_some() || flow.owner.path.is_some();
                    known && set.has(flow.owner) != *invert
                })
            }
            Self::All(rules) => {
                let mut missing = Need::default();
                for rule in rules {
                    match rule.eval(flow, allow_resolve) {
                        MatchOutcome::Matched => {}
                        MatchOutcome::NotMatched => return MatchOutcome::NotMatched,
                        MatchOutcome::Need(need) => missing.add(need),
                    }
                }
                if missing.any() {
                    MatchOutcome::Need(missing)
                } else {
                    MatchOutcome::Matched
                }
            }
            Self::Any(rules) => {
                let mut missing = Need::default();
                for rule in rules {
                    match rule.eval(flow, allow_resolve) {
                        MatchOutcome::Matched => return MatchOutcome::Matched,
                        MatchOutcome::NotMatched => {}
                        MatchOutcome::Need(need) => missing.add(need),
                    }
                }
                if missing.any() {
                    MatchOutcome::Need(missing)
                } else {
                    MatchOutcome::NotMatched
                }
            }
            Self::Not(rule) => match rule.eval(flow, allow_resolve) {
                MatchOutcome::Matched => MatchOutcome::NotMatched,
                MatchOutcome::NotMatched => MatchOutcome::Matched,
                need => need,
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
            | Self::Protocol(_)
            | Self::Port { .. }
            | Self::Inbound(_)
            | Self::InboundUser(_)
            | Self::InboundUserId(_)
            | Self::Uid(_)
            | Self::Network(_)
            | Self::App(..)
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
pub(crate) fn decide(results: impl Iterator<Item = Option<bool>>, decisive: bool) -> Option<bool> {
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
    /// The data, unless it has to be loaded first.
    pub(crate) fn loaded<'d, T: Send + Sync + 'static>(
        &self,
        data: &'d Arc<Lazy<T>>,
    ) -> Option<&'d T> {
        let loaded = data.get();
        if loaded.is_none() {
            let first = self.load.take();
            self.load.set(first.or_else(|| Some(Load::of(data))));
        }
        loaded
    }

    pub(crate) fn can_resolve(&self) -> bool {
        self.ip.is_none() && !self.resolved && self.domain.is_some()
    }

    /// What an unknown address needs. The domain has to be the right one.
    pub(crate) fn address_need(&self) -> Need {
        if self.domain_pending {
            Need::DETECTION
        } else {
            Need::ADDRESS
        }
    }

    pub(crate) fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.ctx.source.ip().to_canonical())
        } else {
            self.ip.map(|ip| ip.to_canonical())
        }
    }
}
