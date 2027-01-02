use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use calibox_qos::RuleQos;
use calibox_sniffer::{Protocol, ProtocolSet};
use regex::RegexBuilder;

use crate::geo::{Asn, GeoData, asn_numbers};
use crate::predicate::{IpTest, OriginTest, ip_bits};
use crate::ruleset::RuleSet;
use crate::{Ignored, LoadTime, OwnerLookup, Pattern, Predicate, RoutePerf};

pub(super) struct Parser<'a> {
    pub(super) lookup: OwnerLookup,
    pub(super) perf: RoutePerf,
    /// Whether a rule needs the interface, the DSCP or the mark of a connection.
    pub(super) ingress: bool,
    /// The application protocols that some rule asks for.
    pub(super) protocols: ProtocolSet,
    pub(super) ignored: Vec<Ignored>,
    /// The setting that switched off some data of the rule being read.
    switched_off: Option<&'static str>,
    data_dir: &'a Path,
    pub(super) geo: GeoData,
    sets: HashMap<String, Arc<RuleSet>>,
}

impl<'a> Parser<'a> {
    pub(super) fn new(data_dir: &'a Path, perf: RoutePerf) -> Self {
        Self {
            data_dir,
            lookup: OwnerLookup::default(),
            perf,
            ingress: false,
            protocols: ProtocolSet::NONE,
            ignored: Vec::new(),
            switched_off: None,
            geo: GeoData::new(perf),
            sets: HashMap::new(),
        }
    }

    pub(super) fn rule(&mut self, line: &str) -> Result<(Predicate, String)> {
        let (rule, target) = self.parse(line, true, 0, false)?;
        Ok((rule, target.to_owned()))
    }

    /// A rule without a target.
    pub(super) fn condition(&mut self, line: &str) -> Result<Predicate> {
        self.parse(line, false, 0, false).map(|(rule, _)| rule)
    }

    /// `None` if the entry is ignored.
    pub(super) fn set_entry(&mut self, line: &str) -> Result<Option<Predicate>> {
        // The set can be a part of a rule that is ignored itself.
        let outer = self.switched_off.take();
        let (rule, _) = self.parse(line, false, 0, true)?;
        let ignored = self.take_ignored(line);
        self.switched_off = outer;
        Ok((!ignored).then_some(rule))
    }

    /// Whether the rule just read has to be left out. Only a whole rule can be: without the
    /// condition, the rest of it would match something else.
    pub(super) fn take_ignored(&mut self, line: &str) -> bool {
        let setting = self.switched_off.take();
        self.ignored.extend(setting.map(|setting| Ignored {
            rule: line.to_owned(),
            setting,
        }));
        setting.is_some()
    }

    /// Stands for a condition without its data. Its rule is left out.
    fn switch_off(&mut self, setting: &'static str) -> Predicate {
        self.switched_off = Some(setting);
        Predicate::Any(Vec::new())
    }

    fn parse<'s>(
        &mut self,
        line: &'s str,
        top: bool,
        depth: usize,
        in_set: bool,
    ) -> Result<(Predicate, &'s str)> {
        ensure!(depth < 64, "logical rules nested too deeply");
        let (kind, rest) = line
            .split_once(',')
            .context("missing rule payload or target")?;
        let kind = kind.trim().to_ascii_uppercase();
        let kind = kind.as_str();
        let Fields {
            value,
            target,
            source,
            no_resolve,
            ..
        } = fields(kind, rest.trim(), top)?;
        let regex = || {
            RegexBuilder::new(value)
                .case_insensitive(true)
                .build()
                .map_err(|_| anyhow::anyhow!("invalid {kind} regex"))
        };
        let rule = match kind {
            "MATCH" => Predicate::Match,
            "DOMAIN" => {
                let name = value.trim_end_matches('.').to_ascii_lowercase();
                ensure!(!name.is_empty(), "empty domain");
                Predicate::Domain(name)
            }
            "DOMAIN-SUFFIX" => {
                let name = value
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                ensure!(!name.is_empty(), "empty domain");
                Predicate::Suffix(name)
            }
            "DOMAIN-KEYWORD" => Predicate::Keyword(value.to_ascii_lowercase()),
            "DOMAIN-REGEX" => Predicate::DomainRegex(regex()?),
            "DOMAIN-WILDCARD" => {
                let name = value.trim_end_matches('.').to_ascii_lowercase();
                let pattern = regex::escape(&name)
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".");
                Predicate::DomainRegex(regex::Regex::new(&format!("^{pattern}$"))?)
            }
            "DST-IP-CIDR" | "DST-IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" => Predicate::Cidr {
                net: crate::canonicalize_ipnet(value.parse()?),
                source,
                no_resolve,
            },
            "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
                // The host bits matter here, so this is not an `IpNet`.
                let (ip, len) = value.split_once('/').context("expected IP/length")?;
                let ip: std::net::IpAddr = ip.trim().parse()?;
                let len: u32 = len.trim().parse()?;
                let max = if ip.is_ipv6() { 128 } else { 32 };
                ensure!(
                    (1..=max).contains(&len),
                    "suffix length must be within 1..={max}"
                );
                let mask = u128::MAX >> (128 - len);
                Predicate::Ip {
                    test: IpTest::Suffix {
                        bits: ip_bits(ip) & mask,
                        mask,
                        v6: ip.is_ipv6(),
                    },
                    source,
                    no_resolve,
                }
            }
            "IP-ASN" | "SRC-IP-ASN" => {
                let numbers = asn_numbers(value)?;
                if self.perf.load_asndata == LoadTime::Off {
                    self.switch_off("load-asndata")
                } else {
                    let db = self.geo.asn_database(self.data_dir)?;
                    Predicate::Ip {
                        test: IpTest::Asn(Asn { db, numbers }),
                        source,
                        no_resolve,
                    }
                }
            }
            "IP-VERSION" => Predicate::Ip {
                test: IpTest::Version6(match value.to_ascii_lowercase().as_str() {
                    "v4" => false,
                    "v6" => true,
                    _ => bail!("IP-VERSION is v4 or v6"),
                }),
                source,
                no_resolve,
            },
            "IN-PORT" => Predicate::Origin(OriginTest::Port(ranges(value)?)),
            "IN-INTERFACE" => {
                self.ingress = true;
                Predicate::Origin(OriginTest::Interface(names(value)?))
            }
            "DSCP" => {
                self.ingress = true;
                let ranges = ranges::<u8>(value)?;
                ensure!(
                    ranges.iter().all(|r| *r.end() < 64),
                    "DSCP must be within 0..=63"
                );
                Predicate::Origin(OriginTest::Dscp(ranges))
            }
            "FWMARK" => {
                self.ingress = true;
                self.lookup.mark = true;
                Predicate::Origin(OriginTest::Mark(ranges_by(value, |mark| {
                    match mark.strip_prefix("0x") {
                        Some(hex) => u32::from_str_radix(hex, 16),
                        None => mark.parse(),
                    }
                })?))
            }
            "GID" => {
                self.lookup.gid = true;
                Predicate::Origin(OriginTest::Gid(ranges(value)?))
            }
            "PROTOCOL" => {
                let protocols = names(&value.to_ascii_lowercase())?
                    .iter()
                    .map(|name| Protocol::parse(name).context("unknown protocol"))
                    .collect::<Result<ProtocolSet>>()?;
                self.protocols = self.protocols | protocols;
                Predicate::Protocol(protocols)
            }
            // `lan` needs no file.
            "DST-GEOIP" | "SRC-GEOIP"
                if self.perf.load_geoip == LoadTime::Off
                    && !value.trim_start_matches('!').eq_ignore_ascii_case("lan") =>
            {
                self.switch_off("load-geoip")
            }
            "DST-GEOIP" | "SRC-GEOIP" => Predicate::GeoIp {
                matcher: self.geo.ip(self.data_dir, value)?,
                source,
                no_resolve,
            },
            "GEOSITE" if self.perf.load_geosite == LoadTime::Off => self.switch_off("load-geosite"),
            "GEOSITE" => {
                let (set, invert) = self.geo.site(self.data_dir, value)?;
                Predicate::GeoSite(set, invert)
            }
            "GEOAPP" => {
                self.lookup.process = true;
                let (set, invert) = self.geo.app(self.data_dir, value)?;
                Predicate::App(set, invert)
            }
            "DST-PORT" | "SRC-PORT" => Predicate::Port {
                ranges: ranges(value)?,
                source,
            },
            "NETWORK" => {
                let network = value.to_ascii_lowercase();
                ensure!(
                    matches!(network.as_str(), "tcp" | "udp" | "icmp"),
                    "invalid network"
                );
                Predicate::Network(network)
            }
            "IN-NAME" => {
                let names: Vec<_> = value.split('/').map(|s| s.trim().to_owned()).collect();
                ensure!(names.iter().all(|s| !s.is_empty()), "empty inbound name");
                Predicate::Inbound(names)
            }
            "IN-MARK" => Predicate::Origin(OriginTest::Label(names(value)?)),
            "IN-USER" => {
                let users: Vec<_> = value.split('/').map(|s| s.trim().to_owned()).collect();
                ensure!(users.iter().all(|s| !s.is_empty()), "empty inbound user");
                Predicate::InboundUser(users)
            }
            "IN-USER-ID" => {
                let ids: Vec<_> = value.split('/').map(|s| s.trim().to_owned()).collect();
                ensure!(ids.iter().all(|s| !s.is_empty()), "empty inbound user id");
                Predicate::InboundUserId(ids)
            }
            "UID" => {
                self.lookup.uid = true;
                Predicate::Uid(ranges(value)?)
            }
            "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
                self.lookup.process = true;
                let pattern = if kind.ends_with("-REGEX") {
                    Pattern::Regex(regex()?)
                } else {
                    Pattern::Exact(value.to_owned())
                };
                Predicate::Process {
                    path: kind.starts_with("PROCESS-PATH"),
                    pattern,
                }
            }
            "AND" | "OR" | "NOT" => {
                let mut children = Vec::new();
                let mut rest = value;
                if kind == "NOT" && !rest.starts_with('(') {
                    children.push(self.parse(rest, false, depth + 1, in_set)?.0);
                } else {
                    loop {
                        let (child, tail) = group(rest)?;
                        children.push(self.parse(child, false, depth + 1, in_set)?.0);
                        if tail.is_empty() {
                            break;
                        }
                        rest = tail
                            .strip_prefix(',')
                            .context("expected comma between conditions")?
                            .trim();
                    }
                }
                let combined = match kind {
                    "AND" => Predicate::All(children),
                    "OR" => Predicate::Any(children),
                    _ => {
                        ensure!(children.len() == 1, "NOT expects one condition");
                        Predicate::Not(Box::new(children.remove(0)))
                    }
                };
                if no_resolve {
                    Predicate::NoResolve(Box::new(combined))
                } else {
                    combined
                }
            }
            "RULE-SET" => {
                ensure!(!in_set, "nested RULE-SET references are unsupported");
                let set = if let Some(set) = self.sets.get(value) {
                    Arc::clone(set)
                } else {
                    let set = Arc::new(RuleSet::load(self.data_dir, value, self)?);
                    self.sets.insert(value.to_owned(), Arc::clone(&set));
                    set
                };
                Predicate::Set { set, no_resolve }
            }
            _ => bail!("unsupported rule type"),
        };
        Ok((rule, target))
    }
}

fn names(value: &str) -> Result<Vec<String>> {
    let names: Vec<_> = value.split('/').map(|s| s.trim().to_owned()).collect();
    ensure!(names.iter().all(|s| !s.is_empty()), "empty name");
    Ok(names)
}

pub(super) struct Fields<'a> {
    pub(super) value: &'a str,
    pub(super) target: &'a str,
    source: bool,
    pub(super) no_resolve: bool,
    pub(super) qos: Option<RuleQos>,
}

/// Split a trailing `,qos=<spec>` off a rule. Regex and Lua rules only accept this explicit
/// form, because their last field is the target.
pub(super) fn split_qos(line: &str) -> Result<(&str, Option<RuleQos>)> {
    if let Some((rest, last)) = line.rsplit_once(',')
        && let Some(spec) = qos_option(last.trim())
    {
        return Ok((rest, Some(RuleQos::parse(spec)?)));
    }
    Ok((line, None))
}

fn qos_option(field: &str) -> Option<&str> {
    let (key, spec) = field.split_once('=')?;
    key.trim().eq_ignore_ascii_case("qos").then(|| spec.trim())
}

pub(super) fn fields<'a>(kind: &str, rest: &'a str, top: bool) -> Result<Fields<'a>> {
    let logic = matches!(kind, "AND" | "OR" | "NOT" | "SUB-RULE");
    let regex = matches!(
        kind,
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    );
    let (rest, mut qos) = if regex && top {
        split_qos(rest)?
    } else {
        (rest, None)
    };
    let (value, tail) = match kind {
        "MATCH" => {
            ensure!(top, "MATCH must be a top-level rule");
            ("", rest)
        }
        _ if logic => {
            let (inner, tail) = group(rest)?;
            let tail = if tail.is_empty() {
                ""
            } else {
                tail.strip_prefix(',')
                    .context("expected comma after group")?
            };
            (inner, tail)
        }
        _ if regex => {
            // Regex quantifiers like {1,3} contain commas.
            if top {
                rest.rsplit_once(',').context("missing regex target")?
            } else {
                (rest, "")
            }
        }
        _ => rest.split_once(',').unwrap_or((rest, "")),
    };
    let value = value.trim();
    ensure!(!value.is_empty() || kind == "MATCH", "empty rule payload");

    let mut fields = tail.split(',').map(str::trim);
    let target = if top {
        fields.next().unwrap_or_default()
    } else {
        ""
    };
    ensure!(!top || !target.is_empty(), "missing rule target");

    let source = kind.starts_with("SRC-");
    let mut no_resolve = false;
    let ip_rule = matches!(
        kind.trim_start_matches("SRC-").trim_start_matches("DST-"),
        "GEOIP" | "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "IP-ASN" | "IP-VERSION"
    );
    if !tail.is_empty() {
        for option in fields {
            match option.to_ascii_lowercase().as_str() {
                "no-resolve" if ip_rule || logic || kind == "RULE-SET" => no_resolve = true,
                _ => {
                    let spec = qos_option(option)
                        .or_else(|| RuleQos::looks_like(option).then_some(option))
                        .filter(|_| top)
                        .context("unexpected rule parameter")?;
                    ensure!(qos.is_none(), "duplicate QoS parameter");
                    qos = Some(RuleQos::parse(spec)?);
                }
            }
        }
    }
    Ok(Fields {
        value,
        target,
        source,
        no_resolve,
        qos,
    })
}

fn ranges<T>(value: &str) -> Result<Vec<RangeInclusive<T>>>
where
    T: std::str::FromStr<Err = std::num::ParseIntError> + Ord,
{
    ranges_by(value, str::parse)
}

fn ranges_by<T: Ord>(
    value: &str,
    parse: impl Fn(&str) -> std::result::Result<T, std::num::ParseIntError>,
) -> Result<Vec<RangeInclusive<T>>> {
    value
        .split('/')
        .map(|range| {
            let (start, end) = range.split_once('-').unwrap_or((range, range));
            let start = parse(start.trim())?;
            let end = parse(end.trim())?;
            ensure!(start <= end, "reversed numeric range");
            Ok(start..=end)
        })
        .collect()
}

// Extract one balanced group, ignoring escaped parentheses and regex character classes.
fn group(input: &str) -> Result<(&str, &str)> {
    ensure!(input.starts_with('('), "expected '('");
    let mut depth = 0;
    let mut escaped = false;
    let mut class = false;
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '(' if !class => depth += 1,
            ')' if !class => {
                depth -= 1;
                if depth == 0 {
                    return Ok((input[1..index].trim(), input[index + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    bail!("unclosed rule group")
}
