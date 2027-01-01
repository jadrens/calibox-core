//! Route rules without a target, matched against DNS names and answers.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use calibox_sniffer::ProtocolSet;

use crate::domain_set::Labels;
use crate::parser::Parser;
use crate::predicate::prepare_flow;
use crate::{
    Block, Context, Entry, Flow, MatchOutcome, Owner, OwnerLookup, Predicate, RoutePerf, Router,
    Rule,
};

/// Finds the first rule that matches a name and one address of its answer.
pub type DnsMatcher = Arc<dyn Fn(&str, Option<IpAddr>) -> Option<usize> + Send + Sync>;

/// Compile rules such as `GEOSITE,cn` or `AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))`.
///
/// The result gives the index of the first rule that matches a queried name and, unless
/// `domain_only`, one address of its answer. Without an address, only rules that match the name
/// whatever its address count, so `NOT,((DST-GEOIP,CN))` does not match. Conditions on the
/// connection, such as ports or processes, are errors: a lookup has none.
pub fn dns_matcher(
    rules: &[String],
    data_dir: &Path,
    domain_only: bool,
    perf: RoutePerf,
) -> Result<DnsMatcher> {
    let mut parser = Parser::new(data_dir, dns_perf(perf));
    let rules = rules
        .iter()
        .enumerate()
        .map(|(index, line)| {
            parser
                .condition(line.trim())
                .and_then(|rule| check(&rule, domain_only).map(|()| rule))
                .with_context(|| format!("rule {} {line:?}", index + 1))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Arc::new(move |host, ip| {
        with_flow(host, ip, |flow| {
            rules.iter().position(|rule| match ip {
                Some(_) => rule.eval(flow, false) == MatchOutcome::Matched,
                None => rule.known(flow) == Some(true),
            })
        })
    }))
}

/// The first queries need the data anyway, so it is loaded at the start.
fn dns_perf(perf: RoutePerf) -> RoutePerf {
    RoutePerf {
        geoip_low_mem: perf.geoip_low_mem,
        geosite_low_mem: perf.geosite_low_mem,
        ..RoutePerf::default()
    }
}

/// Compile the rules of `dns-route`: route rules that only have domain conditions, and `MATCH`.
pub fn dns_router(rules: &[String], data_dir: &Path, perf: RoutePerf) -> Result<Router> {
    let perf = RoutePerf {
        route_cache_max: 0,
        ..dns_perf(perf)
    };
    let router = Router::new_with_perf(rules, data_dir, perf)?;
    ensure!(
        router.rules.entries.len() == rules.len(),
        "comments, empty rules and SLOT are not supported here"
    );
    for (index, entry) in router.rules.entries.iter().enumerate() {
        check_entry(entry).with_context(|| format!("rule {} {:?}", index + 1, rules[index]))?;
    }
    Ok(router)
}

fn check_entry((rule, _): &Entry) -> Result<()> {
    match rule {
        Rule::Static(Predicate::Match) => Ok(()),
        Rule::Static(rule) => check(rule, true),
        Rule::Script(_) => bail!("LUA is not supported here"),
        Rule::Sub(condition, rules) => {
            check(condition, true)?;
            rules
                .entries
                .iter()
                .try_for_each(check_entry)
                .context("SUB-RULE file")
        }
    }
}

fn domain_target<'a>(rules: &'a Block, flow: &Flow<'_>) -> Option<&'a str> {
    // Rules for processes depend on something else.
    let hit = rules.domain_hit(flow);
    let others = rules.rest.iter().copied().take_while(|index| *index < hit);
    let found = others
        .map(|index| &rules.entries[index])
        .find_map(|(rule, info)| match rule {
            Rule::Static(rule) if rule.known(flow) == Some(true) => Some(info.target.as_str()),
            Rule::Sub(condition, rules) if condition.known(flow) == Some(true) => {
                domain_target(rules, flow)
            }
            _ => None,
        });
    found.or_else(|| rules.entries.get(hit).map(|(_, info)| info.target.as_str()))
}

impl Router {
    /// The target of the first rule that matches every connection to `domain`. Rules that also
    /// depend on something else, such as the address or the process, are skipped.
    pub fn domain_target(&self, domain: &str) -> Option<&str> {
        with_flow(domain, None, |flow| domain_target(&self.rules, flow))
    }
}

/// Loads data in place when it is needed for the first time.
fn with_flow<T>(host: &str, ip: Option<IpAddr>, f: impl Fn(&Flow<'_>) -> T) -> T {
    let ctx = Context {
        host: host.to_owned(),
        ip,
        source: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        port: 0,
        inbound: String::new(),
        user: None,
        user_id: None,
        network: String::new(),
        process: None,
        origin: Default::default(),
    };
    let (domain, ip) = prepare_flow(&ctx);
    let load = Cell::new(None);
    let flow = Flow {
        ctx: &ctx,
        host: &ctx.host,
        owner: &Owner::default(),
        known: OwnerLookup::ALL,
        detected: ProtocolSet::ALL,
        protocol: ProtocolSet::NONE,
        domain_pending: false,
        labels: &domain.as_deref().map(Labels::new).unwrap_or_default(),
        domain: domain.as_deref(),
        ip,
        resolved: true,
        asn: &Cell::new(None),
        load: &load,
    };
    loop {
        let result = f(&flow);
        let Some(needed) = load.take() else {
            return result;
        };
        if let Err(error) = needed.run() {
            tracing::warn!(error = %format!("{error:#}"), "rules for DNS do not match");
            return result;
        }
    }
}

fn check(rule: &Predicate, domain_only: bool) -> Result<()> {
    let check_all = |rules: &[Predicate]| rules.iter().try_for_each(|r| check(r, domain_only));
    match rule {
        Predicate::Domain(_)
        | Predicate::Suffix(_)
        | Predicate::Keyword(_)
        | Predicate::DomainRegex(_)
        | Predicate::GeoSite(..) => Ok(()),
        Predicate::Cidr { source: false, .. }
        | Predicate::GeoIp { source: false, .. }
        | Predicate::Ip { source: false, .. }
            if !domain_only =>
        {
            Ok(())
        }
        Predicate::All(rules) | Predicate::Any(rules) => check_all(rules),
        Predicate::Not(rule) | Predicate::NoResolve(rule) => check(rule, domain_only),
        Predicate::Set { set, .. } if !(domain_only && set.has_addresses()) => {
            check_all(set.classical())
        }
        _ if domain_only => bail!("only domain conditions are supported here"),
        _ => bail!("only domain and destination IP conditions apply to a DNS answer"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(rules: &[&str], dir: &Path) -> Result<impl Fn(&str, &str) -> bool + use<>> {
        let rules: Vec<_> = rules.iter().map(|s| s.to_string()).collect();
        let matcher = dns_matcher(&rules, dir, false, RoutePerf::default())?;
        Ok(move |host: &str, ip: &str| matcher(host, Some(ip.parse().unwrap())).is_some())
    }

    #[test]
    fn rules_match_the_queried_name_and_the_address() {
        let dir = tempfile::tempdir().unwrap();
        // GeoIPList { GeoIP { code: "CN", cidr: 198.51.0.0/16 } }
        let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc6\x33\x00\x00\x10\x10";
        std::fs::write(dir.path().join("geoip.dat"), geoip).unwrap();
        std::fs::write(
            dir.path().join("bad.yaml"),
            "payload: ['203.0.113.0/24', '+.bad.example']",
        )
        .unwrap();
        let hits = compile(
            &[
                "AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))",
                "DST-IP-CIDR,0.0.0.0/8",
                "RULE-SET,bad.yaml",
            ],
            dir.path(),
        )
        .unwrap();
        assert!(hits("www.Example.com.", "198.51.100.1"));
        assert!(!hits("www.example.com.", "192.0.2.1"));
        assert!(!hits("www.example.net.", "198.51.100.1"));
        assert!(hits("www.example.net.", "0.0.0.0"));
        assert!(hits("www.example.net.", "::ffff:0.1.2.3"));
        assert!(hits("www.example.net.", "203.0.113.5"));
        assert!(hits("a.bad.example.", "192.0.2.1"));

        let hits = compile(
            &["AND,((DOMAIN,a.example),(NOT,((DST-GEOIP,CN))))"],
            dir.path(),
        )
        .unwrap();
        assert!(hits("a.example", "192.0.2.1") && !hits("a.example", "198.51.100.1"));
    }

    #[test]
    fn without_an_address_only_rules_that_settle_the_name_match() {
        let dir = tempfile::tempdir().unwrap();
        // GeoIPList { GeoIP { code: "CN", cidr: 198.51.0.0/16 } }
        let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc6\x33\x00\x00\x10\x10";
        std::fs::write(dir.path().join("geoip.dat"), geoip).unwrap();
        std::fs::write(
            dir.path().join("mixed.yaml"),
            "payload: ['+.set.example', '10.0.0.0/8']",
        )
        .unwrap();
        let rules = [
            "DST-GEOIP,CN",
            "DST-GEOIP,!LAN",
            "NOT,((DST-GEOIP,CN))",
            "AND,((DOMAIN,and.example),(DST-GEOIP,CN))",
            "AND,((DOMAIN,and.example),(NOT,((DST-GEOIP,CN))))",
            "DOMAIN,ad.example",
            "OR,((DOMAIN,or.example),(DST-GEOIP,CN))",
            "RULE-SET,mixed.yaml",
        ]
        .map(str::to_owned);
        let matcher = dns_matcher(&rules, dir.path(), false, RoutePerf::default()).unwrap();
        for (host, rule) in [
            ("ad.example.", Some(5)),
            ("or.example.", Some(6)),
            ("www.set.example.", Some(7)),
            ("and.example.", None),
            ("www.example.", None),
        ] {
            assert_eq!(matcher(host, None), rule, "{host}");
        }
    }

    #[test]
    fn every_documented_type_works() {
        let dir = tempfile::tempdir().unwrap();
        // CN: 198.51.0.0/16 and the suffix cn.example
        let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc6\x33\x00\x00\x10\x10";
        let geosite = b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0acn.example";
        std::fs::write(dir.path().join("geoip.dat"), geoip).unwrap();
        std::fs::write(dir.path().join("geosite.dat"), geosite).unwrap();
        std::fs::write(
            dir.path().join("set.yaml"),
            "payload: ['DOMAIN,www.cn.example']",
        )
        .unwrap();
        // Each rule matches the first answer and, except `!LAN`, not the second.
        let yes = ("www.cn.example.", "198.51.100.1");
        let no = ("www.example.org.", "192.0.2.1");
        for rule in [
            "DOMAIN,www.cn.example",
            "DOMAIN-SUFFIX,cn.example",
            "DOMAIN-KEYWORD,cn.ex",
            r"DOMAIN-REGEX,^w{1,3}\.cn\.",
            "DOMAIN-WILDCARD,w?w.*.example",
            "GEOSITE,cn",
            "DST-IP-CIDR,198.51.100.0/24",
            "DST-IP-CIDR,198.51.100.0/24,no-resolve",
            "DST-GEOIP,CN",
            "DST-GEOIP,!LAN",
            "IP-SUFFIX,0.0.100.1/16",
            "RULE-SET,set.yaml",
            "AND,((GEOSITE,cn),(DST-GEOIP,CN))",
            "OR,((DOMAIN,x.example),(DST-GEOIP,CN))",
            "NOT,((DOMAIN-SUFFIX,example.org))",
        ] {
            let hits = compile(&[rule], dir.path()).unwrap();
            assert!(hits(yes.0, yes.1), "{rule}");
            assert_eq!(hits(no.0, no.1), rule == "DST-GEOIP,!LAN", "{rule}");
        }
        let hits = compile(&["DST-IP-CIDR6,2001:db8::/32"], dir.path()).unwrap();
        assert!(hits("a.example", "2001:db8::1") && !hits("a.example", "2001:db9::1"));
    }

    #[test]
    fn conditions_without_meaning_for_an_answer_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "MATCH",
            "0.0.0.0/8",
            "DST-IP-CIDR,0.0.0.0/8,REJECT",
            "SRC-IP-CIDR,0.0.0.0/8",
            "DST-PORT,53",
            "IN-PORT,53",
            "PROTOCOL,dns",
            "SUB-RULE,(DOMAIN,a.example),x",
            "NOT,((NETWORK,UDP))",
            "AND,((DOMAIN,a.example),(PROCESS-NAME,curl))",
            "LUA,x.lua",
            "",
        ] {
            assert!(compile(&[bad], dir.path()).is_err(), "{bad}");
        }
    }

    #[test]
    fn domain_target_skips_rules_that_need_more_than_the_domain() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("mixed.yaml"),
            "payload: ['+.set.example', '10.0.0.0/8']",
        )
        .unwrap();
        let rules = [
            "DST-PORT,53,a",
            "NOT,((DST-PORT,53)),a",
            "DST-IP-CIDR,0.0.0.0/0,a",
            "AND,((DOMAIN,port.example),(DST-PORT,443)),a",
            "OR,((DOMAIN,or.example),(DST-PORT,443)),b",
            "NOT,((OR,((DOMAIN-SUFFIX,example),(DST-PORT,443)))),a",
            "RULE-SET,mixed.yaml,c",
            "NOT,((RULE-SET,mixed.yaml)),a",
            "NOT,((AND,((DOMAIN-SUFFIX,example),(PROCESS-NAME,x)))),d",
            "MATCH,e",
        ]
        .map(str::to_owned);
        let router = Router::new(&rules, dir.path()).unwrap();
        for (domain, target) in [
            ("or.example.", "b"),
            ("www.SET.example", "c"),
            ("www.example.org", "d"),
            ("port.example", "e"),
        ] {
            assert_eq!(router.domain_target(domain), Some(target), "{domain}");
        }
        assert_eq!(
            Router::new(&rules[..4], dir.path())
                .unwrap()
                .domain_target("x.org"),
            None
        );
    }

    #[test]
    fn dns_router_only_accepts_domain_rules() {
        let dir = tempfile::tempdir().unwrap();
        let compile = |rule: &str| dns_router(&[rule.to_owned()], dir.path(), RoutePerf::default());
        for rule in [
            "DOMAIN-SUFFIX,cn,DIRECT",
            "NOT,((DOMAIN,a.example)),x",
            "MATCH,x",
        ] {
            assert!(compile(rule).is_ok(), "{rule}");
        }
        for rule in [
            "DST-IP-CIDR,10.0.0.0/8,x",
            "DST-PORT,53,x",
            "AND,((DOMAIN,a.example),(NETWORK,UDP)),x",
            "DOMAIN,a.example",
            "SLOT,x",
            "",
        ] {
            assert!(compile(rule).is_err(), "{rule}");
        }
    }

    #[test]
    fn domain_only_rules() {
        let dir = tempfile::tempdir().unwrap();
        // GeoSiteList { GeoSite { code: "CN", domain: suffix cn.example } }
        let geosite = b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0acn.example";
        std::fs::write(dir.path().join("geosite.dat"), geosite).unwrap();
        std::fs::write(dir.path().join("names.yaml"), "payload: ['+.cn.example']").unwrap();
        std::fs::write(
            dir.path().join("mixed.yaml"),
            "payload: ['a.example', '10.0.0.0/8']",
        )
        .unwrap();
        let compile =
            |rule: &str| dns_matcher(&[rule.to_owned()], dir.path(), true, RoutePerf::default());
        for rule in [
            "DOMAIN,www.cn.example",
            "DOMAIN-SUFFIX,cn.example",
            "DOMAIN-KEYWORD,cn.ex",
            r"DOMAIN-REGEX,^w{1,3}\.cn\.",
            "DOMAIN-WILDCARD,w?w.*.example",
            "GEOSITE,CN",
            "RULE-SET,names.yaml",
            "AND,((GEOSITE,cn),(NOT,((DOMAIN,x.cn.example))))",
            "OR,((DOMAIN,x.example),(GEOSITE,cn))",
        ] {
            let matches = compile(rule).unwrap();
            assert!(matches("WWW.cn.example.", None).is_some(), "{rule}");
            assert!(matches("www.example.org.", None).is_none(), "{rule}");
        }
        for bad in [
            "DST-IP-CIDR,10.0.0.0/8",
            "DST-GEOIP,CN",
            "AND,((GEOSITE,cn),(DST-GEOIP,CN))",
            "RULE-SET,mixed.yaml",
            "DST-PORT,53",
            "GEOSITE,missing",
        ] {
            assert!(compile(bad).is_err(), "{bad}");
        }
    }
}
