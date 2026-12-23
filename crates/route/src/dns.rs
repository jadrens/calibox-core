//! Route rules without a target, matched against DNS names and answers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};

use crate::parser::Parser;
use crate::predicate::prepare_flow;
use crate::{Context, Flow, MatchOutcome, Predicate, RoutePerf};

/// Compile rules such as `GEOSITE,cn` or `AND,((DOMAIN-SUFFIX,example.com),(GEOIP,CN))`.
///
/// The result tells whether any rule matches a queried name and, unless `domain_only`, one
/// address of its answer. Conditions on the connection, such as ports or processes, are errors:
/// a lookup has none.
pub fn dns_matcher(
    rules: &[String],
    data_dir: &Path,
    domain_only: bool,
) -> Result<Arc<dyn Fn(&str, Option<IpAddr>) -> bool + Send + Sync>> {
    let mut parser = Parser::new(data_dir, RoutePerf::default());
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
        };
        let (domain, ip) = prepare_flow(&ctx);
        let flow = Flow {
            name: None,
            uid: None,
            ctx: &ctx,
            domain: domain.as_deref(),
            ip,
            resolved: true,
        };
        rules
            .iter()
            .any(|rule| rule.eval(&flow, false) == MatchOutcome::Matched)
    }))
}

fn check(rule: &Predicate, domain_only: bool) -> Result<()> {
    let check_all = |rules: &[Predicate]| rules.iter().try_for_each(|r| check(r, domain_only));
    match rule {
        Predicate::Domain(_)
        | Predicate::Suffix(_)
        | Predicate::Keyword(_)
        | Predicate::DomainRegex(_)
        | Predicate::GeoSite(..) => Ok(()),
        Predicate::Cidr { source: false, .. } | Predicate::GeoIp { source: false, .. }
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
        let matcher = dns_matcher(&rules, dir, false)?;
        Ok(move |host: &str, ip: &str| matcher(host, Some(ip.parse().unwrap())))
    }

    #[test]
    fn rules_match_the_queried_name_and_the_address() {
        let dir = tempfile::tempdir().unwrap();
        // GeoIPList { GeoIP { code: "CN", cidr: 198.51.0.0/16 } }
        let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc6\x33\x00\x00\x10\x10";
        std::fs::write(dir.path().join("geoip.dat"), geoip).unwrap();
        std::fs::write(dir.path().join("bad.yaml"), "payload: ['203.0.113.0/24', '+.bad.example']")
            .unwrap();
        let hits = compile(
            &[
                "AND,((DOMAIN-SUFFIX,example.com),(GEOIP,CN))",
                "IP-CIDR,0.0.0.0/8",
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

        let hits = compile(&["AND,((DOMAIN,a.example),(NOT,((GEOIP,CN))))"], dir.path()).unwrap();
        assert!(hits("a.example", "192.0.2.1") && !hits("a.example", "198.51.100.1"));
    }

    #[test]
    fn every_documented_type_works() {
        let dir = tempfile::tempdir().unwrap();
        // CN: 198.51.0.0/16 and the suffix cn.example
        let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc6\x33\x00\x00\x10\x10";
        let geosite = b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0acn.example";
        std::fs::write(dir.path().join("geoip.dat"), geoip).unwrap();
        std::fs::write(dir.path().join("geosite.dat"), geosite).unwrap();
        std::fs::write(dir.path().join("set.yaml"), "payload: ['DOMAIN,www.cn.example']").unwrap();
        // Each rule matches the first answer and, except `!LAN`, not the second.
        let yes = ("www.cn.example.", "198.51.100.1");
        let no = ("www.example.org.", "192.0.2.1");
        for rule in [
            "DOMAIN,www.cn.example",
            "DOMAIN-SUFFIX,cn.example",
            "DOMAIN-KEYWORD,cn.ex",
            r"DOMAIN-REGEX,^w{1,3}\.cn\.",
            "GEOSITE,cn",
            "IP-CIDR,198.51.100.0/24",
            "IP-CIDR,198.51.100.0/24,no-resolve",
            "GEOIP,CN",
            "GEOIP,!LAN",
            "RULE-SET,set.yaml",
            "AND,((GEOSITE,cn),(GEOIP,CN))",
            "OR,((DOMAIN,x.example),(GEOIP,CN))",
            "NOT,((DOMAIN-SUFFIX,example.org))",
        ] {
            let hits = compile(&[rule], dir.path()).unwrap();
            assert!(hits(yes.0, yes.1), "{rule}");
            assert_eq!(hits(no.0, no.1), rule == "GEOIP,!LAN", "{rule}");
        }
        let hits = compile(&["IP-CIDR6,2001:db8::/32"], dir.path()).unwrap();
        assert!(hits("a.example", "2001:db8::1") && !hits("a.example", "2001:db9::1"));
    }

    #[test]
    fn conditions_without_meaning_for_an_answer_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "MATCH",
            "0.0.0.0/8",
            "IP-CIDR,0.0.0.0/8,REJECT",
            "SRC-IP-CIDR,0.0.0.0/8",
            "DST-PORT,53",
            "NOT,((NETWORK,UDP))",
            "AND,((DOMAIN,a.example),(PROCESS-NAME,curl))",
            "LUA,x.lua",
            "",
        ] {
            assert!(compile(&[bad], dir.path()).is_err(), "{bad}");
        }
    }

    #[test]
    fn domain_only_rules() {
        let dir = tempfile::tempdir().unwrap();
        // GeoSiteList { GeoSite { code: "CN", domain: suffix cn.example } }
        let geosite = b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0acn.example";
        std::fs::write(dir.path().join("geosite.dat"), geosite).unwrap();
        std::fs::write(dir.path().join("names.yaml"), "payload: ['+.cn.example']").unwrap();
        std::fs::write(dir.path().join("mixed.yaml"), "payload: ['a.example', '10.0.0.0/8']")
            .unwrap();
        let compile = |rule: &str| dns_matcher(&[rule.to_owned()], dir.path(), true);
        for rule in [
            "DOMAIN,www.cn.example",
            "DOMAIN-SUFFIX,cn.example",
            "DOMAIN-KEYWORD,cn.ex",
            r"DOMAIN-REGEX,^w{1,3}\.cn\.",
            "GEOSITE,CN",
            "RULE-SET,names.yaml",
            "AND,((GEOSITE,cn),(NOT,((DOMAIN,x.cn.example))))",
            "OR,((DOMAIN,x.example),(GEOSITE,cn))",
        ] {
            let matches = compile(rule).unwrap();
            assert!(matches("WWW.cn.example.", None), "{rule}");
            assert!(!matches("www.example.org.", None), "{rule}");
        }
        for bad in [
            "IP-CIDR,10.0.0.0/8",
            "GEOIP,CN",
            "AND,((GEOSITE,cn),(GEOIP,CN))",
            "RULE-SET,mixed.yaml",
            "DST-PORT,53",
            "GEOSITE,missing",
        ] {
            assert!(compile(bad).is_err(), "{bad}");
        }
    }
}
