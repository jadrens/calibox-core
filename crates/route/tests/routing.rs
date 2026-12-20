use std::collections::HashMap;
use std::fs;
use std::path::Path;

use calibox_route::{Context, Router};
use maxminddb_writer::{Database, paths::IpAddrWithMask};
use prost::Message;
use tempfile::tempdir;

#[test]
fn public_contract_v1() -> anyhow::Result<()> {
    let new: fn(&[String], &Path) -> anyhow::Result<Router> = Router::new;
    let select: fn(&Router, &Context) -> Option<String> = Router::select;
    let targets: fn(&Router) -> Vec<String> = Router::targets;
    fn shared<T: Send + Sync>() {}
    shared::<Router>();
    let config = serde_json::json!({
        "route": [
            "IP-CIDR,0.0.0.0/0,known",
            "DOMAIN,restored.invalid,domain",
            "MATCH,default",
            "PROCESS-NAME,editor,late",
            "NETWORK,UDP,domain"
        ]
    });
    let rules: Vec<String> = serde_json::from_value(config["route"].clone())?;
    let r = new(&rules, Path::new("."))?;
    let ctx = Context {
        host: String::from("restored.invalid"),
        ip: None::<std::net::IpAddr>,
        source: "192.0.2.22:40001".parse::<std::net::SocketAddr>()?,
        port: 443_u16,
        inbound: String::from("mixed"),
        user: None::<String>,
        user_id: None::<String>,
        network: String::from("tcp"),
        process: None::<std::path::PathBuf>,
    };
    assert_eq!(select(&r, &ctx).as_deref(), Some("domain"));
    assert_eq!(targets(&r), ["known", "domain", "default", "late"]);
    assert_eq!(select(&new(&[], Path::new("."))?, &ctx), None);
    Ok(())
}

#[test]
fn parse_errors_omit_rule_contents() {
    for line in [
        "DOMAIN-REGEX,[private-marker,policy",
        "MATCH,private-marker,extra",
        "RULE-SET,private-marker,policy",
    ] {
        let err = Router::new(&[line.into()], Path::new(".")).err().unwrap();
        assert!(!format!("{err:#}").contains("private-marker"));
    }
}

fn context(host: &str) -> Context {
    Context {
        host: host.into(),
        ip: None,
        source: "192.0.2.11:4567".parse().unwrap(),
        port: 443,
        inbound: "socks".into(),
        user: None,
        user_id: None,
        network: "tcp".into(),
        process: None,
    }
}

fn router(rules: &[&str], dir: &Path) -> Router {
    Router::new(
        &rules.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
        dir,
    )
    .unwrap()
}

#[test]
fn ordered_domains_and_targets() {
    let r = router(
        &[
            "DOMAIN,Api.Example.com,one",
            "DOMAIN-SUFFIX,example.com,two",
            r"DOMAIN-REGEX,^svc[0-9]{1,3}\.org$,one",
            "DOMAIN-KEYWORD,ample,three",
            "MATCH,fallback",
        ],
        Path::new("."),
    );
    assert_eq!(r.targets(), ["one", "two", "three", "fallback"]);
    for (host, expected) in [
        ("API.example.com.", "one"),
        ("example.com", "two"),
        ("x.example.com", "two"),
        ("notexample.com", "three"),
        ("svc12.org", "one"),
        ("svc1234.org", "fallback"),
    ] {
        assert_eq!(
            r.select(&context(host)).as_deref(),
            Some(expected),
            "{host}"
        );
    }
}

#[test]
fn nested_conditions_keep_domain_and_ip_independent() {
    let r = router(
        &[
            "AND,((NETWORK,TCP),(IN-NAME,http/socks),(SRC-IP-CIDR,192.0.2.0/24),(SRC-PORT,4567-4570),(DST-PORT,80/420-443),(OR,((DOMAIN,ok.test),(IP-CIDR,203.0.113.0/24,no-resolve))),(NOT,((PROCESS-NAME,deny)))),ok",
            "IP-CIDR6,2001:db8::/32,v6,no-resolve",
            "GEOIP,LAN,local",
        ],
        Path::new("."),
    );
    let mut ctx = context("unresolved.invalid");
    assert_eq!(r.select(&ctx), None);
    ctx.ip = Some("203.0.113.44".parse().unwrap());
    assert_eq!(r.select(&ctx).as_deref(), Some("ok"));
    ctx.process = Some("/bin/Deny".into());
    assert_eq!(r.select(&ctx), None);
    ctx.process = None;
    ctx.ip = None;
    ctx.host = "ok.test".into();
    assert_eq!(r.select(&ctx).as_deref(), Some("ok"));
    ctx.port = 444;
    assert_eq!(r.select(&ctx), None);
    assert_eq!(r.select(&context("2001:db8::1")).as_deref(), Some("v6"));
    assert_eq!(r.select(&context("127.0.0.1")).as_deref(), Some("local"));
}

#[test]
fn process_and_nested_regex() {
    let r = router(
        &[
            r"AND,((PROCESS-PATH,/Opt/bin/App123),(PROCESS-NAME,APP123),(PROCESS-PATH-REGEX,^/opt/(bin|sbin)/),(PROCESS-NAME-REGEX,^app[0-9]{1,3}$),(DOMAIN-REGEX,^(a|b)[)]?\.test$)),hit",
        ],
        Path::new("."),
    );
    let mut ctx = context("a.test");
    assert_eq!(r.select(&ctx), None);
    ctx.process = Some("/opt/bin/app123".into());
    assert_eq!(r.select(&ctx).as_deref(), Some("hit"));
    ctx.process = Some("/other/app123".into());
    assert_eq!(r.select(&ctx), None);
}

#[test]
fn local_providers_and_plain_text() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("sites.yaml"), "payload:\n  - '+.example.com'\n  - '*.test'\n  - 'exact.org'\n  - 'AND,((NETWORK,udp),(DST-PORT,53))'\n").unwrap();
    fs::write(
        dir.path().join("ips.list"),
        "# comment\n203.0.113.0/24\n2001:db8::/32\nDOMAIN,special.org\n",
    )
    .unwrap();
    let r = router(
        &[
            "RULE-SET,sites,first",
            "RULE-SET,ips.list,second,no-resolve",
        ],
        dir.path(),
    );
    dir.close().unwrap();
    for host in ["example.com", "abc.example.com", "foo.test", "exact.org"] {
        assert_eq!(r.select(&context(host)).as_deref(), Some("first"));
    }
    for host in ["foo.bar.test", "abc.exact.org", "test"] {
        assert_eq!(r.select(&context(host)), None);
    }
    for host in ["203.0.113.123", "2001:db8::f", "special.org"] {
        assert_eq!(r.select(&context(host)).as_deref(), Some("second"));
    }
    let mut dns = context("unused");
    dns.network = "udp".into();
    dns.port = 53;
    assert_eq!(r.select(&dns).as_deref(), Some("first"));
}

#[test]
fn invalid_rules_report_the_index() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("loop.txt"), "RULE-SET,loop.txt").unwrap();
    for rule in [
        "MATCH,",
        "DOMAIN,,x",
        "NETWORK,xyz,x",
        "DOMAIN,foo,x,extra",
        "DOMAIN-REGEX,[,x",
        "IP-CIDR,10.0.0.1/64,x",
        "SRC-PORT,65536,x",
        "DST-PORT,3-1,x",
        "NOT,((NETWORK,TCP),(NETWORK,UDP)),x",
        "OR,(),x",
        "AND,((NETWORK,TCP),x",
        "AND,((DOMAIN,foo,target)),x",
        "RULE-SET,loop.txt,x",
        "GEOSITE,missing,x",
        "GEOIP,missing,x",
        "INVALID,x,y",
    ] {
        let result = Router::new(&["MATCH,first".into(), rule.into()], dir.path());
        assert!(
            result
                .err()
                .is_some_and(|e| e.to_string().contains("rule 2")),
            "{rule}"
        );
    }
}

// Independent wire fixtures. Each group contains encoded CIDR or Domain messages.
#[derive(Message)]
struct List {
    #[prost(message, repeated, tag = "1")]
    groups: Vec<Group>,
}

#[derive(Message)]
struct Group {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(bytes, repeated, tag = "2")]
    records: Vec<Vec<u8>>,
    #[prost(bool, tag = "3")]
    reverse: bool,
}

#[test]
fn geoip_dat_v4_v6_and_reverse() {
    let dir = tempdir().unwrap();
    let mut v6 = vec![10, 16, 0x20, 0x01, 0x0d, 0xb8];
    v6.extend([0; 12]);
    v6.extend([16, 32]);
    let v4 = vec![10, 4, 203, 0, 113, 0, 16, 24];
    let list = List {
        groups: vec![
            Group {
                code: "XX".into(),
                records: vec![v6, v4.clone()],
                reverse: false,
            },
            Group {
                code: "OTHER".into(),
                records: vec![v4],
                reverse: true,
            },
        ],
    };
    fs::write(dir.path().join("GeoIP.dat"), list.encode_to_vec()).unwrap();
    let r = router(
        &["GEOIP,xx,yes,no-resolve", "GEOIP,other,reverse"],
        dir.path(),
    );
    for host in ["2001:db8::f", "203.0.113.64"] {
        assert_eq!(r.select(&context(host)).as_deref(), Some("yes"));
    }
    assert_eq!(
        r.select(&context("198.51.100.1")).as_deref(),
        Some("reverse")
    );
    assert_eq!(r.select(&context("unresolved.invalid")), None);
    let r = router(&["GEOIP,!xx,other", "SRC-GEOIP,other,source"], dir.path());
    assert_eq!(
        r.select(&context("203.0.113.40")).as_deref(),
        Some("source")
    );
    assert_eq!(r.select(&context("198.51.100.1")).as_deref(), Some("other"));
}

#[test]
fn geosite_dat_types_and_attributes() {
    let dir = tempdir().unwrap();
    let domain = |kind, name: &str, attr| {
        let mut record = vec![8, kind, 18, name.len() as u8];
        record.extend(name.as_bytes());
        if attr {
            record.extend([26, 6, 10, 2, b'C', b'N', 16, 1]);
        }
        record
    };
    let list = List {
        groups: vec![Group {
            code: "VIDEO".into(),
            records: vec![
                domain(0, "clip", false),
                domain(1, r"^api\d+\.org$", true),
                domain(2, "sample.org", true),
                domain(3, "only.test", false),
            ],
            reverse: false,
        }],
    };
    fs::write(dir.path().join("geosite.dat"), list.encode_to_vec()).unwrap();
    let r = router(
        &[
            "GEOSITE,video@cn@!ads,filtered",
            "GEOSITE,video@!cn,rest",
            "GEOSITE,!video,outside",
        ],
        dir.path(),
    );
    for (host, expected) in [
        ("api12.org", "filtered"),
        ("a.Sample.org", "filtered"),
        ("only.test", "rest"),
        ("clips.example", "rest"),
        ("sub.only.test", "outside"),
        ("notsample.org", "outside"),
    ] {
        assert_eq!(
            r.select(&context(host)).as_deref(),
            Some(expected),
            "{host}"
        );
    }
    assert_eq!(r.select(&context("192.0.2.1")), None);
}

#[test]
fn mmdb_country_formats() {
    let dir = tempdir().unwrap();
    for kind in ["GeoLite2-Country", "sing-geoip", "Meta-geoip0"] {
        let mut db = Database::default();
        db.metadata.database_type = kind.to_owned();
        let record = match kind {
            "sing-geoip" => db.insert_value("xx"),
            "Meta-geoip0" => db.insert_value(vec!["other", "xx"]),
            _ => db.insert_value(HashMap::from([(
                "country",
                HashMap::from([("iso_code", "XX")]),
            )])),
        }
        .unwrap();
        db.insert_node("203.0.113.0/24".parse::<IpAddrWithMask>().unwrap(), record);
        db.write_to(fs::File::create(dir.path().join("Country.mmdb")).unwrap())
            .unwrap();
        let r = router(&["GEOIP,XX,match"], dir.path());
        assert_eq!(
            r.select(&context("203.0.113.7")).as_deref(),
            Some("match"),
            "{kind}"
        );
        assert_eq!(r.select(&context("192.0.2.1")), None);
    }
}

#[test]
fn android_process_name_is_independent_of_executable_and_uid() {
    use calibox_route::OwnerLookup;
    let dir = tempdir().unwrap();
    let mut ctx = context("app.example");
    ctx.process = Some("/system/bin/app_process64".into());
    let runtime = router(
        &[
            "PROCESS-NAME,app_process64,generic",
            "PROCESS-PATH,/system/bin/app_process64,path",
        ],
        dir.path(),
    );
    assert_eq!(
        runtime.select_with_owner(&ctx, None, Some(2000)).as_deref(),
        Some("path")
    );
    let uid = router(&["UID,1000/100000-120000,profile"], dir.path());
    assert_eq!(uid.owner_lookup(), OwnerLookup::Uid);
    assert_eq!(uid.select(&ctx), None);
    assert_eq!(
        uid.select_with_owner(&ctx, None, Some(110001)).as_deref(),
        Some("profile")
    );
    assert_eq!(uid.select_with_owner(&ctx, None, Some(1001)), None);
    for invalid in [
        "UID,2-1,profile",
        "UID,4294967296,profile",
        "UID,1/,profile",
    ] {
        assert!(Router::new(&[invalid.into()], dir.path()).is_err());
    }
    let path = dir.path().join("apps.list");
    fs::write(&path, "example.org\n").unwrap();
    let rules = ["RULE-SET,apps.list,selected", "UID,2000,other"];
    assert_eq!(
        router(&rules[..1], dir.path()).owner_lookup(),
        OwnerLookup::None
    );
    fs::write(&path, r"AND,((PROCESS-NAME,org.calibox.test:worker),(PROCESS-NAME-REGEX,^org\.calibox\.test:),(PROCESS-PATH,/system/bin/app_process64),(UID,2000))").unwrap();
    let r = router(&rules, dir.path());
    assert_eq!(r.owner_lookup(), OwnerLookup::Process);
    assert_eq!(
        r.select_with_owner(&ctx, Some("org.calibox.test:worker"), Some(2000))
            .as_deref(),
        Some("selected")
    );
    assert_eq!(
        r.select_with_owner(&ctx, Some("org.calibox.test"), Some(2000))
            .as_deref(),
        Some("other")
    );
    assert_eq!(
        r.select_with_owner(&ctx, Some("org.calibox.test:worker"), None),
        None
    );
}

#[test]
fn lua_order_metadata_and_shared_runtime() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("choose.lua");
    fs::write(
        &file,
        r#"
        assert(jit_version:find("LuaJIT") and io == nil and os == nil and require == nil)
        return function(f)
            assert(f.port == 443 and f.inbound == 'socks' and f.source_ip == '192.0.2.11')
            if f.uid == 25 and f.process_name == 'client' then return 'dynamic' end
            if f.host == 'error.test' then error('private-marker') end
            if f.host == 'bad.test' then return {} end
            if f.host == 'nil.test' then return nil end
            return f.host == 'hit.test' and f.uid == nil
        end
    "#,
    )
    .unwrap();
    let r = router(
        &[
            "DOMAIN,first.test,first",
            "LUA,choose.lua,process,second",
            "MATCH,last",
        ],
        dir.path(),
    );
    fs::remove_file(file).unwrap();
    assert_eq!(r.owner_lookup(), calibox_route::OwnerLookup::Process);
    assert_eq!(r.targets(), ["first", "second", "last"]);
    assert_eq!(
        r.select_with_owner(&context("first.test"), Some("client"), Some(25))
            .as_deref(),
        Some("first")
    );
    assert_eq!(
        r.select_with_owner(&context("x"), Some("client"), Some(25))
            .as_deref(),
        Some("dynamic")
    );
    for host in ["bad.test", "error.test"] {
        let error = r.try_select(&context(host), None, None).unwrap_err();
        assert!(!format!("{error:#}").contains("private-marker"));
    }
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..100 {
                    for (host, expected) in [
                        ("hit.test", "second"),
                        ("skip.test", "last"),
                        ("nil.test", "last"),
                    ] {
                        assert_eq!(r.select(&context(host)).as_deref(), Some(expected));
                    }
                }
            });
        }
    });
}

#[test]
fn lua_load_failures_are_rejected() {
    let dir = tempdir().unwrap();
    let rule = ["LUA,test.lua,DIRECT".into()];
    assert!(Router::new(&rule, dir.path()).is_err());
    for source in ["return 1", "bad syntax", "error('private-marker')"] {
        fs::write(dir.path().join("test.lua"), source).unwrap();
        let error = Router::new(&rule, dir.path()).err().unwrap();
        assert!(!format!("{error:#}").contains("private-marker"));
    }
}

#[test]
fn inbound_user_and_user_id_rules_and_lua() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("users.yaml"),
        "payload:\n  - 'IN-USER,carol'\n  - 'IN-USER-ID,99'\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("by_user.lua"),
        r#"
return function(f)
    if f.user == 'lua-user' and f.user_id == '42' then return 'lua-both' end
    if f.user == nil and f.user_id == nil then return nil end
    if f.user == 'lua-only' then return true end
    return nil
end
"#,
    )
    .unwrap();

    for invalid in ["IN-USER,alice/,vip", "IN-USER,,vip", "IN-USER-ID,7/,vip", "IN-USER-ID,,vip"] {
        assert!(Router::new(&[invalid.into()], dir.path()).is_err(), "{invalid}");
    }

    let r = router(
        &[
            "AND,((IN-USER,alice),(DOMAIN-SUFFIX,example.test)),combo",
            "IN-USER,alice/bob,vip",
            "IN-USER-ID,7/beta,id-match",
            "RULE-SET,users.yaml,set-match",
            "LUA,by_user.lua,lua-target",
            "NOT,((IN-USER-ID,7)),not-seven",
            "MATCH,fallback",
        ],
        dir.path(),
    );

    let with_user = |user: Option<&str>, user_id: Option<&str>, host: &str| Context {
        user: user.map(str::to_owned),
        user_id: user_id.map(str::to_owned),
        ..context(host)
    };

    assert_eq!(
        r.select(&with_user(Some("alice"), Some("7"), "sub.example.test"))
            .as_deref(),
        Some("combo")
    );
    assert_eq!(
        r.select(&with_user(Some("alice"), Some("7"), "other.test"))
            .as_deref(),
        Some("vip")
    );
    assert_eq!(
        r.select(&with_user(Some("bob"), None, "other.test"))
            .as_deref(),
        Some("vip")
    );
    // Case-sensitive exact match for IN-USER
    assert_eq!(
        r.select(&with_user(Some("ALICE"), None, "other.test"))
            .as_deref(),
        Some("not-seven")
    );
    assert_eq!(
        r.select(&with_user(Some("dave"), Some("7"), "other.test"))
            .as_deref(),
        Some("id-match")
    );
    assert_eq!(
        r.select(&with_user(Some("dave"), Some("beta"), "other.test"))
            .as_deref(),
        Some("id-match")
    );
    assert_eq!(
        r.select(&with_user(Some("carol"), Some("1"), "other.test"))
            .as_deref(),
        Some("set-match")
    );
    assert_eq!(
        r.select(&with_user(Some("other"), Some("99"), "other.test"))
            .as_deref(),
        Some("set-match")
    );
    assert_eq!(
        r.select(&with_user(Some("lua-user"), Some("42"), "other.test"))
            .as_deref(),
        Some("lua-both")
    );
    assert_eq!(
        r.select(&with_user(Some("lua-only"), None, "other.test"))
            .as_deref(),
        Some("lua-target")
    );
    assert_eq!(
        r.select(&with_user(None, None, "other.test")).as_deref(),
        Some("not-seven")
    );
}
