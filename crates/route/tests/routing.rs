use std::collections::HashMap;
use std::fs;
use std::path::Path;

use calibox_route::{Context, Router};
use calibox_sniffer::Protocol;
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
            "DST-IP-CIDR,0.0.0.0/0,known",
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
        origin: Default::default(),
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
        origin: Default::default(),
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
            "AND,((NETWORK,TCP),(IN-NAME,http/socks),(SRC-IP-CIDR,192.0.2.0/24),(SRC-PORT,4567-4570),(DST-PORT,80/420-443),(OR,((DOMAIN,ok.test),(DST-IP-CIDR,203.0.113.0/24,no-resolve))),(NOT,((PROCESS-NAME,deny)))),ok",
            "DST-IP-CIDR6,2001:db8::/32,v6,no-resolve",
            "DST-GEOIP,LAN,local",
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
        "DST-IP-CIDR,10.0.0.1/64,x",
        "SRC-PORT,65536,x",
        "DST-PORT,3-1,x",
        "NOT,((NETWORK,TCP),(NETWORK,UDP)),x",
        "OR,(),x",
        "AND,((NETWORK,TCP),x",
        "AND,((DOMAIN,foo,target)),x",
        "RULE-SET,loop.txt,x",
        "GEOSITE,missing,x",
        "DST-GEOIP,missing,x",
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
        &["DST-GEOIP,xx,yes,no-resolve", "DST-GEOIP,other,reverse"],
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
    let r = router(
        &["DST-GEOIP,!xx,other", "SRC-GEOIP,other,source"],
        dir.path(),
    );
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
        let r = router(&["DST-GEOIP,XX,match"], dir.path());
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
    assert_eq!(
        uid.owner_lookup(),
        OwnerLookup {
            uid: true,
            ..Default::default()
        }
    );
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
        OwnerLookup::default()
    );
    fs::write(&path, r"AND,((PROCESS-NAME,org.calibox.test:worker),(PROCESS-NAME-REGEX,^org\.calibox\.test:),(PROCESS-PATH,/system/bin/app_process64),(UID,2000))").unwrap();
    let r = router(&rules, dir.path());
    let needed = OwnerLookup {
        process: true,
        uid: true,
        ..Default::default()
    };
    assert_eq!(r.owner_lookup(), needed);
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
    let needed = calibox_route::OwnerLookup {
        process: true,
        uid: true,
        ..Default::default()
    };
    assert_eq!(r.owner_lookup(), needed);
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

/// A message with a list of groups, each with entries of a type, a value and an attribute.
fn geoapp(groups: &[(&str, &[(u8, &str, &str)])]) -> Vec<u8> {
    let field = |tag: u8, data: &[u8]| {
        let size = [(data.len() & 0x7f | 0x80) as u8, (data.len() >> 7) as u8];
        [&[tag << 3 | 2], &size[..], data].concat()
    };
    let mut file = Vec::new();
    for (code, entries) in groups {
        let mut group = field(1, code.as_bytes());
        for (kind, value, attribute) in *entries {
            let mut entry = vec![1 << 3, *kind];
            entry.extend(field(2, value.as_bytes()));
            if !attribute.is_empty() {
                entry.extend(field(3, &field(1, attribute.as_bytes())));
            }
            group.extend(field(2, &entry));
        }
        file.extend(field(1, &group));
    }
    file
}

#[test]
fn apps_by_name() {
    let dir = tempdir().unwrap();
    let error = Router::new(&["GEOAPP,chat,a".into()], dir.path())
        .err()
        .unwrap();
    let missing = error
        .root_cause()
        .downcast_ref::<calibox_route::MissingGeoFile>()
        .unwrap();
    assert_eq!(missing.name, "geoapp.dat");
    let entries: [(u8, &str, &str); 5] = [
        (0, "Chat.exe", "windows"),
        (0, "chat-desktop", "linux"),
        (1, "^chat-beta-[0-9]+$", ""),
        (0, "Chat Pro.app", "macos"),
        (2, "org.example.chat", "android"),
    ];
    let file = geoapp(&[("CHAT", &entries), ("LINUX", &[(0, "chat", "")])]);
    let path = dir.path().join("geoapp.dat");
    fs::write(&path, file).unwrap();
    calibox_route::validate_geo_file(&path, calibox_route::GeoFileKind::App).unwrap();
    for invalid in ["GEOAPP,none,a", "GEOAPP,chat@,a", "GEOAPP,!,a"] {
        assert!(Router::new(&[invalid.into()], dir.path()).is_err());
    }

    let r = router(
        &[
            "GEOAPP,chat@android,phone",
            "GEOAPP,chat,chat",
            "GEOAPP,!linux,other",
            "MATCH,last",
        ],
        dir.path(),
    );
    assert!(r.owner_lookup().process);
    for (name, path, expected) in [
        (Some("org.example.chat"), None, "phone"),
        (Some("org.example.chat:push"), None, "phone"),
        (Some("org.example.chat2"), None, "other"),
        (Some("CHAT.EXE"), None, "chat"),
        (Some("Chat-Desktop"), None, "chat"),
        (Some("chat-beta-12"), None, "chat"),
        (
            Some("Renderer"),
            Some("/Applications/Chat Pro.app/Contents/Helper.app/Contents/MacOS/Renderer"),
            "chat",
        ),
        (
            Some("run"),
            Some("/Applications/Other Chat Pro.app/Contents/MacOS/run"),
            "other",
        ),
        (Some("curl"), Some("/usr/bin/curl"), "other"),
        // Nobody knows the program, so it is not another one either.
        (None, None, "last"),
    ] {
        let ctx = Context {
            process: path.map(Into::into),
            ..context("example.test")
        };
        let target = r.select_with_owner(&ctx, name, None);
        assert_eq!(target.as_deref(), Some(expected), "{name:?} {path:?}");
    }
}

#[test]
fn marks_of_requests() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("mark.lua"),
        "return function(f) return f.in_mark == 'script' end",
    )
    .unwrap();
    assert!(Router::new(&["IN-MARK,a/,vip".into()], dir.path()).is_err());
    let perf = calibox_route::RoutePerf {
        route_cache_max: 64,
        ..Default::default()
    };
    let marked = |label: Option<&str>| Context {
        origin: calibox_route::Origin {
            label: label.map(str::to_owned),
            ..Default::default()
        },
        ..context("example.test")
    };
    let mut rules = vec![
        "IN-MARK,work/dev tools,office".to_owned(),
        "NOT,((IN-MARK,games)),other".to_owned(),
        "MATCH,games".to_owned(),
    ];
    let r = Router::new_with_perf(&rules, dir.path(), perf).unwrap();
    // Twice, because the second one comes from the cache.
    for _ in 0..2 {
        for (label, expected) in [
            (Some("work"), "office"),
            (Some("dev tools"), "office"),
            (Some("Work"), "other"),
            (Some("games"), "games"),
            (None, "other"),
        ] {
            assert_eq!(r.select(&marked(label)).as_deref(), Some(expected));
        }
    }
    rules.insert(0, "LUA,mark.lua,scripted".to_owned());
    let r = Router::new(&rules, dir.path()).unwrap();
    assert_eq!(
        r.select(&marked(Some("script"))).as_deref(),
        Some("scripted")
    );
    assert_eq!(r.select(&marked(None)).as_deref(), Some("other"));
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

    for invalid in [
        "IN-USER,alice/,vip",
        "IN-USER,,vip",
        "IN-USER-ID,7/,vip",
        "IN-USER-ID,,vip",
    ] {
        assert!(
            Router::new(&[invalid.into()], dir.path()).is_err(),
            "{invalid}"
        );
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

fn origin(host: &str, origin: calibox_route::Origin) -> Context {
    Context {
        origin,
        ..context(host)
    }
}

#[test]
fn matches_wildcards_suffixes_and_versions() {
    let dir = tempfile::tempdir().unwrap();
    let rules = [
        "DOMAIN-WILDCARD,*.cdn-?.example.org,wildcard",
        "SRC-IP-SUFFIX,::1:2/32,source",
        "IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,suffix6",
        "IP-SUFFIX,0.0.0.53/8,suffix4",
        "IP-VERSION,v6,v6",
        "IP-VERSION,v4,v4",
    ];
    let r = router(&rules, dir.path());
    for (host, target) in [
        ("a.b.CDN-1.example.org.", "wildcard"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "suffix6"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:ddde", "v6"),
        ("::ffff:198.51.100.53", "suffix4"),
        ("198.51.100.54", "v4"),
        // The low bits of an IPv4 address are not an IPv6 suffix.
        ("::53", "v6"),
    ] {
        assert_eq!(r.select(&context(host)).as_deref(), Some(target), "{host}");
    }
    for host in [
        "cdn-1.example.org",
        "a.cdn-12.example.org",
        "a.cdn-1xexample.org",
    ] {
        assert_eq!(r.select(&context(host)), None, "{host}");
    }
    let mut ctx = context("198.51.100.54");
    ctx.source = "[2001:db8::1:2]:1000".parse().unwrap();
    assert_eq!(r.select(&ctx).as_deref(), Some("source"));

    // A domain is looked up unless the rule has `no-resolve`.
    let r = router(
        &["IP-VERSION,v4,a,no-resolve", "IP-SUFFIX,0.0.0.7/8,b"],
        dir.path(),
    );
    let found = r
        .matched_with_resolver(&context("x.test"), None, None, |_| "192.0.2.7".parse().ok())
        .unwrap();
    assert_eq!(found.unwrap().0, "b");
}

#[test]
fn matches_the_origin_of_a_connection() {
    use calibox_route::{Origin, OwnerLookup};
    let dir = tempfile::tempdir().unwrap();
    let rules = [
        "IN-PORT,1080/2000-2010,port",
        "IN-INTERFACE,eth0/br-lan,interface",
        "DSCP,46/8-10,dscp",
        "FWMARK,0x10-0x1f/100,mark",
        "GID,1000/2000-2005,gid",
        "PROTOCOL,ssh/STUN,protocol",
        "NOT,((PROTOCOL,tls)),unknown",
    ];
    let r = router(&rules, dir.path());
    assert!(r.uses_ingress());
    assert_eq!(
        r.protocols(),
        [Protocol::Ssh, Protocol::Stun, Protocol::Tls]
            .into_iter()
            .collect()
    );
    let needed = OwnerLookup {
        gid: true,
        mark: true,
        ..Default::default()
    };
    assert_eq!(r.owner_lookup(), needed);
    let base = Origin {
        protocol: Some(Protocol::Tls),
        ..Origin::default()
    };
    for (origin_, target) in [
        (
            Origin {
                port: Some(2010),
                ..base.clone()
            },
            Some("port"),
        ),
        (
            Origin {
                interface: Some("br-lan".into()),
                ..base.clone()
            },
            Some("interface"),
        ),
        (
            Origin {
                dscp: Some(9),
                ..base.clone()
            },
            Some("dscp"),
        ),
        (
            Origin {
                mark: Some(0x1f),
                ..base.clone()
            },
            Some("mark"),
        ),
        (
            Origin {
                mark: Some(100),
                ..base.clone()
            },
            Some("mark"),
        ),
        (
            Origin {
                gid: Some(2005),
                ..base.clone()
            },
            Some("gid"),
        ),
        (
            Origin {
                protocol: Some(Protocol::Stun),
                ..base.clone()
            },
            Some("protocol"),
        ),
        (Origin::default(), Some("unknown")),
        (base.clone(), None),
    ] {
        let text = format!("{origin_:?}");
        assert_eq!(
            r.select(&origin("x.test", origin_)).as_deref(),
            target,
            "{text}"
        );
    }
    let plain = router(&["IN-PORT,1,x"], dir.path());
    assert!(!plain.uses_ingress() && plain.protocols().is_empty());
    assert_eq!(plain.owner_lookup(), OwnerLookup::default());
    let mark = OwnerLookup {
        mark: true,
        ..Default::default()
    };
    assert_eq!(router(&["FWMARK,1,x"], dir.path()).owner_lookup(), mark);
}

#[test]
fn cached_decisions_depend_on_the_origin() {
    use calibox_route::{Origin, RoutePerf};
    let dir = tempfile::tempdir().unwrap();
    let rules = ["IN-PORT,1,a", "PROTOCOL,ssh,b", "MATCH,c"].map(str::to_owned);
    let perf = RoutePerf {
        route_cache_max: 16,
        ..RoutePerf::default()
    };
    let r = Router::new_with_perf(&rules, dir.path(), perf).unwrap();
    for _ in 0..2 {
        for (port, protocol, target) in [
            (1, None, "a"),
            (2, Some(Protocol::Ssh), "b"),
            (2, None, "c"),
            (3, None, "c"),
        ] {
            let ctx = origin(
                "x.test",
                Origin {
                    port: Some(port),
                    protocol,
                    ..Origin::default()
                },
            );
            assert_eq!(r.select(&ctx).as_deref(), Some(target));
        }
    }
    assert!(r.cache_metrics().2 >= 4);
}

#[test]
fn sub_rules_continue_when_nothing_matches() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
    write(
        "alice.yaml",
        "payload:\n  - DOMAIN,a.test,one\n  - SUB-RULE,(DST-PORT,443),deep\n",
    );
    write(
        "deep.list",
        "# comment\nDST-IP-CIDR,192.0.2.0/24,two\nDOMAIN,q.test,three,p5\n",
    );
    let rules = [
        "SUB-RULE,(AND,((IN-USER,alice),(NETWORK,TCP))),alice",
        "DOMAIN,a.test,four",
        "MATCH,five",
    ];
    let r = router(&rules, dir.path());
    assert_eq!(r.targets(), ["one", "two", "three", "four", "five"]);
    assert!(r.has_qos_weight());
    let mut ctx = context("a.test");
    ctx.network = "tcp".into();
    ctx.port = 443;
    assert_eq!(r.select(&ctx).as_deref(), Some("four"));
    ctx.user = Some("alice".into());
    assert_eq!(r.select(&ctx).as_deref(), Some("one"));
    // Looks the domain up once, inside the second file.
    let mut lookups = 0;
    let mut select = |host: &str, ip: &str| {
        ctx.host = host.into();
        let (target, info) = r
            .matched_with_resolver(&ctx, None, None, |_| {
                lookups += 1;
                ip.parse().ok()
            })
            .unwrap()
            .unwrap();
        assert_eq!(info.target, target);
        target
    };
    assert_eq!(select("b.test", "192.0.2.1"), "two");
    assert_eq!(select("q.test", "198.51.100.1"), "three");
    assert_eq!(select("b.test", "198.51.100.1"), "five");
    assert_eq!(lookups, 3);

    write("loop.list", "SUB-RULE,(NETWORK,TCP),loop.list");
    write("slot.list", "SLOT,x");
    for bad in [
        "SUB-RULE,(NETWORK,TCP),loop",
        "SUB-RULE,(NETWORK,TCP),slot",
        "SUB-RULE,(NETWORK,TCP),missing",
        "SUB-RULE,(NETWORK,TCP),../x",
        "SUB-RULE,(NETWORK,TCP),deep,p5",
        "SUB-RULE,NETWORK,TCP,deep",
        "SUB-RULE,(MATCH),deep",
    ] {
        assert!(Router::new(&[bad.to_owned()], dir.path()).is_err(), "{bad}");
    }
}

#[test]
fn rejects_invalid_values_and_old_names() {
    let dir = tempfile::tempdir().unwrap();
    for bad in [
        "IP-SUFFIX,1.2.3.4,x",
        "IP-SUFFIX,1.2.3.4/33,x",
        "IP-SUFFIX,::1/0,x",
        "IP-VERSION,5,x",
        "DSCP,64,x",
        "FWMARK,0xz,x",
        "PROTOCOL,ftp,x",
        "IN-INTERFACE,eth0/,x",
        "IP-ASN,13335,x",
        "IP-CIDR,10.0.0.0/8,x",
        "IP-CIDR6,fd00::/8,x",
        "GEOIP,LAN,x",
        "DST-IP-CIDR,10.0.0.0/8,x,src",
    ] {
        assert!(Router::new(&[bad.to_owned()], dir.path()).is_err(), "{bad}");
    }
}

#[test]
fn matches_autonomous_systems() {
    let dir = tempdir().unwrap();
    for ipinfo in [false, true] {
        let mut db = Database::default();
        let record = if ipinfo {
            db.insert_value(HashMap::from([("asn", "AS64500"), ("name", "Example")]))
        } else {
            db.insert_value(HashMap::from([("autonomous_system_number", 64500u32)]))
        }
        .unwrap();
        db.insert_node("203.0.113.0/24".parse::<IpAddrWithMask>().unwrap(), record);
        db.write_to(fs::File::create(dir.path().join("ASN.mmdb")).unwrap())
            .unwrap();
        let r = router(
            &["IP-ASN,64499/AS64500,match", "IP-ASN,1,other"],
            dir.path(),
        );
        assert_eq!(
            r.select(&context("203.0.113.7")).as_deref(),
            Some("match"),
            "{ipinfo}"
        );
        assert_eq!(r.select(&context("192.0.2.1")), None);
        let r = router(&["SRC-IP-ASN,64500,match"], dir.path());
        let mut ctx = context("192.0.2.1");
        assert_eq!(r.select(&ctx), None);
        ctx.source = "203.0.113.7:1".parse().unwrap();
        assert_eq!(r.select(&ctx).as_deref(), Some("match"));
    }
}

#[test]
fn rules_without_their_data_are_left_out() {
    use calibox_route::{LoadTime::Off, RoutePerf};
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("set.list"),
        "IP-ASN,64500\nDOMAIN,in-set.test\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("sub.list"),
        "SRC-IP-ASN,64500,sub\nDOMAIN,in-sub.test,sub\n",
    )
    .unwrap();
    let rules = [
        "IP-ASN,64500,asn",
        "NOT,((IP-ASN,64500)),not",
        "AND,((IP-ASN,64500),(RULE-SET,set.list)),and",
        "SUB-RULE,(OR,((IP-ASN,1),(NETWORK,tcp))),sub.list",
        "SUB-RULE,(NETWORK,tcp),sub.list",
        "RULE-SET,set.list,set",
        "MATCH,last",
    ]
    .map(str::to_owned);
    let compile = |rules: &[String], perf| Router::new_with_perf(rules, dir.path(), perf);
    let no_asn = RoutePerf {
        load_asndata: Off,
        ..Default::default()
    };
    // There is no database, so nothing may read it.
    let r = compile(&rules, no_asn).unwrap();
    assert_eq!(r.ignored().len(), 6, "{:?}", r.ignored());
    for (host, target) in [
        ("in-set.test", "set"),
        ("in-sub.test", "sub"),
        ("1.2.3.4", "last"),
    ] {
        assert_eq!(r.select(&context(host)).as_deref(), Some(target));
    }
    assert!(compile(&["IP-ASN,x,y".to_owned()], no_asn).is_err());

    let rules = [
        "DST-GEOIP,CN,a",
        "SRC-GEOIP,!CN,a",
        "GEOSITE,cn,a",
        "DST-GEOIP,!lan,b",
        "MATCH,c",
    ]
    .map(str::to_owned);
    let no_geo = RoutePerf {
        load_geoip: Off,
        load_geosite: Off,
        ..Default::default()
    };
    let r = compile(&rules, no_geo).unwrap();
    let settings: Vec<_> = r.ignored().iter().map(|ignored| ignored.setting).collect();
    assert_eq!(settings, ["load-geoip", "load-geoip", "load-geosite"]);
    assert_eq!(r.select(&context("1.2.3.4")).as_deref(), Some("b"));
    assert_eq!(r.select(&context("10.2.3.4")).as_deref(), Some("c"));
}

#[test]
fn asn_database_is_loaded_when_a_connection_needs_it() {
    use calibox_route::{LoadTime, OwnerLookup, RoutePerf, Step};
    let dir = tempdir().unwrap();
    let rules = ["DOMAIN,early.test,early", "IP-ASN,64500,asn", "MATCH,last"].map(str::to_owned);
    let perf = RoutePerf {
        load_asndata: LoadTime::OnDemand,
        ..Default::default()
    };
    let compile = |rules: &[String]| Router::new_with_perf(rules, dir.path(), perf);
    // The file is only needed for such a rule, and has to be the right kind.
    assert!(compile(&rules[2..]).is_ok());
    assert!(compile(&rules).is_err());
    fs::write(dir.path().join("ASN.mmdb"), "<html>404</html>").unwrap();
    assert!(compile(&rules).is_err());

    let mut db = Database::default();
    let record = db
        .insert_value(HashMap::from([("autonomous_system_number", 64500u32)]))
        .unwrap();
    db.insert_node("203.0.113.0/24".parse::<IpAddrWithMask>().unwrap(), record);
    db.write_to(fs::File::create(dir.path().join("ASN.mmdb")).unwrap())
        .unwrap();
    let r = compile(&rules).unwrap();
    let loads = |host: &str| {
        let ctx = context(host);
        let mut evaluation = r.evaluate(&ctx, Default::default(), OwnerLookup::ALL);
        let mut loads = 0;
        loop {
            match evaluation.step().unwrap() {
                Step::Matched(target, _) => return (target, loads),
                Step::Load(load) => {
                    load.run().unwrap();
                    loads += 1;
                }
                _ => unreachable!(),
            }
        }
    };
    assert_eq!(loads("early.test"), ("early".into(), 0));
    assert_eq!(loads("203.0.113.7"), ("asn".into(), 1));
    assert_eq!(loads("203.0.113.8"), ("asn".into(), 0));
    assert_eq!(loads("192.0.2.1"), ("last".into(), 0));
}

#[test]
fn decisions_without_a_script_are_cached() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("r.lua"),
        "return function(m) return m.host == 'lua.test' end",
    )
    .unwrap();
    let rules = ["DOMAIN,early.test,early", "LUA,r.lua,lua", "MATCH,last"].map(str::to_owned);
    let perf = calibox_route::RoutePerf {
        route_cache_max: 16,
        ..Default::default()
    };
    let r = Router::new_with_perf(&rules, dir.path(), perf).unwrap();
    for (host, target, hits) in [
        ("early.test", "early", 0),
        ("early.test", "early", 1),
        ("lua.test", "lua", 1),
        ("lua.test", "lua", 1),
        ("late.test", "last", 1),
        ("late.test", "last", 1),
    ] {
        assert_eq!(r.select(&context(host)).as_deref(), Some(target));
        assert_eq!(r.cache_metrics().2, hits, "{host}");
    }
}
