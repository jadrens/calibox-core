use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use crate::{
    Context, DIR24_8_MIN_RANGES, Dir24_8, DomainMatcher, DomainSetBuilder, HUGE_PAGE_BYTES,
    HugeBitset, IpMatcher, IpSet, RoutePerf, Router,
};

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
        origin: Default::default(),
    }
}

#[test]
fn ipv4_mapped_ipv6_matches_ipv4_rules_and_ipset() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::new(
        &[
            "SRC-IP-CIDR,10.0.0.0/8,SRC_MATCH".into(),
            "DST-IP-CIDR,198.51.100.0/24,DST_MATCH".into(),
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
        router.select(&ctx_with("example.com", None, "[::ffff:192.168.1.2]:54321")),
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
        "DST-IP-CIDR,203.0.113.0/24,no-resolve\n198.51.100.0/24\n",
    )
    .unwrap();

    let router = Router::new(
        &[
            "DOMAIN-SUFFIX,skip-dns.test,DOMAIN_HIT".into(),
            "DST-IP-CIDR,198.51.100.0/24,NO_RES_CIDR,no-resolve".into(),
            "DST-GEOIP,LAN,NO_RES_LAN,no-resolve".into(),
            "RULE-SET,cidrs,NO_RES_SET,no-resolve".into(),
            "DST-GEOIP,LAN,LAN_RESOLVED".into(),
            "DST-IP-CIDR,198.51.100.0/24,CIDR_RESOLVED".into(),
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

    // Skips all no-resolve rules, resolves once at DST-GEOIP,LAN, and matches LAN_RESOLVED.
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

    // Resolves once at DST-GEOIP,LAN (miss), reuses cached IP for DST-IP-CIDR (hit).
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
            &ctx_with(
                "already-ip.test",
                Some("198.51.100.9".parse().unwrap()),
                "127.0.0.1:1000",
            ),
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
        &["NOT,(DST-GEOIP,LAN),PROXY".into(), "MATCH,DIRECT".into()],
        dir.path(),
    )
    .unwrap();

    // Domestic/LAN domain resolves to LAN IP -> DST-GEOIP,LAN is true -> NOT is false -> DIRECT.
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

    // External domain resolves to public IP -> DST-GEOIP,LAN is false -> NOT is true -> PROXY.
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

    // Both inner and outer no-resolve suppress DNS resolution on NOT,(DST-GEOIP,...).
    for rule in [
        "NOT,(DST-GEOIP,LAN,no-resolve),PROXY",
        "NOT,(DST-GEOIP,LAN),PROXY,no-resolve",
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
        b.regex_patterns
            .push(r"^.+\.[^.]+\.wild\.example\.net$".into());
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
            "DST-GEOIP,LAN,LAN_RESOLVED".into(),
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
    // Evicting 1 entry from a tiny (min_cap=4) cache does not shrink backing capacity (L1).
    assert!(!router.maintain_cache(Duration::from_secs(0)));
    assert_eq!(router.cache_metrics().0, 0);
}

#[test]
fn route_cache_leaves_out_lua_and_src_port() {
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
    assert_eq!(
        lua_router.select(&ctx_with("example.com", None, "127.0.0.1:1000")),
        Some("LUA_TARGET".into())
    );
    // What a script decides is not cached.
    assert_eq!(lua_router.cache_metrics().0, 0);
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

#[cfg(not(windows))]
#[test]
fn route_cache_case_sensitive_process_path_regex_does_not_cross_contaminate() {
    let dir = tempfile::tempdir().unwrap();
    let perf = RoutePerf {
        route_cache_min: 16,
        route_cache_max: 64,
        route_cache_ttl: Duration::from_secs(60),
        dynamic_scaling: false,
        ..RoutePerf::default()
    };
    let rules = [
        r"PROCESS-PATH-REGEX,(?-i)^/opt/App/,UPPER_HIT".to_string(),
        "MATCH,DIRECT".to_string(),
    ];

    let mut lower_ctx = ctx_with("example.com", None, "127.0.0.1:1000");
    lower_ctx.process = Some("/opt/app/bin".into());
    let mut upper_ctx = ctx_with("example.com", None, "127.0.0.1:1000");
    upper_ctx.process = Some("/opt/App/bin".into());

    // Lowercase first, then uppercase: lowercase must not poison uppercase.
    let r1 = Router::new_with_perf(&rules, dir.path(), perf).unwrap();
    assert_eq!(r1.select(&lower_ctx), Some("DIRECT".into()));
    assert_eq!(r1.select(&upper_ctx), Some("UPPER_HIT".into()));
    // Cached hits remain isolated.
    assert_eq!(r1.select(&lower_ctx), Some("DIRECT".into()));
    assert_eq!(r1.select(&upper_ctx), Some("UPPER_HIT".into()));
    assert_eq!(r1.cache_metrics(), (2, 64, 2, 2));

    // Uppercase first, then lowercase: uppercase must not poison lowercase.
    let r2 = Router::new_with_perf(&rules, dir.path(), perf).unwrap();
    assert_eq!(r2.select(&upper_ctx), Some("UPPER_HIT".into()));
    assert_eq!(r2.select(&lower_ctx), Some("DIRECT".into()));
    assert_eq!(r2.select(&upper_ctx), Some("UPPER_HIT".into()));
    assert_eq!(r2.select(&lower_ctx), Some("DIRECT".into()));
    assert_eq!(r2.cache_metrics(), (2, 64, 2, 2));
}

#[test]
fn qos_parameters() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join("a.lua"),
        "return function(f) return true end",
    )?;
    let compile = |rule: &str| Router::new(&[rule.to_owned()], dir.path());
    for (rule, payload, qos) in [
        (
            "DOMAIN,api.example.org,default,p100:u20MiB:d100MiB2",
            "api.example.org",
            "p100:u20971520B1:d104857600B2",
        ),
        (
            "DST-IP-CIDR,203.0.113.0/24,default,no-resolve,p5",
            "203.0.113.0/24",
            "p5",
        ),
        (
            "DST-IP-CIDR,203.0.113.0/24,default,qos=p5,no-resolve",
            "203.0.113.0/24",
            "p5",
        ),
        ("MATCH,default,d8Mbps", "", "d1000000B1"),
        (
            "AND,((NETWORK,TCP),(DST-PORT,443)),default,p7",
            "(NETWORK,TCP),(DST-PORT,443)",
            "p7",
        ),
        ("DOMAIN-REGEX,^a{1,3}$,default,qos=p9", "^a{1,3}$", "p9"),
        ("LUA,a.lua,default,qos=p9", "a.lua", "p9"),
    ] {
        let router = compile(rule)?;
        let info = router.rules().next().unwrap();
        assert_eq!(
            (info.payload.as_str(), info.target.as_str()),
            (payload, "default"),
            "{rule}"
        );
        assert_eq!(info.qos.as_ref().unwrap().qos.to_string(), qos, "{rule}");
        assert_eq!(router.has_qos_weight(), qos.starts_with('p'), "{rule}");
    }
    // A target that reads like QoS keeps working, also where the regex swallows commas.
    for rule in [
        "DOMAIN,a.test,p100",
        "DOMAIN-REGEX,^a{1,3}$,p100",
        "LUA,a.lua,p100",
    ] {
        let router = compile(rule)?;
        let info = router.rules().next().unwrap();
        assert_eq!(
            (info.target.as_str(), info.qos.is_none()),
            ("p100", true),
            "{rule}"
        );
    }
    for rule in [
        "DOMAIN,a.test,default,p0",
        "DOMAIN,a.test,default,p1,p2",
        "DOMAIN,a.test,default,l100",
        "DOMAIN,a.test,default,fast",
        "AND,((DOMAIN,a.test,p5),(NETWORK,TCP)),default",
        "LUA,a.lua,default,qos=x",
    ] {
        assert!(compile(rule).is_err(), "{rule}");
    }
    Ok(())
}
