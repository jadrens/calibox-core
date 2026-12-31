use super::control::parse_config_patch;
use super::*;
use calibox_transport::{Origin, Target};
use calibox_webapi::Control;
use tokio::time::timeout;

#[cfg(test)]
mod happy_path_tests {
    use super::*;
    use crate::platform::Native;
    use std::path::Path;

    fn build(dir: &Path, extra: &str, route: &[&str]) -> Result<Engine> {
        let mut yaml = format!(
            "config:\n  data-dir: '{}'\n{extra}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\nroute:\n",
            dir.display()
        );
        for rule in route {
            yaml.push_str(&format!("  - '{rule}'\n"));
        }
        let cfg = Config::parse(&dir.join("test.yaml"), &yaml)?;
        Engine::build(&cfg, Arc::new(Native), false, None)
    }

    const EXIT: &str = "outbounds: [{name: exit, type: socks5, server: 127.0.0.1, port: 1081}]";

    fn inactive_ids(engine: &Engine) -> Vec<i64> {
        let view = Control::route_rules(engine).unwrap();
        view["inactive"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_i64().unwrap())
            .collect()
    }

    fn payloads(engine: &Engine) -> Vec<String> {
        engine
            .router
            .read()
            .rules()
            .map(|rule| format!("{},{},{}", rule.kind, rule.payload, rule.target))
            .collect()
    }

    /// Every connection allocates this future, so futures that are rarely needed belong in a box.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_relay_future_stays_small() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let flow = Flow::new(
            Target::new("127.0.0.1", 1),
            Origin::new("local", client.local_addr()?),
        );
        let relay = engine.relay_tcp(client, flow, Default::default());
        let size = std::mem::size_of_val(&*relay);
        assert!(size < 16 * 1024, "the relay future has {size} bytes");
        let resolve = engine.dns.direct_addresses("example.com", 1);
        let size = std::mem::size_of_val(&resolve);
        assert!(size < 4 * 1024, "the resolve future has {size} bytes");
        Ok(())
    }

    #[tokio::test]
    async fn dns_filter_reads_geoip_data_and_follows_updates() -> Result<()> {
        // GeoIPList { GeoIP { code: "CN", cidr: <first octet>.0.0.0/8 } }
        let geoip = |octet: u8| {
            let mut data = vec![0x0a, 14, 0x0a, 2, b'C', b'N', 0x12, 8];
            data.extend([0x0a, 4, octet, 0, 0, 0, 0x10, 8]);
            data
        };
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("geoip.dat"), geoip(127))?;
        let cfg = Config::parse(
            &dir.path().join("config.yaml"),
            "dns: {enable: false, ipv6: false, ns: [local], dns-filter: ['AND,((DOMAIN,localhost),(DST-GEOIP,CN))']}\n\
             inbounds: [{name: a, type: socks5, listen: '127.0.0.1:34568'}]\nroute: ['MATCH,DIRECT']\n",
        )?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        assert!(engine.dns.direct_addresses("localhost", 80).await.is_err());

        std::fs::write(dir.path().join("geoip.dat"), geoip(10))?;
        engine.reload_router()?;
        assert_eq!(engine.dns.direct_addresses("localhost", 80).await?.len(), 1);
        // Cached answers are checked again after an update.
        std::fs::write(dir.path().join("geoip.dat"), geoip(127))?;
        engine.reload_router()?;
        assert!(engine.dns.direct_addresses("localhost", 80).await.is_err());

        // A rule can end with a response code, but not with a route target.
        let build = |rule: &str| {
            let cfg = Config::parse(
                &dir.path().join("config.yaml"),
                &format!(
                    "dns: {{enable: false, ns: [local], dns-filter: ['{rule}']}}\n\
                     inbounds: [{{name: a, type: socks5, listen: '127.0.0.1:34568'}}]\nroute: ['MATCH,DIRECT']\n"
                ),
            )?;
            Engine::build(&cfg, Arc::new(Native), true, None).map(drop)
        };
        for good in [
            "DST-IP-CIDR,0.0.0.0/8,REFUSED",
            "DST-IP-CIDR,0.0.0.0/8,no-resolve,SERVFAIL",
            "AND,((DOMAIN,localhost),(DST-GEOIP,CN)),NOTIMP",
            "DOMAIN-KEYWORD,refused",
        ] {
            build(good)?;
        }
        for bad in [
            "DST-IP-CIDR,0.0.0.0/8,DIRECT",
            "DST-GEOIP,CN,NOERROR",
            "DST-IP-CIDR,REFUSED",
        ] {
            assert!(build(bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn dns_filter_blocks_a_domain_before_it_gets_a_fake_ip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = Config::parse(
            &dir.path().join("config.yaml"),
            "dns: {ns: ['127.0.0.1:9'], hosts: {enable: true, entries: {hosts.ad.example: 192.0.2.1}}, \
             dns-filter: ['DST-IP-CIDR,0.0.0.0/0', 'NOT,((DST-IP-CIDR,10.0.0.0/8))', \
             'DOMAIN,refused.ad.example,REFUSED', 'DOMAIN-SUFFIX,ad.example']}\n\
             inbounds: [{name: a, type: socks5, listen: '127.0.0.1:34568'}]\nroute: ['MATCH,DIRECT']\n",
        )?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        for (name, status, answered) in [
            ("www.example", 0, true),
            ("www.ad.example", 3, false),
            ("refused.ad.example", 5, false),
            ("hosts.ad.example", 0, true),
        ] {
            let answer = engine.dns.query(name, "A").await?;
            assert_eq!(answer["Status"], status, "{name}: {answer}");
            let records = answer["Answer"].as_array().map_or(0, Vec::len);
            assert_eq!(records > 0, answered, "{name}: {answer}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn fake_ip_filter_accepts_domain_rules_and_patterns() -> Result<()> {
        let geosite = |name: &[u8; 10]| {
            // GeoSiteList { GeoSite { code: "CN", domain: suffix <name> } }
            let mut data = b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0a".to_vec();
            data.extend(name);
            data
        };
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("geosite.dat"), geosite(b"aa.example"))?;
        let parse = |filter: &str| {
            Config::parse(
                &dir.path().join("config.yaml"),
                &format!(
                    "dns: {{ns: ['127.0.0.1:9'], fake-ip-filter: [{filter}]}}\n\
                     inbounds: [{{name: a, type: socks5, listen: '127.0.0.1:34568'}}]\n\
                     route: ['MATCH,DIRECT']\n"
                ),
            )
        };
        let cfg = parse("'GEOSITE,cn', 'DOMAIN-KEYWORD,real', '+.lan'")?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        // MX queries for names without a Fake-IP go to `ns`, which is dead here. Others get an
        // empty answer at once.
        let is_real = async |name: &str| {
            let answer = engine.dns.query(name, "MX").await;
            !answer.is_ok_and(|answer| answer["Status"] == 0)
        };
        for name in ["www.aa.example", "surreal.example", "nas.lan"] {
            assert!(is_real(name).await, "{name}");
        }
        assert!(!is_real("www.bb.example").await);

        std::fs::write(dir.path().join("geosite.dat"), geosite(b"bb.example"))?;
        engine.reload_router()?;
        assert!(is_real("www.bb.example").await);
        assert!(!is_real("www.aa.example").await);

        for bad in [
            "'DST-GEOIP,CN'",
            "'DST-IP-CIDR,10.0.0.0/8'",
            "'GEOSITE,cn,DIRECT'",
        ] {
            assert!(
                Engine::build(&parse(bad)?, Arc::new(Native), true, None).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn stale_dynamic_rules_are_skipped_instead_of_failing_the_build() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let route = ["SLOT,mid", "MATCH,DIRECT"];
        let engine = build(dir.path(), EXIT, &route)?;
        let stale_target =
            Control::create_route_rule(&engine, json!({"rule": "DOMAIN,a.test,exit"})).unwrap();
        let stale_slot = Control::create_route_rule(
            &engine,
            json!({"rule": "DOMAIN,b.test,REJECT", "slot": "mid"}),
        )
        .unwrap();
        Control::create_route_rule(&engine, json!({"rule": "DOMAIN,keep.test,REJECT"})).unwrap();
        assert!(inactive_ids(&engine).is_empty());
        drop(engine);

        // The YAML no longer has the outbound nor the slot: start anyway, keep the valid rule.
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        assert_eq!(
            payloads(&engine),
            ["DOMAIN,keep.test,REJECT", "MATCH,,DIRECT"]
        );
        let mut inactive = inactive_ids(&engine);
        inactive.sort_unstable();
        assert_eq!(
            inactive,
            [
                stale_target["id"].as_i64().unwrap(),
                stale_slot["id"].as_i64().unwrap()
            ]
        );
        engine.reload_router()?;
        assert_eq!(inactive_ids(&engine).len(), 2);

        // Errors in the static rules still fail, reported with their own rule number.
        let error = build(dir.path(), "", &["DOMAIN,x.test,DIRECT", "MATCH,missing"])
            .err()
            .expect("static rule with unknown target must fail");
        assert!(
            format!("{error:#}").contains("unknown target missing"),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rule_update_and_delete_roll_back_when_reload_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let set = dir.path().join("myset.list");
        std::fs::write(&set, "DOMAIN,set.test\n")?;
        let engine = build(dir.path(), "", &["RULE-SET,myset,REJECT", "MATCH,DIRECT"])?;
        let created =
            Control::create_route_rule(&engine, json!({"rule": "DOMAIN,a.test,REJECT"})).unwrap();
        let id = created["id"].as_i64().unwrap();
        let store = engine.route_store.clone().unwrap();
        let before = store.list_rules()?;

        // A file the static rules need disappears: every reload now fails.
        std::fs::remove_file(&set)?;
        assert!(matches!(
            Control::update_route_rule(&engine, id, json!({"rule": "DOMAIN,b.test,REJECT"})),
            Err(ControlError::Internal)
        ));
        assert_eq!(store.list_rules()?, before);
        assert!(matches!(
            Control::delete_route_rule(&engine, id),
            Err(ControlError::Internal)
        ));
        assert_eq!(store.list_rules()?, before);
        assert!(payloads(&engine).contains(&"DOMAIN,a.test,REJECT".to_owned()));

        std::fs::write(&set, "DOMAIN,set.test\n")?;
        Control::update_route_rule(&engine, id, json!({"rule": "DOMAIN,b.test,REJECT"})).unwrap();
        assert!(payloads(&engine).contains(&"DOMAIN,b.test,REJECT".to_owned()));
        Control::delete_route_rule(&engine, id).unwrap();
        assert!(store.list_rules()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn unsaved_route_rules_survive_a_reload_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // Not opened, so a damaged file does not matter either.
        std::fs::write(dir.path().join("route.db"), "damaged")?;
        let yaml = format!(
            "config: {{data-dir: '{}', persist: {{route: false}}}}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\nroute: ['MATCH,DIRECT']\n",
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
        let build =
            |previous: Option<&Engine>| Engine::build(&cfg, Arc::new(Native), false, previous);
        let rule = "DOMAIN,a.test,REJECT".to_owned();
        let engine = build(None)?;
        Control::create_route_rule(&engine, json!({"rule": rule})).unwrap();
        assert!(payloads(&engine).contains(&rule));
        assert!(payloads(&build(Some(&engine))?).contains(&rule));
        assert!(!payloads(&build(None)?).contains(&rule));
        assert_eq!(std::fs::read(dir.path().join("route.db"))?, b"damaged");
        Ok(())
    }

    #[tokio::test]
    async fn unusable_auxiliary_stores_do_not_block_startup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // A directory in place of each database makes SQLite fail to open it.
        for name in ["select.db", "stat.db", "history.db"] {
            std::fs::create_dir(dir.path().join(name))?;
        }
        let extra = "  persist: {test-history: true}\nstats: {persist: true}";
        let engine = build(dir.path(), extra, &["MATCH,DIRECT"])?;
        assert!(engine.stat_store.lock().is_none());
        engine.flush_stats_sync();

        // Stored route rules are policy: an existing route.db that cannot be read is fatal.
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("route.db"))?;
        assert!(build(dir.path(), "", &["MATCH,DIRECT"]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn failed_stats_flush_is_retried() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "stats: {persist: true}", &["MATCH,DIRECT"])?;
        let seq = engine.stats.dirty_seq();
        let stale = seq.wrapping_sub(1);

        let mut last = stale;
        engine.flush_stats_if_dirty(&mut last);
        assert_eq!(last, seq);

        let conn = rusqlite::Connection::open(dir.path().join("stat.db"))?;
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for table in tables {
            conn.execute_batch(&format!("DROP TABLE \"{table}\""))?;
        }
        drop(conn);
        assert!(engine.try_flush_stats().is_err());
        let mut last = stale;
        engine.flush_stats_if_dirty(&mut last);
        assert_eq!(last, stale, "a failed flush must stay pending");
        Ok(())
    }

    #[tokio::test]
    async fn history_is_kept_in_memory_or_in_stat_db() -> Result<()> {
        use calibox_webapi::{HistoryQuery, StatsScope};
        let ask = |engine: &Engine, scope| {
            let query = HistoryQuery {
                scope,
                ..Default::default()
            };
            engine.stats_history(query).unwrap()
        };
        let traffic = |engine: &Engine| {
            let batch = crate::stats::HistoryBatch::of_domains(&[("a.example", 3, 4)]);
            engine.stats.restore_history(batch);
            engine.flush_stats_sync();
        };
        for persist in [false, true] {
            let dir = tempfile::tempdir()?;
            let extra = format!("stats: {{persist: {persist}, history: true}}");
            let engine = build(dir.path(), &extra, &["MATCH,DIRECT"])?;
            traffic(&engine);
            assert_eq!(ask(&engine, StatsScope::Runtime)["download"], 4);
            let stored = if persist { 4 } else { 0 };
            assert_eq!(ask(&engine, StatsScope::All)["download"], stored);
            assert_eq!(dir.path().join("stat.db").exists(), persist);

            engine.reset_stats().unwrap();
            assert_eq!(ask(&engine, StatsScope::Runtime)["download"], 4);
            if !persist {
                let body = json!({"stats": {"persist": true}});
                let (next, saved, _) = parse_config_patch(&body, engine.routing.load()).unwrap();
                engine.apply_config_switches(next, &saved, true).unwrap();
                engine.flush_stats_sync();
                assert_eq!(ask(&engine, StatsScope::All)["download"], 4);
            }
            engine.clear_stats_history().unwrap();
            assert_eq!(ask(&engine, StatsScope::Runtime)["download"], 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn config_patch_is_all_or_nothing_when_persistence_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        std::fs::create_dir(dir.path().join("config.db"))?;
        std::fs::create_dir(dir.path().join("stat.db"))?;
        let patch = json!({
            "mode": "global",
            "persist-runtime-config": true,
            "stats": {"persist": true}
        });
        let (next, saved, _) = parse_config_patch(&patch, engine.routing.load()).unwrap();

        assert!(matches!(
            engine.apply_config_switches(next, &saved, true),
            Err(ControlError::Internal)
        ));
        assert!(!engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(engine.routing.load().mode == Mode::Rule);
        assert!(!engine.stats.flags().persist);
        assert!(!engine.session_overrides.lock().has_overrides());

        // After a generation switch the same failure only costs persistence.
        engine.apply_config_switches(next, &saved, false).unwrap();
        assert!(engine.routing.load().mode == Mode::Global);
        assert!(!engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(!engine.stats.flags().persist);
        assert!(engine.session_overrides.lock().has_overrides());

        // With working storage everything is applied and saved.
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        engine.apply_config_switches(next, &saved, true).unwrap();
        assert!(engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(engine.stats.flags().persist);
        let stored = crate::state::RuntimeConfigStore::open(dir.path())?.load()?;
        assert_eq!(stored.persist_enabled, Some(true));
        assert_eq!(stored.mode, Some(Mode::Global));
        Ok(())
    }
}

#[cfg(test)]
mod patch_tests {
    use super::*;

    fn default_routing() -> Routing {
        Routing {
            mode: calibox_config::Mode::Rule,
            mode_switch_behavior: calibox_config::ModeSwitchBehavior::ResetConn,
            log_level: LogLevel::Info,
            process: FindMode::OnDemand,
            sniffing: true,
            unified_delay: false,
        }
    }

    #[test]
    fn parse_config_patch_accepts_tun_dns_and_rejects_invalid_shapes() {
        let base = default_routing();

        let (_, saved, tun) = parse_config_patch(&json!({"tun": {"enable": false}}), base).unwrap();
        assert_eq!(tun, Some(false));
        assert_eq!(saved, crate::state::SavedRuntimeConfig::default());

        let (next, saved, tun) = parse_config_patch(
            &json!({"mode": "global", "tun": {"enable": true, "stack": "mixed", "forward-icmp": "route", "mtu": 1400, "linux": {"auto-redirect": true}}}),
            base,
        )
        .unwrap();
        assert_eq!(next.mode, calibox_config::Mode::Global);
        assert_eq!(saved.mode, Some(calibox_config::Mode::Global));
        assert_eq!(tun, Some(true));
        let tp = saved.tun_patch.unwrap();
        assert_eq!(tp.stack, Some(calibox_tun::Stack::Mixed));
        assert_eq!(tp.forward_icmp, Some(calibox_tun::ForwardIcmp::Route));
        assert_eq!(tp.mtu, Some(1400));
        assert_eq!(tp.auto_redirect, Some(true));

        let (_, saved, _) = parse_config_patch(
            &json!({
                "dns": {
                    "mode": "redir-host",
                    "prefer": "ipv4",
                    "ipv6": false,
                    "dns-hijack": true,
                    "cache": { "algorithm": "lfu" },
                    "ns": ["udp://223.5.5.5"],
                    "fake-ip": { "ipv4-range": ["198.18.0.0/15"], "mode": "sequential" }
                }
            }),
            base,
        )
        .unwrap();
        let dp = saved.dns_patch.unwrap();
        assert_eq!(dp.mode.as_deref(), Some("redir-host"));
        assert_eq!(dp.prefer, Some(calibox_dns::Preference::Ipv4));
        assert_eq!(dp.ipv6, Some(false));
        assert_eq!(dp.dns_hijack, Some(true));
        assert_eq!(dp.cache_algorithm, Some(calibox_dns::Algorithm::Lfu));
        assert_eq!(dp.ns, Some(vec!["udp://223.5.5.5".to_owned()]));
        assert_eq!(
            dp.fake_ip_mode,
            Some(calibox_dns::AllocationMode::Sequential)
        );

        let (next, saved, _) =
            parse_config_patch(&json!({"mode-switch-behavior": "keep-conn"}), base).unwrap();
        assert_eq!(
            next.mode_switch_behavior,
            calibox_config::ModeSwitchBehavior::KeepConn
        );
        assert_eq!(
            saved.mode_switch_behavior,
            Some(calibox_config::ModeSwitchBehavior::KeepConn)
        );

        let (next, saved, _) =
            parse_config_patch(&json!({"mode-switch-behavior": "KEEP-CONN"}), base).unwrap();
        assert_eq!(
            next.mode_switch_behavior,
            calibox_config::ModeSwitchBehavior::KeepConn
        );
        assert_eq!(
            saved.mode_switch_behavior,
            Some(calibox_config::ModeSwitchBehavior::KeepConn)
        );

        let (next, saved, _) =
            parse_config_patch(&json!({"mode-switch-behavior": "reset-conn"}), next).unwrap();
        assert_eq!(
            next.mode_switch_behavior,
            calibox_config::ModeSwitchBehavior::ResetConn
        );
        assert_eq!(
            saved.mode_switch_behavior,
            Some(calibox_config::ModeSwitchBehavior::ResetConn)
        );

        let (_, saved, _) = parse_config_patch(
            &json!({"stats": {"persist": true, "users": false, "connections": true, "apps": false, "history": true}, "persist-runtime-config": true}),
            base,
        )
        .unwrap();
        assert_eq!(saved.persist_enabled, Some(true));
        assert_eq!(saved.stats_persist, Some(true));
        assert_eq!(saved.stats_users, Some(false));
        assert_eq!(saved.stats_connections, Some(true));
        assert_eq!(saved.stats_apps, Some(false));
        assert_eq!(saved.stats_history, Some(true));

        for bad in [
            json!({}),
            json!({"mode-switch-behavior": "trans-conn"}),
            json!({"mode-switch-behavior": "bogus"}),
            json!({"mode-switch-behavior": true}),
            json!({"persist-runtime-config": "true"}),
            json!({"tun": true}),
            json!({"tun": {}}),
            json!({"tun": {"enable": "true"}}),
            json!({"tun": {"stack": "bogus"}}),
            json!({"tun": {"mtu": 100}}),
            json!({"tun": {"unknown": true}}),
            json!({"dns": true}),
            json!({"dns": {}}),
            json!({"dns": {"mode": "normal"}}),
            json!({"dns": {"fake-ip": {"ipv4-range": ["not-a-cidr"]}}}),
            json!({"dns": {"cache": {}}}),
            json!({"dns": {"unknown": 1}}),
            json!({"stats": true}),
            json!({"stats": {}}),
            json!({"stats": {"persist": "true"}}),
            json!({"stats": {"unknown": true}}),
            json!({"unknown": 1}),
        ] {
            assert!(
                matches!(parse_config_patch(&bad, base), Err(ControlError::Invalid)),
                "expected Invalid for {bad}"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod icmp_e2e_tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use anyhow::{Context, Result};
    use calibox_config::Config;
    use calibox_transport::{Flow, Handler, Origin, Path, Target, icmp::IcmpEchoRequest};
    use hickory_proto::{
        op::{Message, MessageType, Query},
        rr::{Name, RData, Record, RecordType},
    };
    use tokio::{
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    use super::Engine;
    use crate::platform::Platform;

    struct TestPlatform;
    impl Platform for TestPlatform {
        fn system_hosts(&self) -> Result<String> {
            Ok(String::new())
        }
        fn owner(
            &self,
            _: SocketAddr,
            _: Option<SocketAddr>,
            _: &str,
            _: crate::platform::Inspect,
        ) -> Option<calibox_linux::SocketOwner> {
            None
        }
        fn system_proxy(&self, _: &str, _: SocketAddr) -> Result<Box<dyn Send>> {
            anyhow::bail!("unused")
        }
    }

    async fn free_dns_addr() -> Result<SocketAddr> {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let addr = tcp.local_addr()?;
            if let Ok(udp) = UdpSocket::bind(addr).await {
                drop(udp);
                drop(tcp);
                return Ok(addr);
            }
        }
    }

    /// A nameserver that has `127.0.0.1` for every name.
    async fn loopback_ns() -> Result<SocketAddr> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let mut msg = Message::from_vec(&buf[..n]).unwrap();
                msg.set_message_type(MessageType::Response);
                let query = msg.queries()[0].clone();
                if query.query_type() == RecordType::A {
                    let data = RData::A(Ipv4Addr::LOCALHOST.into());
                    msg.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                }
                let _ = socket.send_to(&msg.to_vec().unwrap(), peer).await;
            }
        });
        Ok(addr)
    }

    async fn resolve_fake_ip(dns_addr: SocketAddr, domain: &str) -> Result<Ipv4Addr> {
        let mut query = Message::new();
        query.set_id(77).add_query(Query::query(
            Name::from_ascii(format!("{domain}."))?,
            RecordType::A,
        ));
        let data = query.to_vec()?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.send_to(&data, dns_addr).await?;
        let mut buf = vec![0u8; 512];
        let n = timeout(Duration::from_secs(3), socket.recv(&mut buf)).await??;
        buf.truncate(n);
        let msg = Message::from_vec(&buf)?;
        let Some(RData::A(addr)) = msg.answers().first().and_then(|a| a.data()) else {
            anyhow::bail!("expected Fake-IP A record for {domain}");
        };
        Ok(addr.0)
    }

    #[tokio::test]
    async fn pings_follow_the_rules() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dns_addr = free_dns_addr().await?;
        let ns_addr = loopback_ns().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: mixed-in
    type: mixed
    listen: '127.0.0.1:1080'
dns:
  enable: true
  listen: '{dns_addr}'
  mode: fake-ip
  ns:
    - '{ns_addr}'
outbounds:
  - {{ name: web, type: http, server: 127.0.0.1, port: 9 }}
  - {{ name: loopback, type: direct, bind-address: 127.0.0.1 }}
  - {{ name: tunnel, type: lfp, server: 127.0.0.1, port: 9, uuid: 00000000-0000-4000-8000-000000000001, transport: {{ type: tcp }} }}
route:
  - DOMAIN,web.example.test,web
  - DOMAIN,tunnel.example.test,tunnel
  - DOMAIN,direct.example.test,DIRECT
  - DST-IP-CIDR,127.0.0.2/32,REJECT
  - NETWORK,icmp,loopback
  - MATCH,REJECT
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(TestPlatform), false, None)?);
        let dns_svc = calibox_dns::prepare(engine.dns.clone(), cfg.dns.listen).await?;
        let _dns_task = tokio::spawn(dns_svc);

        let fake = resolve_fake_ip(dns_addr, "remote.example.test").await?;
        assert_eq!(fake.octets()[0], 198);
        let ping = |target: Ipv4Addr, seq: u16| {
            let source = SocketAddr::from(([172, 17, 20, 101], 0));
            let flow = Flow::new(
                Target::new(IpAddr::V4(target), 0),
                Origin::new("tun", source),
            );
            let echo = IcmpEchoRequest {
                id: 0x2233,
                seq,
                payload: b"direct".to_vec(),
                ipv6: false,
            };
            engine.ping_icmp(flow, echo)
        };
        for (seq, target) in [(1, fake), (2, Ipv4Addr::LOCALHOST)] {
            let rep = ping(target, seq).await?;
            assert_eq!((rep.id, rep.seq), (0x2233, seq));
            assert!(rep.ttl > 0);
            assert_eq!(rep.payload, b"direct");
        }
        let error = ping(Ipv4Addr::new(127, 0, 0, 2), 3).await.unwrap_err();
        assert!(error.to_string().contains("rejected"), "{error}");
        let web = resolve_fake_ip(dns_addr, "web.example.test").await?;
        let error = ping(web, 3).await.unwrap_err();
        assert!(error.to_string().contains("only carries L4T"), "{error}");
        // No domain has this address.
        let unmapped = Ipv4Addr::from(u32::from(fake) + 100);
        assert!(ping(unmapped, 3).await.is_err());

        // TCP packets go by the domain, too. Only a tunnel can find the address behind it.
        let tunnel = resolve_fake_ip(dns_addr, "tunnel.example.test").await?;
        let direct = resolve_fake_ip(dns_addr, "direct.example.test").await?;
        assert!(engine.has_tunnels());
        for (target, path) in [
            (tunnel, Path::Tunnel),
            (web, Path::Handler),
            (direct, Path::Handler),
            (unmapped, Path::Handler),
        ] {
            let source = SocketAddr::from(([172, 17, 20, 101], 40000));
            let target = Target::new(IpAddr::V4(target), 443);
            let flow = Flow::new(target, Origin::new("mixed-in", source));
            assert_eq!(engine.path(&flow, "tcp").await, path);
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_plain_direct_outbounds_are_for_the_kernel() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - {{ name: mixed-in, type: mixed, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: plain, type: direct }}
  - {{ name: bound, type: direct, bind-address: 127.0.0.1 }}
  - {{ name: lab, type: direct-lab }}
  - {{ name: proxy, type: socks5, server: 127.0.0.1, port: 9 }}
  - {{ name: tunnel, type: lfp, server: 127.0.0.1, port: 9, uuid: 00000000-0000-4000-8000-000000000001, transport: {{ type: tcp }} }}
groups:
  - {{ name: turns, type: load-balance, strategy: round-robin, proxies: [plain, proxy] }}
route:
  - DST-PORT,1,plain
  - DST-PORT,2,bound
  - DST-PORT,3,lab
  - DST-PORT,4,proxy
  - DST-PORT,5,REJECT
  - DST-PORT,6,turns
  - DST-PORT,8,tunnel
  - MATCH,DIRECT
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(TestPlatform), false, None)?);
        for (port, path) in [
            (1, Path::Kernel),
            (2, Path::Handler),
            (3, Path::Handler),
            (4, Path::Handler),
            (5, Path::Handler),
            // Always the first member would be wrong.
            (6, Path::Handler),
            (7, Path::Kernel),
        ] {
            let source = SocketAddr::from(([10, 213, 0, 2], 40000));
            let target = Target::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port);
            let flow = Flow::new(target, Origin::new("mixed-in", source));
            for network in ["tcp", "udp"] {
                assert_eq!(engine.path(&flow, network).await, path, "{network} {port}");
            }
        }
        let source = SocketAddr::from(([10, 213, 0, 2], 40000));
        let target = Target::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8);
        let flow = Flow::new(target, Origin::new("mixed-in", source));
        assert_eq!(engine.path(&flow, "tcp").await, Path::Tunnel);
        assert_eq!(engine.path(&flow, "udp").await, Path::Handler);
        Ok(())
    }

    #[tokio::test]
    async fn counts_direct_packets_and_rejected_connections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - {{ name: mixed-in, type: mixed, listen: '127.0.0.1:1080' }}
stats: {{ connections: true }}
sniffer:
  enable: true
  override-dest: false
route:
  - DST-PORT,8443,DIRECT
  - DST-PORT,5,REJECT
  - DOMAIN,example.org,REJECT
  - MATCH,DIRECT
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(TestPlatform), false, None)?);
        let flow = |port| {
            let source = SocketAddr::from(([10, 213, 0, 2], 40000));
            let target = Target::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port);
            Flow::new(target, Origin::new("mixed-in", source))
        };
        for network in ["tcp", "udp"] {
            // The domain rule needs the data, unless another rule comes first.
            assert_eq!(engine.path(&flow(443), network).await, Path::Handler);
            assert_eq!(engine.path(&flow(8443), network).await, Path::Kernel);
            assert_eq!(engine.path(&flow(22), network).await, Path::Kernel);

            let count = engine.count_packets(flow(22), network).await?;
            let count = count.context("not counted")?;
            assert!(count.upload(100) && count.download(1000));
            let shown = engine.stats.connections();
            let shown = &shown["connections"][0];
            assert_eq!(shown["upload"], 100);
            assert_eq!(shown["download"], 1000);
            assert_eq!(shown["chains"], serde_json::json!(["DIRECT"]));
            drop(count);

            let rejected = engine.count_packets(flow(5), network).await;
            assert!(rejected.is_err());
        }
        assert!(engine.connect(flow(5)).await.is_err());
        let shown = engine.stats.connections();
        assert!(shown["outbounds"]["REJECT"].is_object(), "{shown}");
        assert_eq!(shown["outbounds"]["DIRECT"]["download"], 2000);
        assert_eq!(shown["connections"], serde_json::json!([]));

        let old = engine.count_packets(flow(22), "tcp").await?;
        engine.reset_mode_connections();
        let new = engine.count_packets(flow(22), "tcp").await?;
        assert!(!old.context("not counted")?.upload(1));
        engine.stats.retired.cancel();
        assert!(new.context("not counted")?.upload(1));
        Ok(())
    }

    /// An HTTP proxy that answers every connection with an echo.
    async fn echo_proxy() -> Result<u16> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(stream.read_u8().await?);
                    }
                    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                    let (mut read, mut write) = stream.split();
                    tokio::io::copy(&mut read, &mut write).await
                });
            }
        });
        Ok(port)
    }

    #[tokio::test]
    async fn counts_each_connection_for_one_user() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let proxy = echo_proxy().await?;
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats: {{ users: true }}
users:
  - {{ name: alice, password: test-a }}
  - {{ name: bob, password: test-b }}
  - {{ name: carol, password: test-c, traffic-limit: 10 }}
inbounds:
  - {{ name: open, type: mixed, listen: '127.0.0.1:1080' }}
  - {{ name: known, type: mixed, listen: '127.0.0.1:1081', users: [{{ user: bob }}] }}
outbounds:
  - {{ name: a, type: http, server: 127.0.0.1, port: {proxy}, user: alice }}
  - {{ name: c, type: http, server: 127.0.0.1, port: {proxy}, user: carol }}
route:
  - DST-PORT,2,c
  - MATCH,a
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(TestPlatform), false, None)?);
        let used = |name: &str| engine.accounts[name].usage_pair();
        let flow = |inbound: &str, port| {
            let target = Target::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port);
            let origin = Origin::new(inbound, SocketAddr::from(([127, 0, 0, 1], 40000)));
            Flow::new(target, origin.user((inbound == "known").then_some(0)))
        };
        let echo = async |flow: Flow, len: usize| -> Result<()> {
            let mut stream = engine.connect(flow).await?;
            stream.write_all(&vec![7; len]).await?;
            stream.flush().await?;
            stream.read_exact(&mut vec![0; len]).await?;
            Ok(())
        };
        // Nobody logged in, so the user of the outbound counts.
        echo(flow("open", 1), 100).await?;
        assert_eq!(used("alice"), (100, 100));
        // The user of the inbound counts, and only that one. Another user's quota does not matter.
        echo(flow("known", 1), 30).await?;
        echo(flow("known", 2), 50).await?;
        assert_eq!(used("bob"), (80, 80));
        assert_eq!(used("alice"), (100, 100));
        assert_eq!(used("carol"), (0, 0));

        // The relay for sockets takes no shortcut around a quota.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
            let (accepted, _) = listener.accept().await?;
            let (relay, flow) = (engine.clone(), flow("open", 2));
            let relayed = tokio::spawn(async move {
                let reply = calibox_transport::TcpReply::default();
                relay.relay_tcp(accepted, flow, reply).await
            });
            client.write_all(&[7; 4]).await?;
            client.read_exact(&mut [0; 4]).await?;
            assert_eq!(used("carol"), (4, 4));
            drop(client);
            let _ = tokio::time::timeout(Duration::from_secs(5), relayed).await?;
        }
        assert!(echo(flow("open", 2), 6).await.is_err());
        assert_eq!(used("carol").0 + used("carol").1, 10);
        let error = echo(flow("open", 2), 1).await.unwrap_err();
        assert!(error.to_string().contains("quota"), "{error}");
        Ok(())
    }

    #[test]
    fn refuses_rules_that_cannot_work() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let build = |rule: &str| {
            let yaml = format!(
                r#"config:
  data-dir: '{}'
inbounds:
  - {{ name: mixed-in, type: mixed, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: web, type: http, server: 127.0.0.1, port: 9 }}
  - {{ name: tcp, type: socks5, server: 127.0.0.1, port: 9 }}
  - {{ name: ss, type: ss, server: 127.0.0.1, port: 9, cipher: aes-128-gcm, password: p, allow-udp: false }}
route:
  - '{rule}'
  - MATCH,DIRECT
"#,
                dir.path().display()
            );
            let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
            Engine::build(&cfg, Arc::new(TestPlatform), true, None).map(drop)
        };
        for rule in [
            "NETWORK,tcp,web",
            "NETWORK,udp,tcp",
            "NETWORK,udp,REJECT",
            "NETWORK,icmp,DIRECT",
            "DST-PORT,443,web",
            "NOT,((NETWORK,udp)),web",
        ] {
            build(rule).with_context(|| rule.to_owned())?;
        }
        for rule in [
            "NETWORK,udp,web",
            "NETWORK,udp,ss",
            "NETWORK,icmp,tcp",
            "AND,((NETWORK,udp),(DST-PORT,443)),web",
        ] {
            let error = format!("{:#}", build(rule).unwrap_err());
            assert!(error.contains("only carries"), "{rule}: {error}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod switch_behavior_tests {
    use super::*;
    use crate::platform::Native;
    use calibox_inbound::Listener;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    async fn free_port() -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        Ok(listener.local_addr()?.port())
    }

    async fn wait_tcp_ready(port: u16) -> Result<()> {
        timeout(Duration::from_secs(3), async {
            while TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }

    pub(super) async fn spawn_socks5_node(
        dir: &std::path::Path,
        upstream: Option<(&str, u16)>,
    ) -> Result<(u16, Arc<Engine>, tokio::task::JoinHandle<Result<()>>)> {
        let port = free_port().await?;
        let (outbounds_yaml, match_target) = match upstream {
            Some((host, up_port)) => (
                format!(
                    "outbounds:\n  - name: up\n    type: socks5\n    server: {host}\n    port: {up_port}\n"
                ),
                "up",
            ),
            None => (String::new(), "DIRECT"),
        };
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  connections: true
inbounds:
  - name: s5-in
    type: socks5
    listen: '127.0.0.1:{port}'
{outbounds_yaml}dns:
  enable: false
route:
  - MATCH,{match_target}
"#,
            dir.display()
        );
        let cfg = Config::parse(&dir.join(format!("node-{port}.yaml")), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
        let svc = Listener::new(&cfg.inbounds[0])?
            .start(engine.clone())
            .await?;
        let task = tokio::spawn(svc);
        wait_tcp_ready(port).await?;
        Ok((port, engine, task))
    }

    fn test_flow(host: &str, port: u16) -> Flow {
        Flow::new(
            Target::new(host, port),
            Origin::new("client-in", "127.0.0.1:40000".parse().unwrap()),
        )
    }

    #[test]
    fn proxies_snapshot_has_transport_and_layer_of_nodes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - {{ name: client-in, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: web, type: http, server: 127.0.0.1, port: 9 }}
  - {{ name: plain, type: direct }}
  - name: ss
    type: ss
    server: 127.0.0.1
    port: 9
    cipher: aes-128-gcm
    password: hidden-password
    transport: {{ type: adtp-udp-obfs, config: {{ obfs-password: hidden-password }} }}
groups:
  - {{ name: pool, type: select, proxies: [ss, web] }}
dns:
  enable: false
route:
  - MATCH,pool
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        let raw = Control::proxies(&engine);
        assert_eq!(raw["ss"]["transport"], "adtp-udp-obfs");
        assert!(raw["web"].get("transport").is_none());
        for (name, layer) in [
            ("ss", "l4ut"),
            ("web", "l4t"),
            ("plain", "l3"),
            ("DIRECT", "l3"),
        ] {
            assert_eq!(raw[name]["layer"], layer, "{name}");
        }
        for name in ["pool", "GLOBAL", "REJECT"] {
            assert!(raw[name].get("layer").is_none(), "{name}");
        }
        assert!(!raw.to_string().contains("hidden-password"));
        Ok(())
    }

    #[tokio::test]
    async fn proxies_snapshot_exposes_switch_behavior_and_defaults_to_reset_conn() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:1080'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 11081
groups:
  - name: default-group
    type: select
    proxies: [node-a, node-b]
  - name: keep-group
    type: select
    switch-behavior: keep-conn
    proxies: [node-a, node-b]
  - name: trans-group
    type: select
    switch-behavior: trans-conn
    proxies: [node-a, node-b]
  - name: transit-dialers
    type: dialer
    hide-and-seek: false
    switch-behavior: trans-conn
    proxies: [DIRECT, node-a]
dns:
  enable: false
route:
  - MATCH,default-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        let raw = Control::proxies(&engine);
        assert_eq!(raw["default-group"]["switch-behavior"], "reset-conn");
        assert_eq!(raw["keep-group"]["switch-behavior"], "keep-conn");
        assert_eq!(raw["trans-group"]["switch-behavior"], "trans-conn");
        assert_eq!(raw["transit-dialers"]["switch-behavior"], "trans-conn");
        assert_eq!(raw["GLOBAL"]["switch-behavior"], "reset-conn");
        Ok(())
    }

    #[tokio::test]
    async fn reset_conn_cancels_active_and_inflight_tcp_and_udp_even_without_connection_stats()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, _eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;

        // Slow blackhole listener that accepts TCP but never responds to SOCKS5 greeting.
        let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
        let slow_port = slow_listener.local_addr()?.port();
        let _slow_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = slow_listener.accept().await {
                held.push(sock);
            }
        });

        // TCP echo + hold server.
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // UDP echo server.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp_srv.local_addr()?.port();
        let _udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  persist: false
  users: false
  connections: false
  apps: false
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
  - name: node-slow
    type: socks5
    server: 127.0.0.1
    port: {slow_port}
groups:
  - name: sub-1
    type: select
    proxies: [node-a, node-b]
  - name: sub-2
    type: select
    proxies: [node-a, node-b]
  - name: reset-group
    type: select
    proxies: [sub-1, sub-2, node-b, node-slow]
dns:
  enable: false
route:
  - MATCH,reset-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. Open active TCP (both Handler::connect and Handler::open_tcp) and active UDP.
        let mut conn_stream = Handler::connect(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        conn_stream.write_all(b"ping").await?;
        let mut pong = [0u8; 4];
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"ping");

        let (mut open_stream, open_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        open_stream.write_all(b"hello").await?;
        let mut echo5 = [0u8; 5];
        open_stream.read_exact(&mut echo5).await?;
        assert_eq!(&echo5, b"hello");

        let mut udp_assoc = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .expect("UDP association");
        udp_assoc.send(b"u1".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u1");

        // 2. Switching reset-group from sub-1 -> sub-2 leaves effective leaf (`node-a`) unchanged:
        //    existing TCP and UDP flows must NOT be killed!
        Control::select(&*engine, "reset-group", "sub-2").unwrap();
        assert!(!open_close.is_cancelled());
        conn_stream.write_all(b"ok!!").await?;
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"ok!!");
        udp_assoc.send(b"u2".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u2");

        // 3. Switching reset-group to node-b changes effective leaf -> immediately cancels all three!
        let blocked_read = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            conn_stream.read(&mut buf).await
        });
        let blocked_udp = tokio::spawn(async move { udp_assoc.recv().await });
        tokio::task::yield_now().await;

        Control::select(&*engine, "reset-group", "node-b").unwrap();
        assert!(open_close.is_cancelled());
        let tcp_res = timeout(Duration::from_secs(1), blocked_read).await??;
        assert!(
            tcp_res.is_err(),
            "Handler::connect stream must abort on reset-conn"
        );
        let udp_res = timeout(Duration::from_secs(1), blocked_udp).await??;
        assert!(udp_res.is_err(), "UDP association must abort on reset-conn");

        // 4. In-flight slow handshake is also cancelled immediately on switch.
        Control::select(&*engine, "reset-group", "node-slow").unwrap();
        let eng_clone = engine.clone();
        let inflight = tokio::spawn(async move {
            Handler::open_tcp(&*eng_clone, test_flow("127.0.0.1", tcp_port)).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        Control::select(&*engine, "reset-group", "node-b").unwrap();
        let inflight_res = timeout(Duration::from_millis(500), inflight).await??;
        assert!(
            inflight_res.is_err(),
            "in-flight slow handshake must abort immediately"
        );

        Ok(())
    }

    #[tokio::test]
    async fn keep_conn_preserves_existing_tcp_and_udp_while_routing_new_flows_to_new_node()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let (port_a, eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;

        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_srv = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp_srv.local_addr()?.port();
        let _udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
groups:
  - name: keep-group
    type: select
    switch-behavior: keep-conn
    proxies: [node-a, node-b]
dns:
  enable: false
route:
  - MATCH,keep-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        let (mut tcp_old, tcp_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        let mut udp_old = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .unwrap();
        tcp_old.write_all(b"first").await?;
        let mut buf5 = [0u8; 5];
        tcp_old.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"first");
        udp_old.send(b"udp-1".to_vec()).await?;
        assert_eq!(udp_old.recv().await?, b"udp-1");

        let b_conns_before = Control::connections(&*eng_b)["connections"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(b_conns_before, 0);

        // Switch keep-group to node-b: old TCP and old UDP stay alive on node-a!
        Control::select(&*engine, "keep-group", "node-b").unwrap();
        assert!(!tcp_close.is_cancelled());
        tcp_old.write_all(b"still").await?;
        tcp_old.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"still");
        udp_old.send(b"udp-2".to_vec()).await?;
        assert_eq!(udp_old.recv().await?, b"udp-2");
        assert!(
            !Control::connections(&*eng_a)["connections"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Control::connections(&*eng_b)["connections"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // New flow after switch uses node-b!
        let mut tcp_new = Handler::connect(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        tcp_new.write_all(b"fresh").await?;
        tcp_new.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"fresh");
        assert_eq!(
            Control::connections(&*eng_b)["connections"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        Ok(())
    }

    #[tokio::test]
    async fn trans_conn_resets_tcp_and_hot_migrates_udp_with_drain_and_dialer_hop_switch()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let dir_c = tempfile::tempdir()?;
        let dir_hop1 = tempfile::tempdir()?;
        let dir_hop2 = tempfile::tempdir()?;

        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, _eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;
        let (port_c, _eng_c, _task_c) = spawn_socks5_node(dir_c.path(), None).await?;
        let (port_hop1, eng_hop1, _task_hop1) =
            spawn_socks5_node(dir_hop1.path(), Some(("127.0.0.1", port_c))).await?;
        let (port_hop2, eng_hop2, _task_hop2) =
            spawn_socks5_node(dir_hop2.path(), Some(("127.0.0.1", port_c))).await?;

        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // Controlled UDP server so we can inspect exit NAT source ports and inject a late packet
        // on the old exit socket during the 1.5s drain window!
        let udp_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let udp_port = udp_srv.local_addr()?.port();

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  connections: true
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
  - name: hop-1
    type: socks5
    server: 127.0.0.1
    port: {port_hop1}
  - name: hop-2
    type: socks5
    server: 127.0.0.1
    port: {port_hop2}
  - name: exit-via-dialer
    type: socks5
    server: 127.0.0.1
    port: {port_c}
    dialer-proxy: transit-dialers
groups:
  - name: transit-dialers
    type: dialer
    hide-and-seek: false
    switch-behavior: trans-conn
    proxies: [hop-1, hop-2]
  - name: trans-group
    type: select
    switch-behavior: trans-conn
    proxies: [node-a, node-b]
  - name: dialer-route
    type: select
    switch-behavior: trans-conn
    proxies: [exit-via-dialer, node-b]
dns:
  enable: false
route:
  - DOMAIN-KEYWORD,dialer,dialer-route
  - MATCH,trans-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. Open active TCP + active UDP on `trans-group` (initially `node-a`).
        let (_tcp_stream, tcp_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        let mut udp_assoc = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .unwrap();

        udp_assoc.send(b"before-switch".to_vec()).await?;
        let mut srv_buf = [0u8; 256];
        let (n1, peer_a) =
            timeout(Duration::from_secs(2), udp_srv.recv_from(&mut srv_buf)).await??;
        assert_eq!(&srv_buf[..n1], b"before-switch");
        udp_srv.send_to(b"reply-from-a", peer_a).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), udp_assoc.recv()).await??,
            b"reply-from-a"
        );

        // Verify live `/connections` shows `chains == ["node-a", "trans-group"]` for the UDP flow.
        let conns_before = Control::connections(&*engine);
        let udp_conn_before = conns_before["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["metadata"]["network"] == "udp")
            .expect("tracked UDP connection");
        let udp_conn_id = udp_conn_before["id"].as_str().unwrap().to_owned();
        assert_eq!(udp_conn_before["chains"], json!(["node-a", "trans-group"]));

        // 2. Switch `trans-group` -> `node-b`:
        //    - TCP must be cancelled immediately (fallback to reset-conn).
        //    - UDP make-before-break starts dialing `node-b` without stalling `send()`;
        //      once `node-b` connects, post-switch datagrams exit via `peer_b`, `chains`
        //      updates in-place, AND in-flight late packets on `peer_a` still drain!
        Control::select(&*engine, "trans-group", "node-b").unwrap();
        assert!(
            tcp_close.is_cancelled(),
            "trans-conn must reset TCP immediately"
        );

        let mut peer_b = peer_a;
        for _ in 0..40 {
            udp_assoc.send(b"after-switch".to_vec()).await?;
            let (n2, peer) =
                timeout(Duration::from_secs(2), udp_srv.recv_from(&mut srv_buf)).await??;
            assert_eq!(&srv_buf[..n2], b"after-switch");
            if peer != peer_a {
                peer_b = peer;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_ne!(
            peer_a, peer_b,
            "post-switch UDP datagram must exit via node-b"
        );

        // Inject a late packet back to `peer_a` (old exit-a NAT binding) AND a normal reply to `peer_b`!
        udp_srv.send_to(b"late-drain-a", peer_a).await?;
        udp_srv.send_to(b"reply-from-b", peer_b).await?;

        let r1 = timeout(Duration::from_secs(2), udp_assoc.recv()).await??;
        let r2 = timeout(Duration::from_secs(2), udp_assoc.recv()).await??;
        let mut received = vec![String::from_utf8(r1)?, String::from_utf8(r2)?];
        received.sort();
        assert_eq!(received, vec!["late-drain-a", "reply-from-b"]);

        // Verify the exact same UDP connection ID now reports `chains == ["node-b", "trans-group"]`!
        let conns_after = Control::connections(&*engine);
        let udp_conn_after = conns_after["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some(udp_conn_id.as_str()))
            .expect("same UDP connection still active after hot migration");
        assert_eq!(udp_conn_after["chains"], json!(["node-b", "trans-group"]));
        drop(udp_assoc);

        // 3. Test `type: dialer` (`hide-and-seek: false`, `switch-behavior: trans-conn`) hop switch!
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_echo_port = udp_echo.local_addr()?.port();
        let _echo_task = tokio::spawn(async move {
            let mut b = [0u8; 256];
            while let Ok((n, p)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], p).await;
            }
        });

        // Route via `dialer-route` (`exit-via-dialer` with `dialer-proxy: transit-dialers`).
        // Note: `127.0.0.1` doesn't match `DOMAIN-KEYWORD,dialer`, so select `exit-via-dialer` via
        // switching `GLOBAL` / routing `127.0.0.1` or opening flow after adding a rule / using `dialer-route`.
        Control::create_route_rule(
            &*engine,
            json!({"rule": format!("DST-PORT,{udp_echo_port},dialer-route")}),
        )
        .unwrap();

        let mut dialer_udp = Handler::associate(&*engine, test_flow("127.0.0.1", udp_echo_port))
            .await?
            .unwrap();
        dialer_udp.send(b"via-hop-1".to_vec()).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), dialer_udp.recv()).await??,
            b"via-hop-1"
        );
        assert!(
            !Control::connections(&*eng_hop1)["connections"]
                .as_array()
                .unwrap()
                .is_empty(),
            "initial dialer hop-1 should carry the tunnel"
        );
        assert!(
            Control::connections(&*eng_hop2)["connections"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Switch `transit-dialers` from `hop-1` to `hop-2`!
        Control::select(&*engine, "transit-dialers", "hop-2").unwrap();

        dialer_udp.send(b"via-hop-2".to_vec()).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), dialer_udp.recv()).await??,
            b"via-hop-2"
        );
        assert!(
            !Control::connections(&*eng_hop2)["connections"]
                .as_array()
                .unwrap()
                .is_empty(),
            "switched dialer hop-2 must carry the reconnected UDP tunnel"
        );

        Ok(())
    }

    #[tokio::test]
    async fn h5_unrelated_group_switch_preserves_keep_conn_dialer_flow() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _echo = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (hop1_port, _e1, _t1) = spawn_socks5_node(dir.path(), None).await?;
        let (hop2_port, _e2, _t2) = spawn_socks5_node(dir.path(), None).await?;
        let (exit_port, _ee, _te) = spawn_socks5_node(dir.path(), None).await?;
        let (other_port, _eo, _to) = spawn_socks5_node(dir.path(), None).await?;

        let yaml = format!(
            r#"
config:
  data-dir: "{}"
inbounds:
  - {{ name: socks-in, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: hop-1, type: socks5, server: 127.0.0.1, port: {hop1_port} }}
  - {{ name: hop-2, type: socks5, server: 127.0.0.1, port: {hop2_port} }}
  - {{ name: exit-via-dialer, type: socks5, server: 127.0.0.1, port: {exit_port}, dialer-proxy: keep-dialer }}
  - {{ name: other-a, type: socks5, server: 127.0.0.1, port: {other_port} }}
  - {{ name: other-b, type: socks5, server: 127.0.0.1, port: {exit_port} }}
groups:
  - name: keep-dialer
    type: dialer
    hide-and-seek: false
    switch-behavior: keep-conn
    proxies: [hop-1, hop-2]
  - name: sub-1
    type: select
    proxies: [exit-via-dialer]
  - name: sub-2
    type: select
    proxies: [exit-via-dialer]
  - name: main-group
    type: select
    switch-behavior: reset-conn
    proxies: [sub-1, sub-2]
  - name: unrelated-reset
    type: select
    switch-behavior: reset-conn
    proxies: [other-a, other-b]
dns:
  enable: false
route:
  - MATCH,main-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        let (_stream, close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        assert!(!close.is_cancelled());

        // 1. Switch `keep-dialer` (keep-conn) from hop-1 -> hop-2: flow stays alive AND
        //    its stored `dialer_entry_id` is refreshed.
        Control::select(&*engine, "keep-dialer", "hop-2").unwrap();
        assert!(
            !close.is_cancelled(),
            "keep-conn dialer switch must keep flow alive"
        );

        // 2. Switch an unrelated `reset-conn` non-dialer group: MUST NOT kill the retained flow!
        Control::select(&*engine, "unrelated-reset", "other-b").unwrap();
        assert!(
            !close.is_cancelled(),
            "unrelated non-dialer group switch must not kill keep-conn dialer flow"
        );

        // 3. Switch `main-group` from sub-1 -> sub-2 (same leaf exit-via-dialer): MUST NOT kill flow!
        Control::select(&*engine, "main-group", "sub-2").unwrap();
        assert!(
            !close.is_cancelled(),
            "same-leaf non-dialer switch must not falsely re-trigger on refreshed dialer_entry_id"
        );
        Ok(())
    }

    #[tokio::test]
    async fn m8_set_dialer_honors_hidden_group_behavior_and_noop_select() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _accept =
            tokio::spawn(async move { while let Ok((_s, _)) = tcp_srv.accept().await {} });

        let (hop1_port, _e1, _t1) = spawn_socks5_node(dir.path(), None).await?;
        let (hop2_port, _e2, _t2) = spawn_socks5_node(dir.path(), None).await?;
        let (mid_port, _em, _tm) = spawn_socks5_node(dir.path(), None).await?;
        let (leaf_port, _el, _tl) = spawn_socks5_node(dir.path(), None).await?;

        let yaml = format!(
            r#"
config:
  data-dir: "{}"
inbounds:
  - {{ name: socks-in, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: hop-1, type: socks5, server: 127.0.0.1, port: {hop1_port} }}
  - {{ name: hop-2, type: socks5, server: 127.0.0.1, port: {hop2_port} }}
  - {{ name: keep-edge, type: socks5, server: 127.0.0.1, port: {leaf_port}, dialer-proxy: hidden-keep, allowed-dialer-group: [hidden-keep] }}
  - {{ name: reset-mid, type: socks5, server: 127.0.0.1, port: {mid_port}, dialer-proxy: hidden-reset, allowed-dialer-group: [hidden-reset] }}
  - {{ name: reset-leaf, type: socks5, server: 127.0.0.1, port: {leaf_port}, dialer-proxy: reset-mid }}
groups:
  - name: hidden-keep
    type: dialer
    switch-behavior: keep-conn
    proxies: [hop-1, hop-2]
  - name: hidden-reset
    type: dialer
    switch-behavior: reset-conn
    proxies: [hop-1, hop-2]
  - name: sel
    type: select
    switch-behavior: reset-conn
    proxies: [keep-edge, reset-leaf]
dns:
  enable: false
route:
  - MATCH,sel
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. Open active TCP flow on `keep-edge` (uses hidden-keep dialer group with keep-conn).
        let (_s, close) = Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        assert!(!close.is_cancelled());

        // Switching `keep-edge` via set_dialer MUST honor `hidden-keep`'s `keep-conn` behavior!
        Control::set_dialer(&*engine, "keep-edge", Some("hop-2")).unwrap();
        assert!(
            !close.is_cancelled(),
            "set_dialer must honor hidden dialer group switch-behavior (keep-conn)"
        );

        // 2. No-op select (re-selecting already selected direct member `keep-edge`) must NOT cancel flow.
        Control::select(&*engine, "sel", "keep-edge").unwrap();
        assert!(
            !close.is_cancelled(),
            "no-op select of already-active member must not trigger on_switch"
        );

        // 3. Switching `reset-mid` (reset-conn) must also close flows of `reset-leaf`, which dials through it.
        Control::select(&*engine, "sel", "reset-leaf").unwrap();
        let (_s, close) = Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        assert!(!close.is_cancelled());
        Control::set_dialer(&*engine, "reset-mid", Some("hop-2")).unwrap();
        assert!(
            close.is_cancelled(),
            "transitive dependents must be reset on a dialer switch"
        );
        Ok(())
    }

    fn apply_patch(engine: &Engine, patch: Value) -> Result<(), ControlError> {
        let (next, saved, _) = parse_config_patch(&patch, engine.routing.load())?;
        engine.apply_config_switches(next, &saved, true)
    }

    async fn spawn_tcp_echo() -> Result<u16> {
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Ok(tcp_port)
    }

    async fn spawn_udp_echo() -> Result<u16> {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp_srv.local_addr()?.port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });
        Ok(udp_port)
    }

    async fn spawn_tag_tcp_server(tag: &'static [u8]) -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(tag).await;
            }
        });
        Ok(port)
    }

    #[tokio::test]
    async fn configs_snapshot_exposes_mode_switch_behavior_and_reflects_patches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let make_cfg = |extra: &str| -> Result<Config> {
            let yaml = format!(
                r#"config:
  data-dir: '{}'
{extra}inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:1080'
dns:
  enable: false
route:
  - MATCH,DIRECT
"#,
                dir.path().display()
            );
            Config::parse(&dir.path().join("cfg.yaml"), &yaml)
        };

        let def_engine = Engine::build(&make_cfg("")?, Arc::new(Native), false, None)?;
        assert_eq!(
            Control::configs(&def_engine)["mode-switch-behavior"],
            "reset-conn"
        );
        apply_patch(&def_engine, json!({"mode-switch-behavior": "keep-conn"})).unwrap();
        assert_eq!(
            Control::configs(&def_engine)["mode-switch-behavior"],
            "keep-conn"
        );

        let keep_engine = Engine::build(
            &make_cfg("  mode-switch-behavior: keep-conn\n")?,
            Arc::new(Native),
            false,
            None,
        )?;
        assert_eq!(
            Control::configs(&keep_engine)["mode-switch-behavior"],
            "keep-conn"
        );
        Ok(())
    }

    #[tokio::test]
    async fn mode_switch_reset_conn_cancels_active_and_inflight_flows_and_routes_new_mode()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
        let slow_port = slow_listener.local_addr()?.port();
        let _slow_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = slow_listener.accept().await {
                held.push(sock);
            }
        });
        let tcp_port = spawn_tcp_echo().await?;
        let udp_port = spawn_udp_echo().await?;
        let tag_direct_port = spawn_tag_tcp_server(b"DIRECT").await?;
        let client_port = free_port().await?;

        let yaml = format!(
            r#"config:
  data-dir: '{}'
  mode: rule
stats:
  persist: false
  users: false
  connections: false
  apps: false
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-slow
    type: socks5
    server: 127.0.0.1
    port: {slow_port}
groups:
  - name: GLOBAL
    type: select
    proxies: [node-a, node-slow, DIRECT]
dns:
  enable: false
route:
  - DST-PORT,{tag_direct_port},REJECT
  - MATCH,node-a
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. rule -> direct cancels active Handler::connect, relay_tcp, and proxied UDP.
        let mut conn_stream = Handler::connect(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        conn_stream.write_all(b"ping").await?;
        let mut pong = [0u8; 4];
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"ping");

        let mut udp_assoc = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .expect("UDP association");
        udp_assoc.send(b"u1".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u1");

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let relay_handle = {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let mut relay_client = TcpStream::connect(l.local_addr()?).await?;
            let (sock, _) = l.accept().await?;
            let eng = engine.clone();
            let task = tokio::spawn(async move {
                eng.relay_tcp(
                    sock,
                    test_flow("127.0.0.1", tcp_port),
                    calibox_transport::TcpReply::default(),
                )
                .await
            });
            relay_client.write_all(b"rel!").await?;
            let mut out = [0u8; 4];
            relay_client.read_exact(&mut out).await?;
            assert_eq!(&out, b"rel!");
            (relay_client, task)
        };

        // No-op switch (rule -> rule) must NOT disconnect active flows.
        apply_patch(&engine, json!({"mode": "rule"})).unwrap();
        conn_stream.write_all(b"noop").await?;
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"noop");
        udp_assoc.send(b"u2".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u2");

        let blocked_tcp = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            conn_stream.read(&mut buf).await
        });
        let blocked_udp = tokio::spawn(async move { udp_assoc.recv().await });
        tokio::task::yield_now().await;

        apply_patch(&engine, json!({"mode": "direct"})).unwrap();
        assert!(
            timeout(Duration::from_secs(1), blocked_tcp)
                .await??
                .is_err()
        );
        assert!(
            timeout(Duration::from_secs(1), blocked_udp)
                .await??
                .is_err()
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let (mut relay_client, relay_task) = relay_handle;
            let mut buf = [0u8; 16];
            let n = timeout(Duration::from_secs(1), relay_client.read(&mut buf)).await??;
            assert_eq!(n, 0, "relay_tcp must close on mode switch reset-conn");
            assert!(timeout(Duration::from_secs(1), relay_task).await??.is_ok());
        }

        // New connection immediately routes under direct (bypasses REJECT rule).
        let mut s = Handler::connect(&*engine, test_flow("127.0.0.1", tag_direct_port)).await?;
        let mut tag = [0u8; 6];
        s.read_exact(&mut tag).await?;
        assert_eq!(&tag, b"DIRECT");
        drop(s);

        // 2. direct -> global cancels active DIRECT UDP even with stats.connections: false (CancelAwareUdp).
        let mut direct_udp = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .expect("DIRECT UDP association");
        direct_udp.send(b"d1".to_vec()).await?;
        assert_eq!(direct_udp.recv().await?, b"d1");
        let blocked_direct_udp = tokio::spawn(async move { direct_udp.recv().await });
        tokio::task::yield_now().await;

        apply_patch(&engine, json!({"mode": "global"})).unwrap();
        assert!(
            timeout(Duration::from_secs(1), blocked_direct_udp)
                .await??
                .is_err(),
            "DIRECT UDP must abort on mode switch reset-conn even without stats"
        );

        // 3. global -> rule cancels in-flight slow handshake immediately.
        Control::select(&*engine, "GLOBAL", "node-slow").unwrap();
        let eng_clone = engine.clone();
        let inflight = tokio::spawn(async move {
            Handler::open_tcp(&*eng_clone, test_flow("127.0.0.1", tcp_port)).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        apply_patch(&engine, json!({"mode": "rule"})).unwrap();
        let inflight_res = timeout(Duration::from_millis(500), inflight).await??;
        assert!(
            inflight_res.is_err(),
            "in-flight slow dial must abort on mode switch reset-conn"
        );
        // Rule REJECT is active again.
        assert!(
            Handler::connect(&*engine, test_flow("127.0.0.1", tag_direct_port))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn mode_switch_keep_conn_preserves_existing_flows_and_routes_new_mode() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let tcp_port = spawn_tcp_echo().await?;
        let udp_port = spawn_udp_echo().await?;
        let tag_direct_port = spawn_tag_tcp_server(b"DIRECT").await?;
        let client_port = free_port().await?;

        let yaml = format!(
            r#"config:
  data-dir: '{}'
  mode: rule
stats:
  connections: false
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
dns:
  enable: false
route:
  - DST-PORT,{tag_direct_port},REJECT
  - MATCH,node-a
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // Open flows under rule mode (default mode-switch-behavior is reset-conn).
        let (mut tcp, close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        let mut udp = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .expect("UDP association");
        tcp.write_all(b"keep").await?;
        let mut buf = [0u8; 4];
        tcp.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"keep");
        udp.send(b"u1".to_vec()).await?;
        assert_eq!(udp.recv().await?, b"u1");

        // Atomic PATCH switching mode AND mode-switch-behavior to keep-conn must keep flows alive.
        apply_patch(
            &engine,
            json!({"mode": "direct", "mode-switch-behavior": "keep-conn"}),
        )
        .unwrap();
        assert!(!close.is_cancelled());
        tcp.write_all(b"live").await?;
        tcp.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"live");
        udp.send(b"u2".to_vec()).await?;
        assert_eq!(udp.recv().await?, b"u2");

        // New connections use direct mode immediately.
        let mut s = Handler::connect(&*engine, test_flow("127.0.0.1", tag_direct_port)).await?;
        let mut tag = [0u8; 6];
        s.read_exact(&mut tag).await?;
        assert_eq!(&tag, b"DIRECT");

        // Reverting mode override under keep-conn preserves existing flows.
        let keep_remaining = crate::state::SavedRuntimeConfig {
            mode_switch_behavior: Some(calibox_config::ModeSwitchBehavior::KeepConn),
            ..Default::default()
        };
        engine
            .apply_reverted_in_memory_state(&cfg, &keep_remaining)
            .unwrap();
        assert_eq!(engine.routing.load().mode, Mode::Rule);
        assert!(!close.is_cancelled());

        // Switching to global and reverting under reset-conn cancels existing flows.
        apply_patch(&engine, json!({"mode": "global"})).unwrap();
        assert!(!close.is_cancelled());
        let reset_remaining = crate::state::SavedRuntimeConfig::default();
        engine
            .apply_reverted_in_memory_state(&cfg, &reset_remaining)
            .unwrap();
        assert_eq!(engine.routing.load().mode, Mode::Rule);
        assert_eq!(
            engine.routing.load().mode_switch_behavior,
            calibox_config::ModeSwitchBehavior::ResetConn
        );
        assert!(
            close.is_cancelled(),
            "reverting mode override under reset-conn must cancel active flows"
        );
        Ok(())
    }
}

mod h9_and_m10_tests {
    use super::*;
    use crate::platform::Native;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn h9_engine_build_check_and_failure_do_not_mutate_perf_until_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let baseline_kb = 512usize;
        crate::state::set_sqlite_cache_kb(baseline_kb);

        let make_cfg = |kb: usize, extra_route: &str| -> Result<Config> {
            let yaml = format!(
                r#"
config:
  data-dir: "{}"
perf:
  sqlite-cache-kb: {kb}
dns:
  enable: false
inbounds:
  - {{ name: socks-in, type: socks5, listen: '127.0.0.1:1080' }}
route:
  - {extra_route}
"#,
                dir.path().display()
            );
            Config::parse(&dir.path().join("test.yaml"), &yaml)
        };

        // 1. `check = true` must NOT mutate global sqlite_cache_kb.
        let cfg_check = make_cfg(4096, "MATCH,DIRECT")?;
        let _ = Engine::build(&cfg_check, Arc::new(Native), true, None)?;
        assert_eq!(crate::state::sqlite_cache_kb(), baseline_kb);

        // 2. Failed `Engine::build(..., check = false)` must NOT mutate global sqlite_cache_kb.
        let cfg_bad = make_cfg(8192, "MATCH,NON_EXISTENT_OUTBOUND")?;
        assert!(Engine::build(&cfg_bad, Arc::new(Native), false, None).is_err());
        assert_eq!(crate::state::sqlite_cache_kb(), baseline_kb);

        // 3. Successful `Engine::build` still defers global perf mutation until `apply_published_perf()`.
        let cfg_ok = make_cfg(2048, "MATCH,DIRECT")?;
        let engine = Engine::build(&cfg_ok, Arc::new(Native), false, None)?;
        assert_eq!(crate::state::sqlite_cache_kb(), baseline_kb);
        engine.apply_published_perf();
        assert_eq!(crate::state::sqlite_cache_kb(), 2048);

        // Restore reasonable default.
        crate::state::set_sqlite_cache_kb(256);
        Ok(())
    }

    #[tokio::test]
    async fn m10_control_delay_respects_perf_probe_concurrency() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let srv = TcpListener::bind("127.0.0.1:0").await?;
        let srv_port = srv.local_addr()?.port();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_c = active.clone();
        let peak_c = peak.clone();
        let _srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                let active = active_c.clone();
                let peak = peak_c.clone();
                tokio::spawn(async move {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let yaml = format!(
            r#"
config:
  data-dir: "{}"
perf:
  probe-concurrency: 2
dns:
  enable: false
inbounds:
  - {{ name: socks-in, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: d1, type: direct }}
  - {{ name: d2, type: direct }}
  - {{ name: d3, type: direct }}
  - {{ name: d4, type: direct }}
  - {{ name: d5, type: direct }}
groups:
  - name: probe-group
    type: select
    proxies: [d1, d2, d3, d4, d5]
route:
  - MATCH,probe-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("delay.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        let res = Control::delay(
            &engine,
            "probe-group",
            true,
            calibox_webapi::Delay {
                url: format!("http://127.0.0.1:{srv_port}/generate_204"),
                timeout: Some(5000),
                expected: Some("204".into()),
                unified: None,
            },
        )
        .await
        .unwrap();
        let map = res.as_object().unwrap();
        assert_eq!(map.len(), 5);
        for k in ["d1", "d2", "d3", "d4", "d5"] {
            assert!(map[k].as_u64().unwrap() > 0, "probe {k} must succeed");
        }
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "peak probe concurrency {} exceeded perf.probe-concurrency=2",
            peak.load(Ordering::SeqCst)
        );
        Ok(())
    }
}

#[cfg(test)]
mod qos_tests {
    use super::*;
    use crate::platform::Native;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn build(
        dir: &std::path::Path,
        qos: &str,
        rules: &str,
        prev: Option<&Engine>,
    ) -> Result<Engine> {
        let yaml = format!(
            "config: {{data-dir: '{}'}}\nqos: {qos}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\nroute: {rules}\n",
            dir.display()
        );
        let cfg = Config::parse(&dir.join("test.yaml"), &yaml)?;
        Engine::build(&cfg, Arc::new(Native), false, prev)
    }

    fn flow(host: &str, port: u16) -> Flow {
        Flow::new(
            Target::new(host, port),
            Origin::new("local", "127.0.0.1:50000".parse().unwrap()),
        )
    }

    /// Whether the outbound of a flow to `host` is wrapped by the shaper.
    async fn shaped(engine: &Engine, host: &str) -> bool {
        let dispatcher = engine.dispatcher();
        let mut flow = flow(host, 80);
        let pre = dispatcher.prepare(&flow).await.unwrap();
        let decision = dispatcher
            .dispatch(&mut flow, pre, "tcp", None, None)
            .await
            .unwrap();
        !Arc::ptr_eq(&dispatcher.tcp_outbound(&decision), &engine.nodes["DIRECT"])
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn owner_lookup_gets_the_address_that_the_client_is_connected_to() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            "config: {{data-dir: '{}'}}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}, {{name: tp, type: tproxy, listen: '127.0.0.1:1081'}}]\ndns: {{enable: false}}\nroute: ['MATCH,DIRECT']\n",
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
        let dispatcher = Engine::build(&cfg, Arc::new(Native), false, None)?.dispatcher();
        let original = Some("192.0.2.1:443".parse()?);
        let peer = |inbound: &str, port, original| {
            let mut flow = flow("192.0.2.1", 443);
            flow.origin.client.inbound = inbound.into();
            flow.origin.ingress.port = port;
            dispatcher.client_peer(&flow, original)
        };
        let listener = Some("127.0.0.1:1080".parse()?);
        assert_eq!(peer("local", Some(1080), original), listener);
        assert_eq!(peer("local", Some(1080), None), listener);
        assert_eq!(peer("tp", Some(1081), original), original);
        assert_eq!(peer("tun", None, original), original);
        Ok(())
    }

    #[tokio::test]
    async fn only_flows_that_need_it_are_shaped() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let weighted = "['DOMAIN,a.test,DIRECT,p200:l1MiB2', 'MATCH,DIRECT']";
        // Off: rules keep their QoS but every flow uses the plain outbound.
        for off in ["{}", "{enable: false, up: 1MB, down: 1MB}"] {
            let engine = build(dir.path(), off, weighted, None)?;
            assert!(engine.qos.is_none());
            assert!(!shaped(&engine, "a.test").await && !shaped(&engine, "b.test").await);
        }
        // Without any weight there is nothing to share, so other flows stay untouched.
        let limited = "['DOMAIN,a.test,DIRECT,l1MiB2', 'MATCH,DIRECT']";
        let engine = build(dir.path(), "{enable: true}", limited, None)?;
        assert!(shaped(&engine, "a.test").await && !shaped(&engine, "b.test").await);
        // A weighted rule added at runtime brings every new flow in.
        Control::create_route_rule(&engine, json!({"rule": "DOMAIN,c.test,DIRECT,p10"})).unwrap();
        assert!(shaped(&engine, "b.test").await);

        let first = build(dir.path(), "{enable: true}", weighted, None)?;
        let same = build(dir.path(), "{enable: true}", weighted, Some(&first))?;
        let other = build(
            dir.path(),
            "{enable: true, up: 1MB}",
            weighted,
            Some(&first),
        )?;
        let qos = |engine: &Engine| engine.qos.clone().unwrap();
        assert!(Arc::ptr_eq(&qos(&first), &qos(&same)));
        assert!(!Arc::ptr_eq(&qos(&first), &qos(&other)));
        assert!(build(dir.path(), "{enable: true, up: fast}", weighted, None).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn limits_real_tcp_and_udp_flows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let rules = "['MATCH,DIRECT,l2MB0.5']";
        let engine = build(dir.path(), "{enable: true}", rules, None)?;

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = server.local_addr()?.port();
        tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.unwrap();
            let _ = socket.write_all(&vec![7; 3_000_000]).await;
        });
        let start = std::time::Instant::now();
        let mut stream = engine.connect(flow("127.0.0.1", port)).await?;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await?;
        assert_eq!(data.len(), 3_000_000);
        // 1 MB from the bucket, 2 MB at 2 MB/s.
        let spent = start.elapsed().as_secs_f64();
        assert!((0.9..1.6).contains(&spent), "{spent}");

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let port = echo.local_addr()?.port();
        tokio::spawn(async move {
            let mut buf = [0; 100];
            let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..len], peer).await.unwrap();
        });
        let mut session = engine.associate(flow("127.0.0.1", port)).await?.unwrap();
        session.send(b"ping".to_vec()).await?;
        assert_eq!(
            timeout(Duration::from_secs(5), session.recv()).await??,
            b"ping"
        );
        Ok(())
    }
}

#[cfg(test)]
mod dns_route_tests {
    use super::*;
    use crate::platform::Native;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{RData, Record, RecordType, rdata::A},
    };
    use std::net::SocketAddr;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    const DIRECT: &str = "203.0.113.1";
    const EXIT: &str = "203.0.113.2";

    fn answer(query: &[u8], ip: &str) -> Vec<u8> {
        let request = Message::from_vec(query).unwrap();
        let question = request.queries()[0].clone();
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .add_query(question.clone());
        if question.query_type() == RecordType::A {
            let data = RData::A(A(ip.parse().unwrap()));
            response.add_answer(Record::from_rdata(question.name().clone(), 60, data));
        }
        response.to_vec().unwrap()
    }

    /// A DNS server that answers `DIRECT`.
    async fn dns_server() -> Result<SocketAddr> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&answer(&buf[..n], DIRECT), peer).await;
            }
        });
        Ok(addr)
    }

    /// A SOCKS5 server without UDP. Every DNS server behind it answers `EXIT`.
    async fn proxy_server() -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _: std::io::Result<()> = async {
                        let methods = stream.read_u16().await? as u8;
                        stream.read_exact(&mut vec![0; methods.into()]).await?;
                        stream.write_all(&[5, 0]).await?;
                        // Only IPv4 destinations are used here.
                        let mut request = [0; 10];
                        stream.read_exact(&mut request).await?;
                        let status = if request[1] == 1 { 0 } else { 7 };
                        stream
                            .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
                            .await?;
                        if status != 0 {
                            return Ok(());
                        }
                        loop {
                            let mut query = vec![0; stream.read_u16().await?.into()];
                            stream.read_exact(&mut query).await?;
                            let response = answer(&query, EXIT);
                            stream.write_u16(response.len() as u16).await?;
                            stream.write_all(&response).await?;
                        }
                    }
                    .await;
                });
            }
        });
        Ok(port)
    }

    struct Setup {
        dir: tempfile::TempDir,
        ns: SocketAddr,
        proxy: u16,
    }

    impl Setup {
        async fn new() -> Result<Self> {
            Ok(Self {
                dir: tempfile::tempdir()?,
                ns: dns_server().await?,
                proxy: proxy_server().await?,
            })
        }

        fn build(&self, dns: &str, previous: Option<&Engine>) -> Result<Engine> {
            let yaml = format!(
                "config: {{data-dir: '{}'}}\n\
                 inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\n\
                 outbounds: [{{name: exit, type: socks5, server: 127.0.0.1, port: {}}}]\n\
                 dns: {{ipv6: false, ns: ['{}'], {dns}}}\n\
                 route:\n\
                 - DST-PORT,9999,REJECT\n\
                 - DOMAIN-SUFFIX,direct.example,DIRECT\n\
                 - DOMAIN-SUFFIX,ads.example,REJECT\n\
                 - MATCH,exit\n",
                self.dir.path().display(),
                self.proxy,
                self.ns,
            );
            let cfg = Config::parse(&self.dir.path().join("test.yaml"), &yaml)?;
            Engine::build(&cfg, Arc::new(Native), false, previous)
        }
    }

    /// The address a client gets, or the DNS status code.
    async fn query(engine: &Engine, name: &str) -> String {
        let answer = engine.dns.query(name, "A").await.unwrap();
        match answer["Answer"][0]["data"].as_str() {
            Some(ip) => ip.to_owned(),
            None => answer["Status"].to_string(),
        }
    }

    #[tokio::test]
    async fn queries_follow_the_route_in_both_modes() -> Result<()> {
        let setup = Setup::new().await?;
        for dns in [
            "mode: redir-host",
            "dns-route: follow-route, fake-ip-filter: ['+.example']",
        ] {
            let engine = setup.build(dns, None)?;
            assert_eq!(query(&engine, "www.direct.example").await, DIRECT, "{dns}");
            assert_eq!(query(&engine, "www.other.example").await, EXIT, "{dns}");
            assert_eq!(query(&engine, "www.ads.example").await, "3", "{dns}");
            for name in ["localhost", "app.LOCALHOST"] {
                let route = engine
                    .dns_route
                    .route(name, calibox_dns::QueryOrigin::Client)?;
                assert!(matches!(route, calibox_dns::QueryRoute::Direct), "{name}");
            }
            // A connection that already leaves through DIRECT.
            let direct = engine.dns.direct_addresses("www.other.example", 80).await?;
            assert_eq!(direct[0].ip().to_string(), DIRECT, "{dns}");

            // Answers are not reused for another outbound.
            for (mode, ip) in [(Mode::Global, EXIT), (Mode::Direct, DIRECT)] {
                engine.routing.store(Routing {
                    mode,
                    ..engine.routing.load()
                });
                for name in ["www.direct.example", "www.other.example"] {
                    assert_eq!(query(&engine, name).await, ip, "{dns} {mode:?} {name}");
                }
            }

            // The nodes, the resolver and its route must not keep each other alive.
            let route = Arc::downgrade(&engine.dns_route);
            drop(engine);
            assert!(route.upgrade().is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn prefer_quic_follows_the_route() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let build = |mitm: &str| {
            let yaml = format!(
                "config: {{data-dir: '{}'}}\n\
                 inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\n\
                 outbounds:\n\
                 - {{name: LAB, type: direct-lab, prefer-quic: true}}\n\
                 - {{name: PLAIN, type: direct-lab}}\n\
                 groups: [{{name: PICK, type: select, proxies: [LAB, PLAIN]}}]\n\
                 dns: {{ns: ['127.0.0.1:1'], dns-route: ['MATCH,LAB']}}\n\
                 {mitm}\n\
                 route:\n\
                 - AND,((DOMAIN,port.example),(DST-PORT,80)),DIRECT\n\
                 - DOMAIN,lab.example,LAB\n\
                 - DOMAIN,plain.example,PLAIN\n\
                 - DOMAIN,group.example,PICK\n\
                 - DOMAIN,port.example,LAB\n\
                 - MATCH,DIRECT\n",
                dir.path().display(),
            );
            let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
            Engine::build(&cfg, Arc::new(Native), false, None)
        };
        let engine = build("")?;
        let prefers = |engine: &Engine, name: &str| engine.dns_route.prefer_quic(name).is_some();
        for (name, expected) in [
            ("lab.example", true),
            ("group.example", true),
            ("port.example", true),
            ("plain.example", false),
            ("other.example", false),
        ] {
            assert_eq!(prefers(&engine, name), expected, "{name}");
        }
        engine.groups.select("PICK", "PLAIN")?;
        assert!(!prefers(&engine, "group.example"));
        engine.routing.store(Routing {
            mode: Mode::Direct,
            ..engine.routing.load()
        });
        assert!(!prefers(&engine, "lab.example"));

        // Sites that are decrypted stay on TCP.
        let engine = build("mitm: {enable: true, hosts: ['lab.example']}")?;
        assert!(!prefers(&engine, "lab.example"));
        assert!(prefers(&engine, "group.example"));
        let route = Arc::downgrade(&engine.dns_route);
        drop(engine);
        assert!(route.upgrade().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn own_rules_come_first_except_for_proxy_servers() -> Result<()> {
        let setup = Setup::new().await?;
        let engine = setup.build(
            "mode: redir-host, dns-route: ['DOMAIN-SUFFIX,direct.example,exit', 'DOMAIN,a.other.example,DIRECT']",
            None,
        )?;
        assert_eq!(query(&engine, "www.direct.example").await, EXIT);
        assert_eq!(query(&engine, "a.other.example").await, DIRECT);
        assert_eq!(query(&engine, "b.other.example").await, EXIT);
        let host = "www.direct.example";
        assert_eq!(
            engine.dns.direct_addresses(host, 80).await?[0]
                .ip()
                .to_string(),
            EXIT
        );
        let server = engine.dns.proxy_server_addresses(host, 80).await?;
        assert_eq!(server[0].ip().to_string(), DIRECT);
        engine.reload_router()?;
        engine.dns.flush_dns();
        assert_eq!(query(&engine, host).await, EXIT);

        for bad in [
            "dns-route: ['DST-GEOIP,CN,exit']",
            "dns-route: ['DST-PORT,53,exit']",
            "dns-route: ['MATCH,missing']",
            "dns-route: ['DOMAIN,a.example']",
            "dns-route: follow",
            "mode: normal",
        ] {
            assert!(setup.build(bad, None).is_err(), "{bad}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn real_addresses_are_routed_by_domain_and_connected_to() -> Result<()> {
        let setup = Setup::new().await?;
        for mode in ["mode: redir-host", "fake-ip-filter: ['+.example']"] {
            let dns = format!(
                "{mode}, hosts: {{enable: true, entries: {{nas.direct.example: 192.0.2.7}}}}"
            );
            let mut engine = setup.build(&dns, None)?;
            assert_eq!(engine.dns.pool.is_none(), mode == "mode: redir-host");
            assert_eq!(query(&engine, "www.direct.example").await, DIRECT);
            assert_eq!(query(&engine, "nas.direct.example").await, "192.0.2.7");
            // The address is still known after a reload.
            engine = setup.build(&dns, Some(&engine))?;

            let dispatch = async |engine: &Engine, ip: &str| {
                let mut flow = Flow::new(
                    Target::new(ip, 443),
                    Origin::new("local", "127.0.0.1:50000".parse().unwrap()),
                );
                let dispatcher = engine.dispatcher();
                let pre = dispatcher.prepare(&flow).await?;
                let decision = dispatcher
                    .dispatch(&mut flow, pre, "tcp", None, None)
                    .await?;
                assert_eq!(flow.target.host, ip);
                Result::<_>::Ok((decision.chains[0].clone(), decision.sniff_host))
            };
            let direct = |domain: &str| ("DIRECT".to_owned(), Some(domain.to_owned()));
            assert_eq!(
                dispatch(&engine, DIRECT).await?,
                direct("www.direct.example")
            );
            assert_eq!(
                dispatch(&engine, "192.0.2.7").await?,
                direct("nas.direct.example")
            );
            assert_eq!(dispatch(&engine, "192.0.2.8").await?, ("exit".into(), None));

            Control::flush_fakeip(&engine).unwrap();
            assert_eq!(dispatch(&engine, DIRECT).await?, ("exit".into(), None));
        }
        Ok(())
    }

    #[tokio::test]
    async fn proxy_relookup_sends_the_domain_to_proxies() -> Result<()> {
        let setup = Setup::new().await?;
        let dispatch = async |engine: &Engine, ip: &str, sniffed: Option<&str>| {
            let mut flow = Flow::new(
                Target::new(ip, 443),
                Origin::new("local", "127.0.0.1:50000".parse().unwrap()),
            );
            let dispatcher = engine.dispatcher();
            let pre = dispatcher.prepare(&flow).await?;
            let sniffed = sniffed.map(|domain| calibox_sniffer::SniffResult {
                domain: Some(domain.into()),
                protocol: calibox_sniffer::Protocol::Tls,
                override_destination: false,
            });
            let decision = dispatcher
                .dispatch(&mut flow, pre, "tcp", sniffed, None)
                .await?;
            Result::<_>::Ok((decision.chains[0].clone(), flow.target.host.to_string()))
        };
        let exit = |host: &str| ("exit".to_owned(), host.to_owned());
        let hosts = "hosts: {enable: true, entries: {nas.other.example: 192.0.2.7}}";
        for mode in [
            "mode: redir-host",
            "fake-ip-filter: ['+.other.example', '+.direct.example']",
        ] {
            let (name, other) = ("www.other.example", "www.unrelated.example");
            let engine = setup.build(&format!("{mode}, {hosts}"), None)?;
            assert_eq!(query(&engine, name).await, EXIT);
            assert_eq!(dispatch(&engine, EXIT, None).await?, exit(EXIT), "{mode}");

            let dns = format!("{mode}, {hosts}, proxy-relookup: true");
            let mut engine = setup.build(&dns, None)?;
            assert_eq!(dispatch(&engine, EXIT, None).await?, exit(EXIT), "{mode}");
            assert_eq!(query(&engine, name).await, EXIT);
            engine = setup.build(&dns, Some(&engine))?;
            assert_eq!(dispatch(&engine, EXIT, None).await?, exit(name), "{mode}");
            assert_eq!(
                dispatch(&engine, EXIT, Some(name)).await?,
                exit(name),
                "{mode}"
            );
            assert_eq!(
                dispatch(&engine, EXIT, Some(other)).await?,
                exit(EXIT),
                "{mode}"
            );
            // The proxy does not know the addresses in `hosts`.
            assert_eq!(query(&engine, "nas.other.example").await, "192.0.2.7");
            assert_eq!(
                dispatch(&engine, "192.0.2.7", None).await?,
                exit("192.0.2.7"),
                "{mode}"
            );

            Control::flush_fakeip(&engine).unwrap();
            assert_eq!(dispatch(&engine, EXIT, None).await?, exit(EXIT), "{mode}");

            // DIRECT connects to the address that the client chose.
            engine.routing.store(Routing {
                mode: Mode::Direct,
                ..engine.routing.load()
            });
            let ip = query(&engine, name).await;
            let direct = ("DIRECT".to_owned(), ip.clone());
            assert_eq!(dispatch(&engine, &ip, None).await?, direct, "{mode}");
        }

        // A flush clears the Fake-IPs as well.
        let engine = setup.build(
            "fake-ip-filter: ['+.direct.example'], proxy-relookup: true",
            None,
        )?;
        let fake = query(&engine, "www.other.example").await;
        assert_eq!(
            dispatch(&engine, &fake, None).await?,
            exit("www.other.example")
        );
        Control::flush_fakeip(&engine).unwrap();
        assert!(dispatch(&engine, &fake, None).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_shared_address_keeps_the_domain_it_was_routed_by() -> Result<()> {
        let setup = Setup::new().await?;
        let engine = setup.build("mode: redir-host, proxy-relookup: true", None)?;
        let (routed, later) = ("a.other.example", "b.other.example");
        assert_eq!(query(&engine, routed).await, EXIT);
        let mut flow = Flow::new(
            Target::new(EXIT, 443),
            Origin::new("local", "127.0.0.1:50000".parse()?),
        );
        let dispatcher = engine.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        assert_eq!(query(&engine, later).await, EXIT);
        let decision = dispatcher
            .dispatch(&mut flow, pre, "tcp", None, None)
            .await?;
        assert_eq!(decision.sniff_host.as_deref(), Some(routed));
        assert_eq!(flow.target.host, routed);
        Ok(())
    }

    #[tokio::test]
    async fn retired_engines_do_not_answer() -> Result<()> {
        let setup = Setup::new().await?;
        let engine = setup.build("mode: redir-host", None)?;
        let dns = engine.dns.clone();
        assert!(dns.query("www.direct.example", "A").await.is_ok());
        drop(engine);
        assert!(dns.query("www.direct.example", "A").await.is_err());
        Ok(())
    }

    /// A SOCKS5 server that reports the destination host of each UDP datagram.
    async fn udp_proxy(seen: tokio::sync::mpsc::UnboundedSender<String>) -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let methods = stream.read_u16().await? as u8;
                    stream.read_exact(&mut vec![0; methods.into()]).await?;
                    stream.write_all(&[5, 0]).await?;
                    stream.read_exact(&mut [0; 10]).await?;
                    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1]).await?;
                    stream.write_u16(udp_port).await?;
                    // The association lasts as long as this connection.
                    let _ = stream.read_u8().await;
                    std::io::Result::Ok(())
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((n, _)) = udp.recv_from(&mut buf).await {
                let host = match &buf[3..n] {
                    [1, ip @ ..] => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                    [3, len, name @ ..] => {
                        String::from_utf8_lossy(&name[..usize::from(*len)]).into_owned()
                    }
                    _ => "?".into(),
                };
                let _ = seen.send(host);
            }
        });
        Ok(port)
    }

    #[tokio::test]
    async fn a_live_udp_switch_picks_the_destination_for_the_new_outbound() -> Result<()> {
        let (seen, mut at_proxy) = tokio::sync::mpsc::unbounded_channel();
        let proxy = udp_proxy(seen).await?;
        let target = UdpSocket::bind("127.0.0.1:0").await?;

        // The domain moves to another address after the app has looked it up.
        let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ns = UdpSocket::bind("127.0.0.1:0").await?;
        let ns_addr = ns.local_addr()?;
        let has_moved = moved.clone();
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok((n, peer)) = ns.recv_from(&mut buf).await {
                let moved = has_moved.load(std::sync::atomic::Ordering::SeqCst);
                let ip = if moved { "127.0.0.2" } else { "127.0.0.1" };
                let _ = ns.send_to(&answer(&buf[..n], ip), peer).await;
            }
        });

        let dir = tempfile::tempdir()?;
        let yaml = format!(
            "config: {{data-dir: '{}'}}\n\
             inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\n\
             outbounds: [{{name: exit, type: socks5, server: 127.0.0.1, port: {proxy}}}]\n\
             groups: [{{name: pick, type: select, switch-behavior: trans-conn, proxies: [exit, DIRECT]}}]\n\
             dns: {{mode: redir-host, proxy-relookup: true, ipv6: false, ns: ['{ns_addr}'], \
             dns-route: ['MATCH,DIRECT']}}\n\
             route: ['MATCH,pick']\n",
            dir.path().display(),
        );
        let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
        assert_eq!(query(&engine, "www.example").await, "127.0.0.1");
        moved.store(true, std::sync::atomic::Ordering::SeqCst);
        engine.dns.flush_dns();

        let flow = Flow::new(
            Target::new("127.0.0.1", target.local_addr()?.port()),
            Origin::new("local", "127.0.0.1:50000".parse()?),
        );
        let mut udp = Handler::associate(&*engine, flow).await?.unwrap();
        udp.send(b"one".to_vec()).await?;
        let wait = Duration::from_secs(3);
        assert_eq!(
            timeout(wait, at_proxy.recv()).await?.unwrap(),
            "www.example"
        );

        Control::select(&*engine, "pick", "DIRECT").unwrap();
        let mut buf = [0; 64];
        timeout(wait, async {
            loop {
                udp.send(b"two".to_vec()).await?;
                if timeout(Duration::from_millis(20), target.recv_from(&mut buf))
                    .await
                    .is_ok()
                {
                    return Result::<_>::Ok(());
                }
            }
        })
        .await??;

        while at_proxy.try_recv().is_ok() {}
        Control::select(&*engine, "pick", "exit").unwrap();
        let host = timeout(wait, async {
            loop {
                udp.send(b"three".to_vec()).await?;
                if let Ok(host) = timeout(Duration::from_millis(20), at_proxy.recv()).await {
                    return Result::<_>::Ok(host.unwrap());
                }
            }
        })
        .await??;
        assert_eq!(host, "www.example");
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod find_tests {
    use super::*;
    use crate::platform::Inspect;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;

    /// Every socket belongs to one process. Counts the lookups.
    #[derive(Default)]
    struct OneProcess(AtomicUsize);

    impl Platform for OneProcess {
        fn system_hosts(&self) -> Result<String> {
            Ok(String::new())
        }
        fn owner(
            &self,
            _: SocketAddr,
            _: Option<SocketAddr>,
            _: &str,
            inspect: Inspect,
        ) -> Option<calibox_linux::SocketOwner> {
            self.0.fetch_add(1, Ordering::Relaxed);
            let inspect_process = inspect != Inspect::Nothing;
            Some(calibox_linux::SocketOwner {
                uid: 1000,
                gid: inspect_process.then_some(100),
                mark: Some(7),
                path: inspect_process.then(|| "/usr/bin/curl".into()),
                name: inspect_process.then(|| "curl".into()),
            })
        }
        fn system_proxy(&self, _: &str, _: SocketAddr) -> Result<Box<dyn Send>> {
            anyhow::bail!("unused")
        }
    }

    struct Setup {
        dir: tempfile::TempDir,
        platform: Arc<OneProcess>,
        engine: Engine,
    }

    fn setup(find: &str, rules: &[&str]) -> Result<Setup> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            "config: {{data-dir: '{}'}}\nperf: {{route: {find}}}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\noutbounds: [{{name: hit, type: socks5, server: 127.0.0.1, port: 1081}}]\nroute: {}\n",
            dir.path().display(),
            json!(rules)
        );
        let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
        let platform = Arc::new(OneProcess::default());
        let engine = Engine::build(&cfg, platform.clone(), false, None)?;
        Ok(Setup {
            dir,
            platform,
            engine,
        })
    }

    impl Setup {
        /// The outbound, the process, the UID and the number of lookups of a new connection.
        async fn connect(&self) -> (String, Option<String>, Option<u32>, usize) {
            let before = self.platform.0.load(Ordering::Relaxed);
            let dispatcher = self.engine.dispatcher();
            let mut flow = Flow::new(
                Target::new("a.test", 80),
                Origin::new("local", "127.0.0.1:50000".parse().unwrap()),
            );
            let pre = dispatcher.prepare(&flow).await.unwrap();
            let decision = dispatcher
                .dispatch(&mut flow, pre, "tcp", None, None)
                .await
                .unwrap();
            assert_eq!(decision.process.is_some(), decision.path.is_some());
            let lookups = self.platform.0.load(Ordering::Relaxed) - before;
            assert!(self.engine.needs_owner() || lookups == 0);
            (
                decision.chains[0].clone(),
                decision.process,
                decision.uid,
                lookups,
            )
        }
    }

    #[tokio::test]
    async fn owner_is_looked_up_as_configured() -> Result<()> {
        let curl = || Some("curl".to_owned());
        for (find, rule, expected) in [
            // On demand by default. A lookup keeps everything that it finds.
            ("{}", "DOMAIN,x.test,hit", ("DIRECT", None, None, 0)),
            (
                "{}",
                "PROCESS-NAME,curl,hit",
                ("hit", curl(), Some(1000), 1),
            ),
            ("{}", "UID,1000,hit", ("hit", None, Some(1000), 1)),
            ("{}", "GID,100,hit", ("hit", curl(), Some(1000), 1)),
            ("{}", "FWMARK,7,hit", ("hit", None, Some(1000), 1)),
            (
                "{}",
                "AND,((UID,1000),(PROCESS-PATH,/usr/bin/curl)),hit",
                ("hit", curl(), Some(1000), 1),
            ),
            (
                "{find-process: off}",
                "PROCESS-NAME,curl,hit",
                ("DIRECT", None, None, 0),
            ),
            (
                "{find-process: off}",
                "GID,100,hit",
                ("DIRECT", None, Some(1000), 1),
            ),
            (
                "{find-process: off}",
                "UID,1000,hit",
                ("hit", None, Some(1000), 1),
            ),
            (
                "{find-process: always}",
                "DOMAIN,x.test,hit",
                ("DIRECT", curl(), Some(1000), 1),
            ),
            (
                "{find-socket: always}",
                "DOMAIN,x.test,hit",
                ("DIRECT", None, Some(1000), 1),
            ),
            (
                "{find-socket: off}",
                "UID,1000,hit",
                ("DIRECT", None, None, 0),
            ),
            (
                "{find-socket: off}",
                "FWMARK,7,hit",
                ("DIRECT", None, None, 0),
            ),
            // The process is found through the socket.
            (
                "{find-socket: off, find-process: always}",
                "PROCESS-NAME,curl,hit",
                ("DIRECT", None, None, 0),
            ),
        ] {
            let result = setup(find, &[rule, "MATCH,DIRECT"])?.connect().await;
            let (target, process, uid, lookups) = expected;
            assert_eq!(
                result,
                (target.to_owned(), process, uid, lookups),
                "{find} {rule}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn owner_is_not_looked_up_for_connections_decided_before() -> Result<()> {
        let curl = || Some("curl".to_owned());
        for (find, rules, expected) in [
            (
                "{}",
                ["DOMAIN,a.test,hit", "PROCESS-NAME,curl,DIRECT"],
                ("hit", None, None, 0),
            ),
            (
                "{}",
                ["AND,((DST-PORT,443),(UID,1000)),hit", "MATCH,DIRECT"],
                ("DIRECT", None, None, 0),
            ),
            (
                "{}",
                ["PROCESS-NAME,wget,hit", "DOMAIN,a.test,DIRECT"],
                ("DIRECT", curl(), Some(1000), 1),
            ),
            // Nothing is looked up twice.
            (
                "{}",
                [
                    "PROCESS-NAME,wget,hit",
                    "AND,((UID,1000),(GID,100),(FWMARK,7)),hit",
                ],
                ("hit", curl(), Some(1000), 1),
            ),
            // The UID does not need the search for the process.
            (
                "{}",
                ["UID,1000,hit", "PROCESS-NAME,curl,DIRECT"],
                ("hit", None, Some(1000), 1),
            ),
            (
                "{}",
                ["UID,1,hit", "PROCESS-NAME,curl,hit"],
                ("hit", curl(), Some(1000), 2),
            ),
            (
                "{find-socket: always}",
                ["DOMAIN,a.test,hit", "PROCESS-NAME,curl,DIRECT"],
                ("hit", None, Some(1000), 1),
            ),
        ] {
            let s = setup(find, &[rules[0], rules[1], "MATCH,DIRECT"])?;
            let (target, process, uid, lookups) = expected;
            let expected = (target.to_owned(), process, uid, lookups);
            assert_eq!(s.connect().await, expected, "{find} {rules:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn owner_lookup_follows_changes_at_runtime() -> Result<()> {
        let s = setup("{}", &["MATCH,DIRECT"])?;
        assert_eq!(s.connect().await, ("DIRECT".into(), None, None, 0));
        let rule = Control::create_route_rule(&s.engine, json!({"rule": "PROCESS-NAME,curl,hit"}))
            .unwrap();
        assert_eq!(
            s.connect().await,
            ("hit".into(), Some("curl".into()), Some(1000), 1)
        );
        let patch = |patch| {
            let (next, ..) = parse_config_patch(&patch, s.engine.routing.load())?;
            s.engine.routing.store(next);
            Ok::<_, ControlError>(())
        };
        patch(json!({"find-process": "off"})).unwrap();
        assert_eq!(s.connect().await, ("DIRECT".into(), None, None, 0));
        patch(json!({"find-process": "on-demand"})).unwrap();
        Control::delete_route_rule(&s.engine, rule["id"].as_i64().unwrap()).unwrap();
        assert_eq!(s.connect().await, ("DIRECT".into(), None, None, 0));
        // Rules are not used in the other modes.
        patch(json!({"find-process": "always", "mode": "direct"})).unwrap();
        assert_eq!(
            s.connect().await,
            ("DIRECT".into(), Some("curl".into()), Some(1000), 1)
        );
        assert_eq!(Control::configs(&s.engine)["find-process"], "always");
        for old in [
            json!({"find-process": "strict"}),
            json!({"find-process-mode": "always"}),
        ] {
            assert!(patch(old).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn app_statistics_look_up_every_process() -> Result<()> {
        for find in ["{}", "{find-process: off}", "{find-socket: off}"] {
            let s = setup(find, &["MATCH,DIRECT"])?;
            assert_eq!(
                s.connect().await,
                ("DIRECT".into(), None, None, 0),
                "{find}"
            );
            let mut flags = s.engine.stats.flags();
            assert!(!flags.apps);
            flags.apps = true;
            s.engine.stats.set_flags(flags);
            let found = ("DIRECT".into(), Some("curl".into()), Some(1000), 1);
            assert_eq!(s.connect().await, found, "{find}");
            // Also where no rules are used.
            let (next, ..) =
                parse_config_patch(&json!({"mode": "direct"}), s.engine.routing.load()).unwrap();
            s.engine.routing.store(next);
            assert_eq!(s.connect().await, found, "{find}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_rules_follow_the_data_settings() -> Result<()> {
        let rule = "IP-ASN,64500,hit";
        // The file is only looked for once there is such a rule.
        let s = setup("{}", &["MATCH,DIRECT"])?;
        assert!(Control::create_route_rule(&s.engine, json!({"rule": rule})).is_err());

        let s = setup("{load-asndata: off}", &[rule, "MATCH,DIRECT"])?;
        assert_eq!(s.connect().await.0, "DIRECT");
        assert!(Control::create_route_rule(&s.engine, json!({"rule": rule})).is_err());
        // Stored while it was allowed.
        let store = calibox_route::RouteStore::open(s.dir.path())?;
        let stored = store.create_rule(serde_json::from_value(json!({"rule": rule}))?)?;
        s.engine.reload_router()?;
        let view = Control::route_rules(&s.engine).unwrap();
        assert_eq!(view["inactive"][0]["id"], stored.id);
        assert!(
            view["inactive"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("load-asndata")
        );
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod protocol_tests {
    use super::*;
    use crate::platform::Native;
    use calibox_transport::TcpReply;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::Instant;

    const WAIT: Duration = Duration::from_millis(1000);
    const HELLO: &[u8] = b"220 hello";
    const STUN: [u8; 20] = [
        0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    ];

    /// How a connection gets into the engine.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Entry {
        /// A socket of a proxy inbound.
        Socket,
        /// TUN, encrypted inbounds and other systems.
        Stream,
        /// With capture, which reads the first data as well.
        Captured,
    }

    async fn listen() -> TcpListener {
        listen_on(22300..=22399).await
    }

    async fn listen_on(ports: std::ops::RangeInclusive<u16>) -> TcpListener {
        for port in ports {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                return listener;
            }
        }
        panic!("no free port");
    }

    struct Setup {
        _dir: tempfile::TempDir,
        engine: Arc<Engine>,
        entry: Entry,
        /// Reached through `DIRECT`.
        target: TcpListener,
        /// The server of the outbound `trap`.
        trap: TcpListener,
    }

    impl Setup {
        /// `<port>` in the options and rules is the port of the target.
        async fn new(entry: Entry, options: &str, rules: &[&str]) -> Result<Self> {
            Self::with_target(listen().await, entry, options, rules).await
        }

        async fn with_target(
            target: TcpListener,
            entry: Entry,
            options: &str,
            rules: &[&str],
        ) -> Result<Self> {
            let dir = tempfile::tempdir()?;
            std::fs::write(
                dir.path().join("ssh.lua"),
                "return function(f) return f.protocol == 'ssh' end",
            )?;
            let trap = listen().await;
            let yaml = format!(
                "config: {{data-dir: '{}'}}\ncapture: {{enable: {}}}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\noutbounds: [{{name: trap, type: socks5, server: 127.0.0.1, port: {}}}]\nroute: {}\n{options}\n",
                dir.path().display(),
                entry == Entry::Captured,
                trap.local_addr()?.port(),
                json!(rules),
            )
            .replace("<port>", &target.local_addr()?.port().to_string());
            let cfg = Config::parse(&dir.path().join("test.yaml"), &yaml)?;
            let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
            assert_eq!(
                engine.mitm.as_ref().is_some_and(|m| m.is_active()),
                entry == Entry::Captured
            );
            Ok(Self {
                _dir: dir,
                engine,
                entry,
                target,
                trap,
            })
        }

        async fn connect(&self) -> Result<calibox_transport::Stream> {
            let target = self.target.local_addr()?;
            let mut flow = Flow::new(
                Target::new(target.ip().to_string(), target.port()),
                Origin::new("local", "127.0.0.1:50000".parse()?),
            );
            if self.entry != Entry::Socket {
                return Ok(self.engine.open_tcp(flow).await?.0);
            }
            let inbound = listen().await;
            let client = TcpStream::connect(inbound.local_addr()?).await?;
            let (socket, source) = inbound.accept().await?;
            flow.origin.client.source = source;
            let engine = self.engine.clone();
            tokio::spawn(async move {
                let reply = TcpReply {
                    ok: b"ok",
                    err: b"no",
                    ..Default::default()
                };
                engine.relay_tcp(socket, flow, reply).await
            });
            Ok(Box::new(client))
        }

        /// Is `send`, tried again where it takes `most` or longer: a busy machine can be that
        /// slow once, a connection that waits for nothing is so every time.
        async fn send_within(
            &self,
            parts: &[&[u8]],
            most: Duration,
        ) -> Result<(&'static str, Duration)> {
            for _ in 0..3 {
                if let Ok((went, took)) = self.send(parts).await
                    && took < most
                {
                    return Ok((went, took));
                }
            }
            self.send(parts).await
        }

        /// Sends the parts one after the other. Returns where the connection went and how long that
        /// took. `DIRECT` has to get exactly these parts, and the client the answer of the server.
        async fn send(&self, parts: &[&[u8]]) -> Result<(&'static str, Duration)> {
            let sent = parts.concat();
            let start = Instant::now();
            let client = async {
                let mut stream = self.connect().await?;
                if self.entry == Entry::Socket {
                    let mut reply = [0; 2];
                    stream.read_exact(&mut reply).await?;
                    assert_eq!(&reply, b"ok");
                }
                for part in parts {
                    stream.write_all(part).await?;
                    stream.flush().await?;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let mut hello = [0; HELLO.len()];
                stream.read_exact(&mut hello).await?;
                assert_eq!(hello, HELLO);
                Result::<_>::Ok(stream)
            };
            let server = async {
                let (mut stream, _) = self.target.accept().await?;
                let took = start.elapsed();
                stream.write_all(HELLO).await?;
                let mut got = vec![0; sent.len()];
                stream.read_exact(&mut got).await?;
                assert!(got == sent, "the data changed");
                Result::<_>::Ok((stream, took))
            };
            let direct = async {
                let (client, (server, took)) = tokio::try_join!(client, server)?;
                drop((client, server));
                Result::<_>::Ok(("DIRECT", took))
            };
            timeout(Duration::from_secs(10), async {
                tokio::select! {
                    direct = direct => direct,
                    trap = self.trap.accept() => trap.map(|_| ("trap", start.elapsed())).map_err(Into::into),
                }
            })
            .await?
        }
    }

    fn options(find: &str, sniff: &str) -> String {
        format!(
            "sniffer: {{enable: true, timeout: {}, sniff: {sniff}, override-dest: false}}\nperf: {{route: {find}}}",
            WAIT.as_millis()
        )
    }

    async fn tcp(entry: Entry) -> Result<()> {
        let always = "{find-protocol: always}";
        let off = "{find-protocol: off}";
        let bulk = vec![7; 300_000];
        let ssh: &[&[u8]] = &[b"SS", b"H-2.0-test\r\n", &bulk];
        let http: &[&[u8]] = &[b"GET / HTT", b"P/1.1\r\nHost: a.test\r\n\r\n", &bulk];
        let silent: &[&[u8]] = &[];
        let before = &["DST-PORT,<port>,DIRECT", "PROTOCOL,ssh,trap", "MATCH,trap"][..];
        let hit = &["PROTOCOL,ssh,DIRECT", "MATCH,trap"][..];
        let miss = &["PROTOCOL,ssh,trap", "MATCH,DIRECT"][..];
        let lua = &["LUA,ssh.lua,DIRECT", "MATCH,trap"][..];
        let lua_miss = &["LUA,ssh.lua,trap", "MATCH,DIRECT"][..];
        let both = &["AND,((PROTOCOL,http),(DOMAIN,a.test)),DIRECT", "MATCH,trap"][..];
        let quic = &["PROTOCOL,quic/dtls,trap", "MATCH,DIRECT"][..];
        let name = &["DOMAIN,a.test,DIRECT", "MATCH,trap"][..];
        let other_name = &["DOMAIN,b.test,trap", "MATCH,DIRECT"][..];
        let domain = "{http: {ports: [<port>]}}";
        let replace = "{http: {ports: [<port>], override-dest: true}}";
        for (find, sniff, rules, parts, target, waits) in [
            // On demand by default.
            ("{}", "{}", before, silent, "DIRECT", false),
            ("{}", "{}", before, ssh, "DIRECT", false),
            ("{}", "{}", miss, silent, "DIRECT", true),
            ("{}", "{}", hit, ssh, "DIRECT", false),
            ("{}", "{}", miss, ssh, "trap", false),
            ("{}", "{}", hit, http, "trap", false),
            ("{}", "{}", lua, ssh, "DIRECT", false),
            ("{}", "{}", lua_miss, silent, "DIRECT", true),
            // Could still become other protocols, but no rule asks for those.
            ("{}", "{}", miss, &[b"\0"], "DIRECT", false),
            ("{}", "{}", quic, silent, "DIRECT", false),
            // The domain is also read on demand, together with the protocol.
            ("{}", domain, both, http, "DIRECT", false),
            ("{}", domain, name, http, "DIRECT", false),
            ("{}", domain, other_name, silent, "DIRECT", true),
            ("{}", domain, before, silent, "DIRECT", false),
            ("{}", domain, miss, silent, "DIRECT", true),
            // It is read first, whatever the rules are, if it replaces the destination.
            ("{}", replace, before, silent, "DIRECT", true),
            (
                "{}",
                replace,
                &["AND,((PROTOCOL,http),(DOMAIN,a.test)),trap"],
                http,
                "trap",
                false,
            ),
            (always, domain, before, silent, "DIRECT", true),
            (always, "{}", before, silent, "DIRECT", true),
            (always, "{}", &["MATCH,DIRECT"], silent, "DIRECT", true),
            (always, "{}", hit, ssh, "DIRECT", false),
            (off, "{}", miss, silent, "DIRECT", false),
            (off, "{}", miss, ssh, "DIRECT", false),
            (off, "{}", lua, ssh, "trap", false),
            (off, domain, both, http, "trap", false),
            (off, domain, name, http, "DIRECT", false),
            (off, domain, miss, silent, "DIRECT", false),
            (off, replace, before, silent, "DIRECT", true),
        ] {
            // The capture answers for the server, and does not pass on data that is not HTTP.
            if entry == Entry::Captured && parts == http && target == "DIRECT" {
                continue;
            }
            let setup = Setup::new(entry, &options(find, sniff), rules).await?;
            let case = format!("{entry:?} {find} {sniff} {rules:?}");
            // Nothing waits twice.
            let most = if waits { WAIT + WAIT * 3 / 4 } else { WAIT };
            let (went, took) = setup
                .send_within(parts, most)
                .await
                .with_context(|| case.clone())?;
            assert_eq!(went, target, "{case}");
            assert_eq!(took >= WAIT, waits, "{case}: {took:?}");
            assert!(took < most, "{case}: {took:?}");
        }
        let options = options(always, "{}").replace("enable: true", "enable: false");
        let setup = Setup::new(entry, &options, hit).await?;
        assert_eq!(setup.send(ssh).await?.0, "trap");
        Ok(())
    }

    #[tokio::test]
    async fn detects_the_protocol_of_a_socket() -> Result<()> {
        tcp(Entry::Socket).await
    }

    #[tokio::test]
    async fn detects_the_protocol_of_a_stream() -> Result<()> {
        tcp(Entry::Stream).await
    }

    #[tokio::test]
    async fn ports_where_the_server_speaks_first_have_their_own_setting() -> Result<()> {
        let rules = ["PROTOCOL,ssh,trap", "MATCH,DIRECT"];
        for (find, ssh) in [
            ("{}", "trap"),
            ("{find-server-first-protocol: always}", "trap"),
            ("{find-server-first-protocol: off}", "DIRECT"),
            (
                "{find-protocol: always, find-server-first-protocol: off}",
                "DIRECT",
            ),
            // Switches both off.
            (
                "{find-protocol: off, find-server-first-protocol: always}",
                "DIRECT",
            ),
        ] {
            for entry in [Entry::Socket, Entry::Stream] {
                let target = listen_on(5900..=5909).await;
                let setup = Setup::with_target(target, entry, &options(find, "{}"), &rules).await?;
                assert_eq!(setup.send(&[b"SSH-2.0-test\r\n"]).await?.0, ssh, "{find}");
                let (went, took) = setup.send_within(&[], WAIT / 2).await?;
                assert_eq!(went, "DIRECT", "{find}");
                assert!(took < WAIT / 2, "{find}: {took:?}");
            }
        }
        // Elsewhere, the other setting applies.
        let options = options("{find-server-first-protocol: off}", "{}");
        let setup = Setup::new(Entry::Stream, &options, &rules).await?;
        assert_eq!(setup.send(&[b"SSH-2.0-test\r\n"]).await?.0, "trap");
        Ok(())
    }

    /// The capture needs more stack than a test thread has in debug builds.
    #[test]
    fn detects_the_protocol_of_a_captured_stream() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = std::thread::Builder::new().stack_size(8 << 20);
        thread
            .spawn(move || runtime.block_on(tcp(Entry::Captured)))?
            .join()
            .unwrap()
    }

    async fn captured(setup: &Setup, count: usize) -> Vec<calibox_mitm::CaptureSummary> {
        let store = setup.engine.mitm.as_ref().unwrap().capture();
        let ended = async {
            loop {
                let list = store.list(&Default::default());
                let ended = |s: &calibox_mitm::CaptureSummary| {
                    s.connection.as_ref().is_some_and(|c| c.close.is_some())
                };
                if list.len() == count && list.iter().all(ended) {
                    return list;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(WAIT * 4, ended).await.expect("no such records")
    }

    async fn captures_tcp_and_udp() -> Result<()> {
        // The metadata does not need the statistics.
        let options = "stats: {connections: false, apps: false}";
        let setup = Setup::new(Entry::Captured, options, &["MATCH,DIRECT"]).await?;
        let target = setup.target.local_addr()?;
        for shut_down in [true, false] {
            let server = async {
                let (mut stream, _) = setup.target.accept().await?;
                let mut data = Vec::new();
                let _ = stream.read_to_end(&mut data).await;
                Result::<_>::Ok(data)
            };
            let client = async {
                let mut stream = setup.connect().await?;
                stream.write_all(b"\x01hello").await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
                if shut_down {
                    stream.shutdown().await?;
                    stream.read_to_end(&mut Vec::new()).await?;
                }
                Result::<_>::Ok(())
            };
            let (data, sent) = tokio::join!(server, client);
            sent?;
            assert_eq!(data?, b"\x01hello");
        }

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let echo_addr = echo.local_addr()?;
        let flow = Flow::new(
            Target::new("127.0.0.1", echo_addr.port()),
            Origin::new("local", "127.0.0.1:50001".parse()?),
        );
        let mut session = setup.engine.associate(flow).await?.unwrap();
        session.send(b"\x01ping".to_vec()).await?;
        let mut buf = [0; 16];
        let (len, peer) = echo.recv_from(&mut buf).await?;
        echo.send_to(&buf[..len], peer).await?;
        assert_eq!(timeout(WAIT * 4, session.recv()).await??, b"\x01ping");
        drop(session);

        let list = captured(&setup, 3).await;
        let ends: Vec<_> = list
            .iter()
            .map(|summary| {
                let connection = summary.connection.as_ref().unwrap();
                let metadata = summary.metadata.as_ref().unwrap();
                assert_eq!(metadata["outbound"], "DIRECT");
                assert_eq!(metadata["rule"], "MATCH");
                assert_eq!(metadata["inbound"], "local");
                assert_eq!(metadata["destination_ip"], "127.0.0.1");
                (
                    summary.protocol.as_str(),
                    connection.network.as_str(),
                    connection.source.as_str(),
                    connection.destination.clone(),
                    connection.close.as_deref().unwrap(),
                    connection.closed_by.as_deref(),
                )
            })
            .collect();
        let (tcp, udp) = (target.to_string(), echo_addr.to_string());
        let (client, other) = ("127.0.0.1:50000", "127.0.0.1:50001");
        assert_eq!(
            ends,
            [
                ("udp", "udp", other, udp, "closed", None),
                ("tcp", "tcp", client, tcp.clone(), "rst", Some("client")),
                ("tcp", "tcp", client, tcp, "fin", Some("client")),
            ]
        );
        assert_eq!((list[0].request_size, list[0].response_size), (5, 5));
        let store = setup.engine.mitm.as_ref().unwrap().capture();
        let page = store.list_frames(list[0].id, 0, 10).unwrap();
        let directions: Vec<_> = page.frames.iter().map(|f| f.direction.as_str()).collect();
        assert_eq!(directions, ["c2s", "s2c"]);
        let page = store.list_frames(list[2].id, 0, 10).unwrap();
        assert_eq!(page.frames[0].text_preview.as_deref(), None);
        assert_eq!(page.frames[0].length, 6);
        Ok(())
    }

    #[test]
    fn captures_connections_of_any_protocol() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = std::thread::Builder::new().stack_size(8 << 20);
        thread
            .spawn(move || runtime.block_on(captures_tcp_and_udp()))?
            .join()
            .unwrap()
    }

    #[tokio::test]
    async fn captures_queries_that_calibox_answers() -> Result<()> {
        let setup = Setup::new(Entry::Captured, "", &["MATCH,DIRECT"]).await?;
        let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(b"\x04test\x00\x00\x01\x00\x01");
        let flow = Flow::new(
            Target::new("192.0.2.1", 53),
            Origin::new("local", "127.0.0.1:50002".parse()?),
        );
        let dispatcher = setup.engine.dispatcher();
        let capture = dispatcher.captures().unwrap();
        for _ in 0..2 {
            super::relay::capture_dns(&dispatcher, capture, &flow, &query, Some(b"answer")).await;
        }
        let list = capture.store().list(&Default::default());
        assert_eq!(list.len(), 1);
        assert_eq!(
            (list[0].protocol.as_str(), list[0].host.as_str()),
            ("dns", "test")
        );
        assert_eq!(list[0].metadata.as_ref().unwrap()["query_type"], "A");
        assert_eq!(list[0].frame_count, 4);
        assert!(list[0].connection.as_ref().unwrap().close.is_none());
        Ok(())
    }

    /// Scripts run on blocking threads, of which there can be few.
    #[test]
    fn a_silent_client_occupies_no_blocking_thread() -> Result<()> {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime
            .enable_all()
            .max_blocking_threads(1)
            .build()?
            .block_on(async {
                let rules = ["LUA,ssh.lua,trap", "MATCH,DIRECT"];
                let setup = Setup::new(Entry::Stream, &options("{}", "{}"), &rules).await?;
                let free = async {
                    tokio::time::sleep(WAIT / 4).await;
                    timeout(WAIT / 4, tokio::task::spawn_blocking(|| ())).await??;
                    Ok(())
                };
                let ((went, took), ()) = tokio::try_join!(setup.send(&[]), free)?;
                assert_eq!(went, "DIRECT");
                assert!(took >= WAIT);
                Ok(())
            })
    }

    #[tokio::test]
    async fn detects_the_protocol_of_datagrams() -> Result<()> {
        let hit = &["PROTOCOL,stun,DIRECT", "MATCH,REJECT"][..];
        let before = &["DST-PORT,<port>,REJECT", "PROTOCOL,stun,DIRECT"][..];
        let lua = &["LUA,ssh.lua,REJECT", "PROTOCOL,stun,DIRECT"][..];
        // Whether the session opens before the first packet, and whether that one arrives.
        for (find, rules, opens, arrives) in [
            ("on-demand", hit, true, true),
            ("on-demand", before, false, false),
            ("on-demand", lua, true, true),
            ("always", hit, true, true),
            ("always", before, true, false),
            ("off", hit, false, false),
        ] {
            let case = format!("{find} {rules:?}");
            let options = options(&format!("{{find-protocol: {find}}}"), "{}");
            let setup = Setup::new(Entry::Stream, &options, rules).await?;
            let port = setup.target.local_addr()?.port();
            let target = UdpSocket::bind(("127.0.0.1", port)).await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", port),
                Origin::new("local", "127.0.0.1:50000".parse()?),
            );
            let session = setup.engine.associate(flow).await;
            assert_eq!(session.is_ok(), opens, "{case}");
            let Ok(Some(mut session)) = session else {
                continue;
            };
            assert_eq!(session.send(STUN.to_vec()).await.is_ok(), arrives, "{case}");
            if !arrives {
                continue;
            }
            session.send(b"second".to_vec()).await?;
            let mut buffer = [0; 64];
            for expected in [&STUN[..], b"second"] {
                let (len, peer) = timeout(WAIT, target.recv_from(&mut buffer)).await??;
                assert_eq!(&buffer[..len], expected, "{case}");
                target.send_to(b"answer", peer).await?;
            }
            assert_eq!(timeout(WAIT, session.recv()).await??, b"answer", "{case}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod mihomo_groups_tests {
    use super::*;
    use crate::platform::Native;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_delay_server(delay_ms: u64, status: u16) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let resp = format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n");
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn url_test_fix_unfix_and_delay_api() -> Result<()> {
        let (port_ok, srv_ok) = spawn_delay_server(5, 204).await;
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: n1, type: direct }}
  - {{ name: n2, type: direct }}
  - {{ name: n3, type: direct }}
groups:
  - name: auto
    type: url-test
    url: http://127.0.0.1:{port_ok}/generate_204
    expected-status: 204
    hide-and-seek: true
    tolerance: 20
    proxies: [n1, n2, n3]
  - name: lb
    type: load-balance
    strategy: round-robin
    proxies: [n1, n2]
route:
  - MATCH,auto
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;

        let proxies = Control::proxies(&engine);
        assert_eq!(proxies["auto"]["type"], "URLTest");
        assert_eq!(proxies["auto"]["hidden"], true);
        assert_eq!(
            proxies["auto"]["testUrl"],
            format!("http://127.0.0.1:{port_ok}/generate_204")
        );
        assert_eq!(proxies["auto"]["expectedStatus"], "204");
        assert_eq!(proxies["lb"]["type"], "LoadBalance");
        assert_eq!(proxies["lb"]["now"], "");

        // load-balance rejects manual select/unselect.
        assert!(matches!(
            Control::select(&engine, "lb", "n1"),
            Err(ControlError::Invalid)
        ));
        assert!(matches!(
            Control::unselect(&engine, "lb"),
            Err(ControlError::Invalid)
        ));

        // Fix even if now is already n1.
        Control::select(&engine, "auto", "n1").unwrap();
        assert_eq!(Control::proxies(&engine)["auto"]["fixed"], "n1");

        // GET /group/auto/delay without url uses group's configured url and releases fixed.
        let res = Control::delay(
            &engine,
            "auto",
            true,
            calibox_webapi::Delay {
                url: String::new(),
                timeout: None,
                expected: None,
                unified: None,
            },
        )
        .await
        .unwrap();
        assert!(res["n1"].as_u64().unwrap() > 0);
        assert!(Control::proxies(&engine)["auto"].get("fixed").is_none());

        // Fix again, then unselect via DELETE /proxies/auto.
        Control::select(&engine, "auto", "n3").unwrap();
        assert_eq!(Control::proxies(&engine)["auto"]["fixed"], "n3");
        Control::unselect(&engine, "auto").unwrap();
        assert!(Control::proxies(&engine)["auto"].get("fixed").is_none());

        srv_ok.abort();
        Ok(())
    }

    #[test]
    fn load_balance_switch_preserves_surviving_member_flows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: n1, type: direct }}
  - {{ name: n2, type: direct }}
groups:
  - name: lb
    type: load-balance
    strategy: round-robin
    proxies: [n1, n2]
route:
  - MATCH,lb
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;

        let tok1 = calibox_transport::CancellationToken::new();
        let tok2 = calibox_transport::CancellationToken::new();
        let _g1 = engine.switches.register_tcp(
            &["n1".into(), "lb".into()],
            None,
            tok1.clone(),
            crate::stats::ConnChainsHandle::default(),
        );
        let _g2 = engine.switches.register_tcp(
            &["n2".into(), "lb".into()],
            None,
            tok2.clone(),
            crate::stats::ConnChainsHandle::default(),
        );

        let changed = engine.groups.update_node_delay("n1", 0);
        assert_eq!(changed, vec!["lb"]);
        engine.apply_group_switches(&changed);

        assert!(tok1.is_cancelled(), "flow on dead member must be reset");
        assert!(
            !tok2.is_cancelled(),
            "flow on surviving healthy member must stay alive"
        );
        Ok(())
    }

    #[test]
    fn reload_inherits_auto_group_health_and_fixed_selection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: n1, type: direct }}
  - {{ name: n2, type: direct }}
groups:
  - name: fb
    type: fallback
    proxies: [n1, n2]
route:
  - MATCH,fb
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine1 = Engine::build(&cfg, Arc::new(Native), false, None)?;
        let _ = engine1.groups.update_node_delay("n1", 0);
        assert_eq!(engine1.groups.resolve("fb")?, "n2");
        let _ = engine1.groups.fix_selection("fb", "n2")?;

        let engine2 = Engine::build(&cfg, Arc::new(Native), false, Some(&engine1))?;
        assert_eq!(engine2.groups.resolve("fb")?, "n2");
        assert_eq!(Control::proxies(&engine2)["fb"]["fixed"], "n2");
        Ok(())
    }

    /// The capture needs more stack than a test thread has in debug builds.
    fn with_large_stack(
        test: impl std::future::Future<Output = Result<()>> + Send + 'static,
    ) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(move || runtime.block_on(test))?
            .join()
            .unwrap()
    }

    #[test]
    fn open_tcp_mitm_capture_records_dial_outcomes_and_ignores_client_cancel() -> Result<()> {
        with_large_stack(captured_dial_outcomes())
    }

    async fn captured_dial_outcomes() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir()?;
        let dir_good = tempfile::tempdir()?;
        let (good_port, _eng_good, _task_good) =
            super::switch_behavior_tests::spawn_socks5_node(dir_good.path(), None).await?;
        let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stall_port = stall_listener.local_addr()?.port();
        let _stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = stall_listener.accept().await {
                held.push(sock);
            }
        });
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_port = dead_listener.local_addr()?.port();
        drop(dead_listener);

        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let echo_port = echo.local_addr()?.port();
        let _echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    if let Ok(n) = s.read(&mut b).await
                        && n > 0
                    {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
capture:
  enable: true
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: stall, type: socks5, server: 127.0.0.1, port: {stall_port} }}
  - {{ name: dead, type: socks5, server: 127.0.0.1, port: {dead_port} }}
  - {{ name: good, type: socks5, server: 127.0.0.1, port: {good_port} }}
groups:
  - name: fb-cancel
    type: fallback
    max-failed-times: 2
    proxies: [stall, good]
  - name: fb-fail
    type: fallback
    max-failed-times: 2
    proxies: [dead, good]
route:
  - DST-PORT,9999,fb-cancel
  - MATCH,fb-fail
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;

        // Client dropping the returned stream while `stall` is dialing must not trip `fb-cancel`.
        for i in 0..3u16 {
            let flow = Flow::new(
                Target::new("127.0.0.1", 9999),
                Origin::new("local", format!("127.0.0.1:{}", 41000 + i).parse()?),
            );
            let (mut stream, _close) = engine.open_tcp(flow).await?;
            stream.write_all(b"ping").await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(stream);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(engine.groups.resolve("fb-fail")?, "dead");
        assert_eq!(engine.groups.resolve("fb-cancel")?, "stall");

        // Two genuine dial failures through `relay_inspected_tcp` trip `fb-fail` to `good`.
        for i in 0..2u16 {
            let flow = Flow::new(
                Target::new("127.0.0.1", echo_port),
                Origin::new("local", format!("127.0.0.1:{}", 42000 + i).parse()?),
            );
            let (mut stream, _close) = engine.open_tcp(flow).await?;
            let _ = stream.write_all(b"ping").await;
            let mut buf = [0u8; 16];
            let _ = timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        }
        for _ in 0..20 {
            if engine.groups.resolve("fb-fail")? == "good" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(engine.groups.resolve("fb-fail")?, "good");

        let flow = Flow::new(
            Target::new("127.0.0.1", echo_port),
            Origin::new("local", "127.0.0.1:42999".parse()?),
        );
        let (mut stream, _close) = engine.open_tcp(flow).await?;
        stream.write_all(b"ok").await?;
        let mut out = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut out)).await??;
        assert_eq!(&out, b"ok");
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn relay_tcp_records_dial_outcomes_across_splice_mitm_and_dirtls() -> Result<()> {
        with_large_stack(relayed_dial_outcomes())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relayed_dial_outcomes() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn socket_pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let a = tokio::net::TcpStream::connect(l.local_addr()?).await?;
            let (b, _) = l.accept().await?;
            Ok((a, b))
        }

        let dir = tempfile::tempdir()?;
        let dir_good = tempfile::tempdir()?;
        let (good_port, _eng_good, _task_good) =
            super::switch_behavior_tests::spawn_socks5_node(dir_good.path(), None).await?;

        let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stall_port = stall_listener.local_addr()?.port();
        let _stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = stall_listener.accept().await {
                held.push(sock);
            }
        });

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_port = dead_listener.local_addr()?.port();
        drop(dead_listener);

        let dirtls_ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dirtls_ok_port = dirtls_ok_listener.local_addr()?.port();
        let _dirtls_ok_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = dirtls_ok_listener.accept().await {
                held.push(sock);
            }
        });

        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: stall, type: socks5, server: 127.0.0.1, port: {stall_port} }}
  - {{ name: dead, type: socks5, server: 127.0.0.1, port: {dead_port} }}
  - {{ name: good, type: socks5, server: 127.0.0.1, port: {good_port} }}
  - name: dirtls-dead
    type: vless
    server: 127.0.0.1
    port: {dead_port}
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    transport:
      type: reality
      config:
        server-name: example.com
        public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
        flow: xtls-rprx-vision
        ext: {{ dirtls: {{ enable: true, secret: relay-test }} }}
  - name: dirtls-live
    type: vless
    server: 127.0.0.1
    port: {dirtls_ok_port}
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    transport:
      type: reality
      config:
        server-name: example.com
        public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
        flow: xtls-rprx-vision
        ext: {{ dirtls: {{ enable: true, secret: relay-test }} }}
groups:
  - name: fb-stall
    type: fallback
    max-failed-times: 2
    proxies: [stall, good]
  - name: fb-copy
    type: fallback
    max-failed-times: 2
    proxies: [dead, good]
  - name: fb-dirtls-fail
    type: fallback
    max-failed-times: 2
    proxies: [dirtls-dead, good]
  - name: fb-dirtls-live
    type: fallback
    max-failed-times: 2
    proxies: [dirtls-live, good]
route:
  - DST-PORT,9001,fb-stall
  - DST-PORT,9002,fb-copy
  - DST-PORT,9003,fb-dirtls-fail
  - DST-PORT,9004,fb-dirtls-live
  - MATCH,DIRECT
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
        let socks_reply = calibox_transport::TcpReply {
            ok: b"OK",
            err: b"NO",
            ..Default::default()
        };

        // 1. Client self-cancel before SOCKS5 reply while `stall` is dialing must not count as dial failure.
        for _ in 0..3 {
            let (app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 9001),
                Origin::new("local", app.local_addr()?),
            );
            let eng = engine.clone();
            let task = tokio::spawn(async move {
                eng.relay_tcp(
                    accepted,
                    flow,
                    calibox_transport::TcpReply {
                        ok: b"OK",
                        err: b"NO",
                        ..Default::default()
                    },
                )
                .await
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(app);
            let _ = timeout(Duration::from_secs(1), task).await;
        }
        assert_eq!(engine.groups.resolve("fb-stall")?, "stall");

        // 2. CopyBidirectional path: 2 dial failures trip `fb-copy` from `dead` to `good`.
        for _ in 0..2 {
            let (mut app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 9002),
                Origin::new("local", app.local_addr()?),
            );
            assert!(engine.relay_tcp(accepted, flow, socks_reply).await.is_err());
            let mut rep = [0u8; 2];
            app.read_exact(&mut rep).await?;
            assert_eq!(&rep, b"NO");
        }
        assert_eq!(engine.groups.resolve("fb-copy")?, "good");

        // 3. DirTLS DirectRelay path: 2 dial failures trip `fb-dirtls-fail` to `good`.
        for _ in 0..2 {
            let (_app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 9003),
                Origin::new("local", accepted.peer_addr()?),
            );
            assert!(engine.relay_tcp(accepted, flow, socks_reply).await.is_err());
        }
        assert_eq!(engine.groups.resolve("fb-dirtls-fail")?, "good");

        // 4. DirTLS DirectRelay post-dial client close must record dial success, not dial failure.
        for _ in 0..3 {
            let (mut app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 9004),
                Origin::new("local", accepted.peer_addr()?),
            );
            let eng = engine.clone();
            let task = tokio::spawn(async move {
                eng.relay_tcp(
                    accepted,
                    flow,
                    calibox_transport::TcpReply {
                        ok: b"OK",
                        err: b"NO",
                        ..Default::default()
                    },
                )
                .await
            });
            let mut ok = [0u8; 2];
            timeout(Duration::from_secs(2), app.read_exact(&mut ok)).await??;
            assert_eq!(&ok, b"OK");
            drop(app);
            let _ = timeout(Duration::from_secs(2), task).await;
        }
        assert_eq!(engine.groups.resolve("fb-dirtls-live")?, "dirtls-live");

        // 5. relay_tcp MitmCapture stage: 2 dial failures trip `fb-mitm` to `good`.
        let dir_mitm = tempfile::tempdir()?;
        let yaml_mitm = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
capture:
  enable: true
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: dead, type: socks5, server: 127.0.0.1, port: {dead_port} }}
  - {{ name: stall, type: socks5, server: 127.0.0.1, port: {stall_port} }}
  - {{ name: good, type: socks5, server: 127.0.0.1, port: {good_port} }}
groups:
  - name: fb-mitm
    type: fallback
    max-failed-times: 2
    proxies: [dead, good]
route:
  - DST-PORT,9006,stall
  - MATCH,fb-mitm
"#,
            dir_mitm.path().display()
        );
        let cfg_mitm = Config::parse(&dir_mitm.path().join("cfg.yaml"), &yaml_mitm)?;
        let engine_mitm = Engine::build(&cfg_mitm, Arc::new(Native), false, None)?;
        for _ in 0..2 {
            let (mut app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 9005),
                Origin::new("local", app.local_addr()?),
            );
            let _ = app.write_all(b"raw").await;
            assert!(
                engine_mitm
                    .relay_tcp(accepted, flow, socks_reply)
                    .await
                    .is_err()
            );
        }
        assert_eq!(engine_mitm.groups.resolve("fb-mitm")?, "good");

        // 6. A client that resets ends the dial of a captured connection.
        let (mut app, accepted) = socket_pair().await?;
        let flow = Flow::new(
            Target::new("127.0.0.1", 9006),
            Origin::new("local", app.local_addr()?),
        );
        app.write_all(b"raw").await?;
        let engine_mitm = Arc::new(engine_mitm);
        let task = tokio::spawn({
            let engine = engine_mitm.clone();
            async move { engine.relay_tcp(accepted, flow, socks_reply).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished());
        app.set_zero_linger()?;
        drop(app);
        let _ = timeout(Duration::from_secs(2), task).await?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn proxy_splice_coalesced_handshake_half_close_bidi_and_exact_stats() -> Result<()> {
        with_large_stack(proxy_splice_and_https_e2e())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn proxy_splice_and_https_e2e() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn fill_pattern(seed: u8, len: usize) -> Vec<u8> {
            let mut out = vec![0u8; len];
            let mut s = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) + 7;
            for chunk in out.chunks_mut(8) {
                s ^= s >> 12;
                s ^= s << 25;
                s ^= s >> 27;
                let b = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
            out
        }

        async fn socket_pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let a = tokio::net::TcpStream::connect(l.local_addr()?).await?;
            let (b, _) = l.accept().await?;
            Ok((a, b))
        }

        let dir = tempfile::tempdir()?;
        let tls_gen = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert_path = dir.path().join("proxy-cert.pem");
        let key_path = dir.path().join("proxy-key.pem");
        std::fs::write(&cert_path, tls_gen.cert.pem())?;
        std::fs::write(&key_path, tls_gen.key_pair.serialize_pem())?;

        // Mock SOCKS5 server that coalesces REP=0 + early download banner on port 7001,
        // and runs full-duplex streaming on port 7002.
        let socks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let socks_port = socks_listener.local_addr()?.port();
        let early_socks = fill_pattern(0x11, 12_345);
        let tail_socks = fill_pattern(0x12, 262_144);
        let bidi_up_socks = fill_pattern(0x13, 1024 * 1024);
        let bidi_down_socks = fill_pattern(0x14, 1024 * 1024);

        let early_socks_s = early_socks.clone();
        let tail_socks_s = tail_socks.clone();
        let bidi_up_socks_s = bidi_up_socks.clone();
        let bidi_down_socks_s = bidi_down_socks.clone();
        let socks_srv = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut s, _) = socks_listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut h4 = [0u8; 4];
                s.read_exact(&mut h4).await.unwrap();
                let rem_addr = match h4[3] {
                    1 => 6,
                    4 => 18,
                    3 => {
                        let mut l = [0u8; 1];
                        s.read_exact(&mut l).await.unwrap();
                        usize::from(l[0]) + 2
                    }
                    _ => panic!("unexpected ATYP"),
                };
                let mut rest = vec![0u8; rem_addr];
                s.read_exact(&mut rest).await.unwrap();
                if idx == 0 {
                    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0x1b, 0x59];
                    reply.extend_from_slice(&early_socks_s);
                    s.write_all(&reply).await.unwrap();
                    let mut uploaded = Vec::new();
                    s.read_to_end(&mut uploaded).await.unwrap();
                    assert!(uploaded.starts_with(
                        b"POST /upload HTTP/1.1\r\nHost: socks-sniff.invalid\r\n\r\n"
                    ));
                    assert_eq!(uploaded.len(), 52 + 65_536);
                    s.write_all(&tail_socks_s).await.unwrap();
                    s.shutdown().await.unwrap();
                } else {
                    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1b, 0x5a])
                        .await
                        .unwrap();
                    let (mut rx, mut tx) = tokio::io::split(s);
                    let down = bidi_down_socks_s.clone();
                    let writer = tokio::spawn(async move {
                        for chunk in down.chunks(65_536) {
                            tx.write_all(chunk).await.unwrap();
                        }
                        tx.shutdown().await.unwrap();
                    });
                    let mut got = Vec::with_capacity(bidi_up_socks_s.len());
                    rx.read_to_end(&mut got).await.unwrap();
                    writer.await.unwrap();
                    assert_eq!(got, bidi_up_socks_s);
                }
            }
        });

        // Mock plain HTTP CONNECT proxy that coalesces 200 OK + early download bytes.
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let http_port = http_listener.local_addr()?.port();
        let early_http = fill_pattern(0x21, 9_999);
        let tail_http = fill_pattern(0x22, 131_072);
        let early_http_s = early_http.clone();
        let tail_http_s = tail_http.clone();
        let http_srv = tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).await.unwrap();
                assert!(n > 0);
                hdr.extend_from_slice(&b[..n]);
            }
            let mut reply = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
            reply.extend_from_slice(&early_http_s);
            s.write_all(&reply).await.unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).await.unwrap();
            assert_eq!(up.len(), 32_768);
            s.write_all(&tail_http_s).await.unwrap();
            s.shutdown().await.unwrap();
        });

        // Mock HTTPS CONNECT proxy (TLS 1.3) for coalesced early bytes + concurrent bidi + stats.
        let https_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let https_port = https_listener.local_addr()?.port();
        let cert_der = rustls::pki_types::CertificateDer::from(tls_gen.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(tls_gen.key_pair.serialize_der().into());
        let srv_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));
        let early_https = fill_pattern(0x31, 20_000);
        let bidi_up_https = fill_pattern(0x32, 1024 * 1024);
        let bidi_down_https = fill_pattern(0x33, 1024 * 1024);
        let early_https_s = early_https.clone();
        let bidi_up_https_s = bidi_up_https.clone();
        let bidi_down_https_s = bidi_down_https.clone();
        let https_srv = tokio::spawn(async move {
            let (raw, _) = https_listener.accept().await.unwrap();
            let mut tls_s = acceptor.accept(raw).await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls_s.read(&mut b).await.unwrap();
                assert!(n > 0);
                hdr.extend_from_slice(&b[..n]);
            }
            let mut reply = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
            reply.extend_from_slice(&early_https_s);
            tls_s.write_all(&reply).await.unwrap();
            let (mut rx, mut tx) = tokio::io::split(tls_s);
            let down = bidi_down_https_s;
            let writer = tokio::spawn(async move {
                for chunk in down.chunks(65_536) {
                    tx.write_all(chunk).await.unwrap();
                }
                tx.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(bidi_up_https_s.len());
            rx.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert_eq!(got, bidi_up_https_s);
        });

        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
stats: {{ connections: true }}
sniffer:
  enable: true
  sniff:
    http:
      ports: [7001]
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: out-socks, type: socks5, server: 127.0.0.1, port: {socks_port} }}
  - {{ name: out-http, type: http, server: 127.0.0.1, port: {http_port} }}
  - name: out-https
    type: https
    server: 127.0.0.1
    port: {https_port}
    tls:
      ca-file: '{}'
      server-name: proxy.invalid
  - name: socks-over-https
    type: socks5
    server: 127.0.0.1
    port: {socks_port}
    dialer-proxy: out-https
route:
  - DOMAIN,socks-sniff.invalid,out-socks
  - DST-PORT,7002,out-socks
  - DST-PORT,7003,out-http
  - DST-PORT,7004,out-https
  - MATCH,DIRECT
"#,
            dir.path().display(),
            cert_path.display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // Verify relay_tcp_with_prefix future stays under the 16 KiB per-connection budget.
        {
            let (a, b) = socket_pair().await?;
            let f = Flow::new(
                Target::new("127.0.0.1", 1),
                Origin::new("local", a.local_addr()?),
            );
            let fut = engine.relay_tcp_with_prefix(b, f, b"pre", Default::default());
            let sz = std::mem::size_of_val(&*fut);
            assert!(
                sz < 16 * 1024,
                "relay_tcp_with_prefix future too large: {sz}"
            );
        }

        // Verify encrypted outbounds (out-https and socks-over-https) never unwrap as raw TCP.
        assert!(
            !engine.direct_nodes.contains("out-socks")
                && !engine.direct_nodes.contains("out-http")
                && !engine.direct_nodes.contains("out-https"),
            "proxy outbounds must not be added to direct_nodes"
        );

        const SOCKS_OK: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        const SOCKS_ERR: [u8; 10] = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
        let reply = calibox_transport::TcpReply {
            ok: &SOCKS_OK,
            err: &SOCKS_ERR,
            ..Default::default()
        };

        // 1. SOCKS5 outbound splice: inbound pipelined prefix + sniffing + client half-close
        //    + outbound handshake-coalesced early download bytes.
        let mut up_1 = b"POST /upload HTTP/1.1\r\nHost: socks-sniff.invalid\r\n\r\n".to_vec();
        up_1.extend_from_slice(&fill_pattern(0x41, 65_536));
        let up_1_len = up_1.len() as u64;
        let down_1_len = (early_socks.len() + tail_socks.len()) as u64;
        {
            let (mut app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("198.51.100.10", 7001),
                Origin::new("local", app.local_addr()?),
            );
            let split_at = 64;
            let prefix_part = up_1[..split_at].to_vec();
            let rest_part = up_1[split_at..].to_vec();
            let eng = engine.clone();
            let relay_task = tokio::spawn(async move {
                eng.relay_tcp_with_prefix(accepted, flow, &prefix_part, reply)
                    .await
            });
            app.write_all(&rest_part).await?;
            app.shutdown().await?;
            let mut ok_hdr = [0u8; 10];
            app.read_exact(&mut ok_hdr).await?;
            assert_eq!(ok_hdr, SOCKS_OK);
            let mut got_down = Vec::new();
            app.read_to_end(&mut got_down).await?;
            relay_task.await??;
            assert_eq!(got_down.len() as u64, down_1_len);
            assert_eq!(&got_down[..early_socks.len()], &early_socks[..]);
            assert_eq!(&got_down[early_socks.len()..], &tail_socks[..]);
        }

        // 2. SOCKS5 outbound splice: 1 MiB simultaneous bidirectional transfer.
        {
            let (app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 7002),
                Origin::new("local", app.local_addr()?),
            );
            let eng = engine.clone();
            let relay_task =
                tokio::spawn(async move { eng.relay_tcp(accepted, flow, reply).await });
            let (mut rx, mut tx) = tokio::io::split(app);
            let mut ok_hdr = [0u8; 10];
            rx.read_exact(&mut ok_hdr).await?;
            assert_eq!(ok_hdr, SOCKS_OK);
            let up_data = bidi_up_socks.clone();
            let writer = tokio::spawn(async move {
                for chunk in up_data.chunks(49_152) {
                    tx.write_all(chunk).await.unwrap();
                }
                tx.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(bidi_down_socks.len());
            rx.read_to_end(&mut got).await?;
            writer.await?;
            relay_task.await??;
            assert_eq!(got, bidi_down_socks);
        }

        // 3. Plain HTTP outbound splice: coalesced 200 OK + early bytes + client half-close.
        let http_up = fill_pattern(0x52, 32_768);
        let http_up_len = http_up.len() as u64;
        let http_down_len = (early_http.len() + tail_http.len()) as u64;
        {
            let (mut app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 7003),
                Origin::new("local", app.local_addr()?),
            );
            let eng = engine.clone();
            let http_prefix = http_up[..128].to_vec();
            let relay_task = tokio::spawn(async move {
                eng.relay_tcp_with_prefix(accepted, flow, &http_prefix, reply)
                    .await
            });
            app.write_all(&http_up[128..]).await?;
            app.shutdown().await?;
            let mut ok_hdr = [0u8; 10];
            app.read_exact(&mut ok_hdr).await?;
            assert_eq!(ok_hdr, SOCKS_OK);
            let mut got = Vec::new();
            app.read_to_end(&mut got).await?;
            relay_task.await??;
            assert_eq!(got.len() as u64, http_down_len);
            assert_eq!(&got[..early_http.len()], &early_http[..]);
            assert_eq!(&got[early_http.len()..], &tail_http[..]);
        }

        // 4. HTTPS outbound (ProxyTlsStream): coalesced 200 OK + 20 KiB early bytes + 1 MiB concurrent bidi.
        let https_up_len = bidi_up_https.len() as u64;
        let https_down_len = (early_https.len() + bidi_down_https.len()) as u64;
        {
            let (app, accepted) = socket_pair().await?;
            let flow = Flow::new(
                Target::new("127.0.0.1", 7004),
                Origin::new("local", app.local_addr()?),
            );
            let eng = engine.clone();
            let relay_task =
                tokio::spawn(async move { eng.relay_tcp(accepted, flow, reply).await });
            let (mut rx, mut tx) = tokio::io::split(app);
            let mut ok_hdr = [0u8; 10];
            rx.read_exact(&mut ok_hdr).await?;
            assert_eq!(ok_hdr, SOCKS_OK);
            let up_data = bidi_up_https.clone();
            let writer = tokio::spawn(async move {
                for chunk in up_data.chunks(49_152) {
                    tx.write_all(chunk).await.unwrap();
                }
                tx.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(https_down_len as usize);
            rx.read_to_end(&mut got).await?;
            writer.await?;
            relay_task.await??;
            assert_eq!(got.len() as u64, https_down_len);
            assert_eq!(&got[..early_https.len()], &early_https[..]);
            assert_eq!(&got[early_https.len()..], &bidi_down_https[..]);
        }

        socks_srv.await?;
        http_srv.await?;
        https_srv.await?;

        // 5. Verify exact upload & download byte accounting across all 4 flows and per-outbound buckets.
        let snap = engine.stats.connections();
        let exp_socks_up = up_1_len + bidi_up_socks.len() as u64;
        let exp_socks_down = down_1_len + bidi_down_socks.len() as u64;
        let exp_total_up = exp_socks_up + http_up_len + https_up_len;
        let exp_total_down = exp_socks_down + http_down_len + https_down_len;

        assert_eq!(snap["uploadTotal"].as_u64(), Some(exp_total_up));
        assert_eq!(snap["downloadTotal"].as_u64(), Some(exp_total_down));
        assert_eq!(
            snap["outbounds"]["out-socks"]["upload"].as_u64(),
            Some(exp_socks_up)
        );
        assert_eq!(
            snap["outbounds"]["out-socks"]["download"].as_u64(),
            Some(exp_socks_down)
        );
        assert_eq!(
            snap["outbounds"]["out-http"]["upload"].as_u64(),
            Some(http_up_len)
        );
        assert_eq!(
            snap["outbounds"]["out-http"]["download"].as_u64(),
            Some(http_down_len)
        );
        assert_eq!(
            snap["outbounds"]["out-https"]["upload"].as_u64(),
            Some(https_up_len)
        );
        assert_eq!(
            snap["outbounds"]["out-https"]["download"].as_u64(),
            Some(https_down_len)
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn direct_tcp_and_splice_respect_quota_panel_close_and_send_rst_on_error() -> Result<()> {
        with_large_stack(direct_tcp_quota_panel_close_and_rst_e2e())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn direct_tcp_quota_panel_close_and_rst_e2e() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn socket_pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let a = tokio::net::TcpStream::connect(l.local_addr()?).await?;
            let (b, _) = l.accept().await?;
            Ok((a, b))
        }

        async fn accept_socks(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[5, g[2]]).await.unwrap();
            if g[2] == 2 {
                let mut login = [0u8; b"\x01\x07limited\x02pw".len()];
                s.read_exact(&mut login).await.unwrap();
                assert_eq!(&login, b"\x01\x07limited\x02pw");
                s.write_all(&[1, 0]).await.unwrap();
            }
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1b, 0xbd])
                .await
                .unwrap();
            s
        }

        let dir = tempfile::tempdir()?;
        let tls_gen = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, tls_gen.cert.pem())?;
        std::fs::write(&key_path, tls_gen.key_pair.serialize_pem())?;

        let socks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let socks_port = socks_listener.local_addr()?.port();
        let socks_srv = tokio::spawn(async move {
            // 1. direct_tcp probe (unlimited SOCKS5)
            let _s1 = accept_socks(&socks_listener).await;
            // 2. direct_tcp probe (quota SOCKS5)
            let _s2 = accept_socks(&socks_listener).await;
            // 3. quota relay_tcp: echo until client closes or quota cuts it off
            let mut s3 = accept_socks(&socks_listener).await;
            let mut buf = [0u8; 512];
            while let Ok(n) = s3.read(&mut buf).await {
                if n == 0 || s3.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            // 4. active splice connection closed mid-flight from stats panel
            let mut s4 = accept_socks(&socks_listener).await;
            let mut up = vec![0u8; 32 * 1024];
            s4.read_exact(&mut up).await.unwrap();
            s4.write_all(&vec![0xab; 16 * 1024]).await.unwrap();
            // Hold open until panel closes the flow.
            let mut drain = [0u8; 64];
            let _ = s4.read(&mut drain).await;
        });

        let cert_der = rustls::pki_types::CertificateDer::from(tls_gen.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(tls_gen.key_pair.serialize_der().into());
        let srv_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
        let https_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));
        let https_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let https_port = https_listener.local_addr()?.port();
        let https_srv = tokio::spawn(async move {
            // 1. direct_tcp probe (HTTPS)
            let (raw1, _) = https_listener.accept().await.unwrap();
            let mut tls1 = https_acceptor.accept(raw1).await.unwrap();
            let mut h = Vec::new();
            let mut b = [0u8; 256];
            while !h.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls1.read(&mut b).await.unwrap();
                h.extend_from_slice(&b[..n]);
            }
            tls1.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let _ = tls1.read(&mut b).await;

            // 2. HTTPS truncation without close_notify -> engine must RST client
            let (raw2, _) = https_listener.accept().await.unwrap();
            let mut tls2 = https_acceptor.accept(raw2).await.unwrap();
            h.clear();
            while !h.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls2.read(&mut b).await.unwrap();
                h.extend_from_slice(&b[..n]);
            }
            tls2.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nVALID-PREFIX")
                .await
                .unwrap();
            tls2.flush().await.unwrap();
            let mut go = [0u8; 2];
            tls2.read_exact(&mut go).await.unwrap();
            assert_eq!(&go, b"GO");
            // Drop raw socket without TLS close_notify.
            let (raw2, _) = tls2.into_inner();
            drop(raw2);
        });

        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  connections: true
  users: true
users:
  - {{ name: limited, password: pw, traffic-limit: 1024 }}
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
outbounds:
  - {{ name: out-socks, type: socks5, server: 127.0.0.1, port: {socks_port} }}
  - {{ name: out-socks-quota, type: socks5, server: 127.0.0.1, port: {socks_port}, user: limited }}
  - {{ name: out-https, type: https, server: 127.0.0.1, port: {https_port}, tls: {{ ca-file: '{}', server-name: proxy.invalid }} }}
route:
  - DST-PORT,7101,out-socks
  - DST-PORT,7102,out-socks-quota
  - DST-PORT,7103,out-https
  - MATCH,DIRECT
"#,
            dir.path().display(),
            cert_path.display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
        let make_flow = |port| {
            Flow::new(
                Target::new("127.0.0.1", port),
                Origin::new("local", "127.0.0.1:45000".parse().unwrap()),
            )
        };

        // A. direct_tcp allows unlimited raw SOCKS5 TCP, refuses quota-wrapped and TLS streams.
        {
            let (mut s_socks, _) = engine.open_tcp(make_flow(7101)).await?;
            assert!(
                engine.direct_tcp(&mut s_socks).is_some(),
                "unlimited raw SOCKS5 stream must opt in to direct_tcp"
            );
            let (mut s_quota, _) = engine.open_tcp(make_flow(7102)).await?;
            assert!(
                engine.direct_tcp(&mut s_quota).is_none(),
                "quota-limited stream must never unwrap in direct_tcp"
            );
            let (mut s_https, _) = engine.open_tcp(make_flow(7103)).await?;
            assert!(
                engine.direct_tcp(&mut s_https).is_none(),
                "HTTPS TLS stream must never unwrap in direct_tcp"
            );
        }

        // B. Quota user relaying over SOCKS5 is enforced and exhausted cleanly.
        {
            let (mut app, accepted) = socket_pair().await?;
            let eng = engine.clone();
            let relay_task = tokio::spawn(async move {
                eng.relay_tcp(
                    accepted,
                    make_flow(7102),
                    calibox_transport::TcpReply::default(),
                )
                .await
            });
            app.write_all(&vec![0x33; 512]).await?;
            let mut echoed = vec![0u8; 512];
            app.read_exact(&mut echoed).await?;
            // Next write exceeds the 1024-byte total quota (512 up + 512 down already used).
            let _ = app.write_all(&[0x44; 64]).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), relay_task).await?;
            let err = engine
                .open_tcp(make_flow(7102))
                .await
                .err()
                .expect("quota exceeded");
            assert!(err.to_string().contains("quota"), "{err:#}");
        }

        // C. Active SOCKS5 splice flow reports exact stats and disconnects promptly via panel close.
        {
            let (mut app, accepted) = socket_pair().await?;
            let eng = engine.clone();
            let relay_task = tokio::spawn(async move {
                eng.relay_tcp(
                    accepted,
                    make_flow(7101),
                    calibox_transport::TcpReply::default(),
                )
                .await
            });
            app.write_all(&vec![0x11; 32 * 1024]).await?;
            let mut down = vec![0u8; 16 * 1024];
            app.read_exact(&mut down).await?;

            let conn_id = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let snap = engine.stats.connections();
                    if let Some(arr) = snap["connections"].as_array()
                        && let Some(c) = arr.iter().find(|c| {
                            c["upload"].as_u64() == Some(32 * 1024)
                                && c["download"].as_u64() == Some(16 * 1024)
                        })
                    {
                        return c["id"].as_str().unwrap().to_owned();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
            assert!(engine.stats.close(Some(&conn_id)));
            tokio::time::timeout(Duration::from_secs(3), relay_task).await???;
            let snap = engine.stats.connections();
            assert_eq!(snap["connections"], serde_json::json!([]));
            assert_eq!(
                snap["outbounds"]["out-socks"]["upload"].as_u64(),
                Some(32 * 1024)
            );
            assert_eq!(
                snap["outbounds"]["out-socks"]["download"].as_u64(),
                Some(16 * 1024)
            );
        }

        // D. Upstream HTTPS TLS truncation sends RST (ConnectionReset), not clean EOF, to client.
        {
            let (mut app, accepted) = socket_pair().await?;
            let eng = engine.clone();
            let relay_task = tokio::spawn(async move {
                eng.relay_tcp(
                    accepted,
                    make_flow(7103),
                    calibox_transport::TcpReply::default(),
                )
                .await
            });
            let mut prefix = [0u8; 12];
            app.read_exact(&mut prefix).await?;
            assert_eq!(&prefix, b"VALID-PREFIX");
            app.write_all(b"GO").await?;
            let mut tail = [0u8; 64];
            let err = app
                .read(&mut tail)
                .await
                .expect_err("truncated TLS upstream must RST client instead of clean EOF");
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            let relay_res = tokio::time::timeout(Duration::from_secs(3), relay_task).await??;
            assert!(relay_res.is_err());
        }

        socks_srv.await?;
        https_srv.await?;
        Ok(())
    }
}

#[cfg(test)]
mod config_file_manage_tests {
    use super::*;
    use reqwest::{Client, Method, StatusCode};

    fn reserve_loopback_port() -> Result<u16> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        Ok(port)
    }

    async fn send_api(
        client: &Client,
        api_addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        secret: Option<&str>,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        let mut req = client.request(method, format!("http://{api_addr}{path}"));
        if let Some(token) = secret {
            req = req.bearer_auth(token);
        }
        if let Some(payload) = body {
            req = req
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&payload)?);
        }
        let res = req.send().await?;
        let status = res.status();
        let bytes = res.bytes().await?;
        let json_val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((status, json_val))
    }

    async fn wait_for_api(client: &Client, api_addr: std::net::SocketAddr, secret: &str) {
        let url = format!("http://{api_addr}/version");
        for _ in 0..100 {
            if let Ok(res) = client.get(&url).bearer_auth(secret).send().await
                && res.status() == StatusCode::OK
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        panic!("timed out waiting for API at {api_addr}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn config_file_opt_in_revisions_validation_backup_permissions_and_reload_rollback()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let secret = "mgmt-test-token";
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()?;

        // 1. Opt-in disabled (manage: false): 401 without token, 403 with valid token.
        {
            let api_port = reserve_loopback_port()?;
            let in_port = reserve_loopback_port()?;
            let cfg_path = dir.path().join("opt-out.yaml");
            let yaml = format!(
                "version: 2\nconfig:\n  data-dir: '{}'\napi:\n  enable: true\n  listen: '127.0.0.1:{api_port}'\n  secret: '{secret}'\n  manage: false\ndns:\n  enable: false\ninbounds:\n  - {{ name: s-in, type: socks5, listen: '127.0.0.1:{in_port}' }}\nroute:\n  - MATCH,DIRECT\n",
                dir.path().display()
            );
            std::fs::write(&cfg_path, &yaml)?;
            let api_addr: std::net::SocketAddr = format!("127.0.0.1:{api_port}").parse()?;
            let (stop_tx, join) = crate::spawn_test_supervised_runtime(&cfg_path).await?;
            wait_for_api(&client, api_addr, secret).await;

            for (method, path, body) in [
                (Method::GET, "/config/file", None),
                (
                    Method::PUT,
                    "/config/file",
                    Some(json!({"content": yaml, "revision": "00", "apply": false})),
                ),
                (
                    Method::POST,
                    "/config/file/check",
                    Some(json!({"content": yaml})),
                ),
            ] {
                let (unauth_status, _) =
                    send_api(&client, api_addr, method.clone(), path, None, None).await?;
                assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

                let (authed_status, _) =
                    send_api(&client, api_addr, method, path, Some(secret), body).await?;
                assert_eq!(authed_status, StatusCode::FORBIDDEN);
            }

            let _ = stop_tx.send(());
            join.await??;
        }

        // 2. Opt-in enabled (manage: true) with private 0600 startup file, relative paths,
        //    version conversion check, anti-lockout, permissions, apply, rollback, and concurrency.
        let api_port = reserve_loopback_port()?;
        let in_port = reserve_loopback_port()?;
        let cfg_dir = dir.path().join("etc");
        std::fs::create_dir_all(&cfg_dir)?;
        let rel_ui = cfg_dir.join("panel-ui");
        std::fs::create_dir_all(&rel_ui)?;
        std::fs::write(rel_ui.join("index.html"), b"<html>ok</html>")?;

        let cfg_path = cfg_dir.join("server.yaml");
        let bak_path = cfg_dir.join("server.yaml.bak");
        let v1_yaml = format!(
            "version: 2\n# managed server config\nconfig:\n  data-dir: ../state\napi:\n  enable: true\n  listen: '127.0.0.1:{api_port}'\n  secret: '{secret}'\n  manage: true\n  ui: ./panel-ui\ndns:\n  enable: false\nusers:\n  - name: alice\n    password: 'alice-private-cred-1'\ninbounds:\n  - name: socks-a\n    type: socks5\n    listen: '127.0.0.1:{in_port}'\n    users:\n      - user: alice\nroute:\n  - MATCH,DIRECT\n"
        );
        std::fs::write(&cfg_path, &v1_yaml)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
        }

        let api_addr: std::net::SocketAddr = format!("127.0.0.1:{api_port}").parse()?;
        let (stop_tx, join) = crate::spawn_test_supervised_runtime(&cfg_path).await?;
        wait_for_api(&client, api_addr, secret).await;

        // GET /config/file returns exact text, sha256 revision, and writable=true.
        let (snap_status, snap1) = send_api(
            &client,
            api_addr,
            Method::GET,
            "/config/file",
            Some(secret),
            None,
        )
        .await?;
        assert_eq!(snap_status, StatusCode::OK);
        assert_eq!(snap1["content"].as_str(), Some(v1_yaml.as_str()));
        assert_eq!(snap1["writable"], json!(true));
        let rev1 = snap1["revision"].as_str().unwrap().to_owned();
        assert_eq!(rev1, crate::config_file::sha256_hex(v1_yaml.as_bytes()));

        // POST /config/file/check supports version 1 -> version 2 conversion and relative paths.
        let legacy_v1_tun = format!(
            "config:\n  data-dir: ../state\n  on-unprivileged:\n    default: degrade\napi:\n  enable: true\n  listen: '127.0.0.1:{api_port}'\n  secret: '{secret}'\n  manage: true\n  ui: ./panel-ui\ndns:\n  enable: false\ninbounds:\n  - {{ name: socks-a, type: socks5, listen: '127.0.0.1:{in_port}' }}\nproxy:\n  tun:\n    inbound: socks-a\n    routing-mark: 2026\nroute:\n  - MATCH,DIRECT\n"
        );
        let (check_legacy_status, _) = send_api(
            &client,
            api_addr,
            Method::POST,
            "/config/file/check",
            Some(secret),
            Some(json!({ "content": legacy_v1_tun })),
        )
        .await?;
        assert_eq!(check_legacy_status, StatusCode::NO_CONTENT);

        // Anti-lockout checks reject removing api.manage, removing api.secret, or disabling API.
        for (bad_yaml, expected_hint) in [
            (
                v1_yaml.replace("manage: true", "manage: false"),
                "api.manage",
            ),
            (v1_yaml.replace("  manage: true\n", ""), "api.manage"),
            (
                v1_yaml.replace(&format!("secret: '{secret}'"), "secret: ''"),
                "api.secret",
            ),
            (
                v1_yaml.replace("enable: true", "enable: false"),
                "api.enable",
            ),
        ] {
            let (status, err_body) = send_api(
                &client,
                api_addr,
                Method::PUT,
                "/config/file",
                Some(secret),
                Some(json!({
                    "content": bad_yaml,
                    "revision": rev1,
                    "apply": false,
                })),
            )
            .await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{expected_hint}");
            let msg = err_body["message"].as_str().unwrap().to_owned();
            assert!(
                msg.contains(expected_hint),
                "expected {expected_hint} in lockout error: {msg}"
            );
            assert_eq!(std::fs::read_to_string(&cfg_path)?, v1_yaml);
            assert!(!bak_path.exists());
        }

        // Invalid config returns 400 with reason, never leaks credentials, leaves file and engine unchanged.
        let invalid_with_creds = format!(
            "version: 2\nconfig:\n  data-dir: ../state\napi:\n  enable: true\n  listen: '127.0.0.1:{api_port}'\n  secret: '{secret}'\n  manage: true\ndns:\n  enable: false\nusers:\n  - name: alice\n    password: 'alice-private-cred-1'\n    uuid: 'not-a-uuid-secret-999'\ninbounds:\n  - name: socks-a\n    type: socks5\n    listen: '127.0.0.1:{in_port}'\n    users:\n      - user: alice\nroute:\n  - MATCH,DIRECT\n"
        );
        let (invalid_status, invalid_body) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": invalid_with_creds,
                "revision": rev1,
                "apply": true,
            })),
        )
        .await?;
        assert_eq!(invalid_status, StatusCode::BAD_REQUEST);
        let invalid_msg = invalid_body["message"].as_str().unwrap().to_owned();
        assert!(
            invalid_msg.contains("uuid"),
            "missing reason: {invalid_msg}"
        );
        for secret_val in [secret, "alice-private-cred-1", "not-a-uuid-secret-999"] {
            assert!(
                !invalid_msg.contains(secret_val),
                "credential {secret_val} leaked in: {invalid_msg}"
            );
        }
        assert_eq!(std::fs::read_to_string(&cfg_path)?, v1_yaml);
        assert!(!bak_path.exists());

        // Wrong revision returns 409 and leaves disk untouched.
        let v2_yaml = v1_yaml.replace(
            "    password: 'alice-private-cred-1'\n",
            "    password: 'alice-private-cred-1'\n  - name: bob\n    password: 'bob-private-cred-2'\n",
        );
        let (wrong_rev_status, _) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": v2_yaml,
                "revision": "0000000000000000000000000000000000000000000000000000000000000000",
                "apply": false,
            })),
        )
        .await?;
        assert_eq!(wrong_rev_status, StatusCode::CONFLICT);
        assert_eq!(std::fs::read_to_string(&cfg_path)?, v1_yaml);

        // PUT with apply=false writes file atomically, writes .bak with 0600 permissions, keeps engine un-reloaded.
        let (put_no_apply_status, put_no_apply_body) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": v2_yaml,
                "revision": rev1,
                "apply": false,
            })),
        )
        .await?;
        assert_eq!(put_no_apply_status, StatusCode::OK);
        let rev2 = put_no_apply_body["revision"].as_str().unwrap().to_owned();
        assert_eq!(rev2, crate::config_file::sha256_hex(v2_yaml.as_bytes()));
        assert_eq!(std::fs::read_to_string(&cfg_path)?, v2_yaml);
        assert_eq!(std::fs::read_to_string(&bak_path)?, v1_yaml);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777;
            let bak_mode = std::fs::metadata(&bak_path)?.permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "config file must stay 0600 private");
            assert_eq!(bak_mode, 0o600, "backup file must stay 0600 private");
        }
        let (_, users_before_apply) =
            send_api(&client, api_addr, Method::GET, "/users", Some(secret), None).await?;
        assert!(users_before_apply["users"].get("alice").is_some());
        assert!(users_before_apply["users"].get("bob").is_none());

        // PUT with apply=true reloads the engine like PUT /configs.
        let v3_yaml = format!("{v2_yaml}# reload comment\n");
        let (put_apply_status, put_apply_body) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": v3_yaml,
                "revision": rev2,
                "apply": true,
            })),
        )
        .await?;
        assert_eq!(put_apply_status, StatusCode::OK);
        let rev3 = put_apply_body["revision"].as_str().unwrap().to_owned();
        wait_for_api(&client, api_addr, secret).await;
        let (_, users_after_apply) =
            send_api(&client, api_addr, Method::GET, "/users", Some(secret), None).await?;
        assert!(users_after_apply["users"].get("alice").is_some());
        assert!(users_after_apply["users"].get("bob").is_some());
        assert_eq!(std::fs::read_to_string(&bak_path)?, v2_yaml);

        // Reload failure (port already occupied by another process) restores previous file & backup and keeps engine alive.
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let occupied_port = occupied.local_addr()?.port();
        let conflict_port_yaml = v3_yaml.replace(
            "route:\n",
            &format!(
                "  - name: conflict-in\n    type: socks5\n    listen: '127.0.0.1:{occupied_port}'\nroute:\n"
            ),
        );
        let (reload_fail_status, reload_err_body) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": conflict_port_yaml,
                "revision": rev3,
                "apply": true,
            })),
        )
        .await?;
        assert_eq!(reload_fail_status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            reload_err_body["message"]
                .as_str()
                .unwrap_or("")
                .contains("restored previous configuration file"),
            "unexpected reload failure message: {reload_err_body}"
        );
        wait_for_api(&client, api_addr, secret).await;
        assert_eq!(std::fs::read_to_string(&cfg_path)?, v3_yaml);
        assert_eq!(std::fs::read_to_string(&bak_path)?, v2_yaml);

        // A client that disconnects right after the write does not leave the failing file behind.
        let mut requests = tokio::task::JoinSet::new();
        requests.spawn({
            let (client, body) = (
                client.clone(),
                json!({ "content": conflict_port_yaml, "revision": rev3, "apply": true }),
            );
            async move {
                let path = "/config/file";
                send_api(
                    &client,
                    api_addr,
                    Method::PUT,
                    path,
                    Some(secret),
                    Some(body),
                )
                .await
            }
        });
        let mut written = false;
        for _ in 0..5000 {
            if std::fs::read_to_string(&cfg_path)? == conflict_port_yaml {
                written = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        requests.shutdown().await;
        assert!(written, "the file was never written");
        for _ in 0..200 {
            if std::fs::read_to_string(&cfg_path)? == v3_yaml {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(std::fs::read_to_string(&cfg_path)?, v3_yaml);
        drop(occupied);
        wait_for_api(&client, api_addr, secret).await;

        // Concurrent PUT requests with the same revision serialize cleanly: one succeeds (200), one gets 409.
        let c_a = format!("{v3_yaml}# concurrent-a\n");
        let c_b = format!("{v3_yaml}# concurrent-b\n");
        let fut_a = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({ "content": c_a, "revision": rev3, "apply": false })),
        );
        let fut_b = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({ "content": c_b, "revision": rev3, "apply": false })),
        );
        let (res_a, res_b) = tokio::join!(fut_a, fut_b);
        let mut statuses = [res_a?.0, res_b?.0];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        let final_disk = std::fs::read_to_string(&cfg_path)?;
        assert!(final_disk == c_a || final_disk == c_b);

        let _ = stop_tx.send(());
        join.await??;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn config_file_follows_symlinks_and_falls_back_to_in_place_in_unwritable_dir()
    -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let secret = "symlink-test-token";
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()?;

        let real_dir = dir.path().join("real");
        let link_dir = dir.path().join("links");
        std::fs::create_dir_all(&real_dir)?;
        std::fs::create_dir_all(&link_dir)?;

        let api_port = reserve_loopback_port()?;
        let in_port = reserve_loopback_port()?;
        let real_cfg = real_dir.join("actual.yaml");
        let real_bak = real_dir.join("actual.yaml.bak");
        let link_cfg = link_dir.join("startup.yaml");
        std::os::unix::fs::symlink("../real/actual.yaml", &link_cfg)?;

        let yaml_initial = format!(
            "version: 2\nconfig:\n  data-dir: '{}'\napi:\n  enable: true\n  listen: '127.0.0.1:{api_port}'\n  secret: '{secret}'\n  manage: true\ndns:\n  enable: false\ninbounds:\n  - {{ name: s-in, type: socks5, listen: '127.0.0.1:{in_port}' }}\nroute:\n  - MATCH,DIRECT\n",
            dir.path().join("data").display()
        );
        std::fs::write(&real_cfg, &yaml_initial)?;
        std::fs::set_permissions(&real_cfg, std::fs::Permissions::from_mode(0o640))?;

        let api_addr: std::net::SocketAddr = format!("127.0.0.1:{api_port}").parse()?;
        let (stop_tx, join) = crate::spawn_test_supervised_runtime(&link_cfg).await?;
        wait_for_api(&client, api_addr, secret).await;

        let (_, snap1) = send_api(
            &client,
            api_addr,
            Method::GET,
            "/config/file",
            Some(secret),
            None,
        )
        .await?;
        let rev1 = snap1["revision"].as_str().unwrap().to_owned();

        // 1. Update through symlink preserves the symlink and writes actual.yaml + actual.yaml.bak with 0640 mode.
        let yaml_next = format!("{yaml_initial}# via symlink\n");
        let (res1_status, res1_body) = send_api(
            &client,
            api_addr,
            Method::PUT,
            "/config/file",
            Some(secret),
            Some(json!({
                "content": yaml_next,
                "revision": rev1,
                "apply": false,
            })),
        )
        .await?;
        assert_eq!(res1_status, StatusCode::OK);
        let rev2 = res1_body["revision"].as_str().unwrap().to_owned();
        assert!(
            std::fs::symlink_metadata(&link_cfg)?
                .file_type()
                .is_symlink(),
            "startup symlink must not be replaced by a regular file"
        );
        assert_eq!(std::fs::read_to_string(&real_cfg)?, yaml_next);
        assert_eq!(std::fs::read_to_string(&real_bak)?, yaml_initial);
        assert_eq!(
            std::fs::metadata(&real_cfg)?.permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::metadata(&real_bak)?.permissions().mode() & 0o777,
            0o640
        );

        // 2. When directory is not writable (0500), falls back to writing in place while preserving mode and inode.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::MetadataExt;
            let inode_before = std::fs::metadata(&real_cfg)?.ino();
            std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o500))?;

            let (_, snap_ro_dir) = send_api(
                &client,
                api_addr,
                Method::GET,
                "/config/file",
                Some(secret),
                None,
            )
            .await?;
            assert_eq!(snap_ro_dir["writable"], json!(true));

            let yaml_inplace = format!("{yaml_next}# in-place fallback\n");
            let (status_inplace, _) = send_api(
                &client,
                api_addr,
                Method::PUT,
                "/config/file",
                Some(secret),
                Some(json!({
                    "content": yaml_inplace,
                    "revision": rev2,
                    "apply": false,
                })),
            )
            .await?;
            std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700))?;
            assert_eq!(status_inplace, StatusCode::OK);
            assert_eq!(std::fs::read_to_string(&real_cfg)?, yaml_inplace);
            assert_eq!(std::fs::metadata(&real_cfg)?.ino(), inode_before);
            assert_eq!(
                std::fs::metadata(&real_cfg)?.permissions().mode() & 0o777,
                0o640
            );
        }

        let _ = stop_tx.send(());
        join.await??;
        Ok(())
    }
}
