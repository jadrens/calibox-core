use super::*;
use calibox_transport::Flow;

    fn load(extra: &str, members: &str) -> Result<Arc<Dialers>> {
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            &format!(
                r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: a, type: socks5, server: localhost, port: 1234}}
  - {{name: b, type: socks5, server: localhost, port: 1235, {extra}}}
  - {{name: c, type: socks5, server: localhost, port: 1236, dialer-proxy: b}}
groups:
  - {{name: pick, type: select, proxies: [a]}}
  - {{name: pool, type: dialer, proxies: [{members}]}}
route: [ 'MATCH,c' ]
"#
            ),
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        Dialers::new(&cfg, &groups, None, None)
    }

    #[test]
    fn dialer_store_persists_overrides_and_ignores_incompatible_on_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let parse = |yaml: &str| {
            Config::parse(std::path::Path::new("test.yaml"), yaml).map(|cfg| {
                let groups = Groups::new(
                    cfg.outbounds.iter().map(|n| n.name.clone()),
                    selectors(&cfg).unwrap(),
                )
                .unwrap();
                (cfg, groups)
            })
        };
        let yaml_ok = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: a, type: socks5, server: localhost, port: 1234}
  - {name: b, type: socks5, server: localhost, port: 1235}
  - {name: edge, type: socks5, server: localhost, port: 1236, dialer-proxy: pool}
groups:
  - {name: pool, type: dialer, proxies: [a, b]}
route: ['MATCH,edge']
"#;
        let (cfg, groups) = parse(yaml_ok)?;
        let dialers = Dialers::new(&cfg, &groups, None, Some(store.clone()))?;
        dialers.change("edge", Some("b")).unwrap();

        let reopened = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let (cfg2, groups2) = parse(yaml_ok)?;
        let dialers2 = Dialers::new(&cfg2, &groups2, None, Some(reopened.clone()))?;
        assert_eq!(dialers2.snapshot(Some("edge")).unwrap()["now"], "b");

        // Deleting override restores configured default on reload.
        dialers2.change("edge", None).unwrap();
        let (cfg3, groups3) = parse(yaml_ok)?;
        let dialers3 = Dialers::new(&cfg3, &groups3, None, Some(reopened.clone()))?;
        assert_eq!(dialers3.snapshot(Some("edge")).unwrap()["now"], "a");
        assert!(dialers3.snapshot(Some("edge")).unwrap()["override"].is_null());

        // Incompatible persisted override creating a cycle is safely ignored.
        dialers3.change("a", Some("b")).unwrap();
        let yaml_cycle = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: a, type: socks5, server: localhost, port: 1234}
  - {name: b, type: socks5, server: localhost, port: 1235, dialer-proxy: a}
groups:
  - {name: pool, type: dialer, proxies: [b, DIRECT]}
route: ['MATCH,a']
"#;
        let (cfg4, groups4) = parse(yaml_cycle)?;
        let dialers4 = Dialers::new(&cfg4, &groups4, None, Some(reopened))?;
        assert_eq!(dialers4.snapshot(Some("a")).unwrap()["now"], "DIRECT");
        Ok(())
    }

    #[test]
    fn supports_direct_reject_overrides_and_rejects_invalid_options() -> Result<()> {
        let parse = |outbounds: &str, groups: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(
                std::path::Path::new("test.yaml"),
                &format!(
                    "inbounds:\n  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}\n{outbounds}\n{groups}\nroute: ['MATCH,DIRECT']\n"
                ),
            )?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // Built-in explicit DIRECT & REJECT + proxy node without dialer-proxy.
        let (cfg, groups) = parse(
            "outbounds:\n  - {name: DIRECT, type: direct}\n  - {name: REJECT, type: reject}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081}",
            "groups: []",
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;
        assert!(dialers.snapshot(None).unwrap().as_object().is_some());

        // Overriding DIRECT with socks5: node with dialer_proxy=None stays independent (no cycle),
        // while node with dialer-proxy=DIRECT chains through overridden DIRECT (depth 2).
        let (cfg2, groups2) = parse(
            "outbounds:\n  - {name: DIRECT, type: socks5, server: 127.0.0.1, port: 1081}\n  - {name: free, type: socks5, server: 127.0.0.1, port: 1082}\n  - {name: via_direct, type: socks5, server: 127.0.0.1, port: 1083, dialer-proxy: DIRECT}",
            "groups: []",
        )?;
        let dialers2 = Dialers::new(&cfg2, &groups2, None, None)?;
        let g = dialers2.graph.read();
        assert_eq!(g.entries["DIRECT"].depth, 1);
        assert_eq!(g.entries["free"].depth, 1);
        assert_eq!(g.entries["via_direct"].depth, 2);

        // Overriding DIRECT with reject forbids dialer-proxy: DIRECT.
        let (cfg_rej, groups_rej) = parse(
            "outbounds:\n  - {name: DIRECT, type: reject}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: DIRECT}",
            "groups: []",
        )?;
        assert!(Dialers::new(&cfg_rej, &groups_rej, None, None).is_err());

        // Extra unknown options or dialer-proxy on direct/reject must fail.
        for bad_out in [
            "outbounds:\n  - {name: DIRECT, type: direct, extra: 1}",
            "outbounds:\n  - {name: REJECT, type: reject, extra: 1}",
            "outbounds:\n  - {name: DIRECT, type: direct, dialer-proxy: a}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081}",
            "outbounds:\n  - {name: REJECT, type: reject, allowed-dialer-group: []}",
        ] {
            let (bad_cfg, bad_groups) = parse(bad_out, "groups: []")?;
            assert!(
                Dialers::new(&bad_cfg, &bad_groups, None, None).is_err(),
                "{bad_out}"
            );
        }
        Ok(())
    }

    #[test]
    fn tailscale_outbounds_keep_their_identities_apart() {
        let build = |second: &str| -> Result<Arc<Dialers>> {
            let mut cfg = Config::parse(
                std::path::Path::new("dialers.yaml"),
                &format!(
                    "config: {{data-dir: state}}\ninbounds: [{{name: in, type: mixed, listen: '127.0.0.1:1'}}]\noutbounds:\n  - {{name: a b, type: tailscale}}\n  - {second}\nroute: ['MATCH,DIRECT']"
                ),
            )?;
            // As with the command line option.
            cfg.config.data_dir = Some("other".into());
            let groups = Groups::new(cfg.outbounds.iter().map(|n| n.name.clone()), vec![])?;
            Dialers::new(&cfg, &groups, None, None)
        };
        let dialers = build("{name: c, type: tailscale, state-dir: x}").unwrap();
        let dir = |name: &str| dialers.nodes[name].option("state-dir").cloned();
        assert_eq!(dir("a b"), Some("other/tailscale/a_b".into()));
        assert_eq!(dir("c"), Some("./x".into()));
        assert!(build("{name: a_b, type: tailscale}").is_err());
        assert!(build("{name: c, type: tailscale, exit-node: ''}").is_err());
    }

    #[test]
    fn rejects_invalid_defaults_and_permissions() {
        for extra in [
            "dialer-proxy: b",
            "dialer-proxy: c",
            "dialer-proxy: missing",
            "dialer-proxy: pick",
            "dialer-proxy: null",
            "allowed-dialer-group: null",
            "allowed-dialer-group: pool",
            "allowed-dialer-group: [a]",
            "allowed-dialer-group: [pick]",
            "allowed-dialer-group: [pool, missing]",
        ] {
            assert!(load(extra, "a").is_err(), "{extra}");
        }
        for members in ["", "unknown", "pick", "REJECT", "pool", "a, c"] {
            assert!(load("dialer-proxy: pool", members).is_err(), "{members}");
        }
        // Restricting API overrides does not invalidate the configured default.
        assert!(load("dialer-proxy: a, allowed-dialer-group: []", "a").is_ok());
    }

    #[test]
    fn updates_only_transitive_dependents() -> Result<()> {
        let dialers = load("dialer-proxy: a", "a, DIRECT, c")?;
        let before = dialers.graph.read().clone();
        assert!(dialers.change("b", Some("c")).is_err());
        assert!(Arc::ptr_eq(&before, &dialers.graph.read()));
        dialers.change("b", Some(DIRECT)).unwrap();
        let after = dialers.graph.read().clone();
        assert!(Arc::ptr_eq(&before.entries["a"], &after.entries["a"]));
        for name in ["b", "c"] {
            assert!(!Arc::ptr_eq(&before.entries[name], &after.entries[name]));
        }
        assert_eq!(before.entries["c"].depth, 3);
        assert_eq!(after.entries["c"].depth, 2);
        Ok(())
    }

    #[test]
    fn unrestricted_outbounds_can_chain_without_dialer_groups() -> Result<()> {
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: transit, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: http_only, type: http, server: 127.0.0.1, port: 1082}
  - {name: landing, type: hy2, server: example.com, port: 443, password: secret}
  - {name: pinned, type: socks5, server: 127.0.0.1, port: 1083, allowed-dialer-group: []}
groups:
  - {name: PROXY, type: select, proxies: [transit, landing]}
route: ['MATCH,PROXY']
"#,
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;

        let snap = dialers.snapshot(None).unwrap();
        assert_eq!(snap["dialers"]["pinned"]["locked"], json!(true));
        assert_eq!(snap["dialers"]["pinned"]["candidates"], json!([]));
        // HY2 landing filters out non-UDP `http_only` from candidates automatically.
        assert_eq!(
            snap["dialers"]["landing"]["candidates"],
            json!(["DIRECT", "pinned", "transit"])
        );

        // Chaining landing -> transit works without any `type: dialer` group.
        dialers.change("landing", Some("transit")).unwrap();
        assert_eq!(dialers.snapshot(Some("landing")).unwrap()["now"], "transit");

        // Cycle transit -> landing is rejected with InvalidDialer.
        assert!(matches!(
            dialers.change("transit", Some("landing")),
            Err(ControlError::InvalidDialer)
        ));
        // HY2 over HTTP is rejected with InvalidDialer.
        assert!(matches!(
            dialers.change("landing", Some("http_only")),
            Err(ControlError::InvalidDialer)
        ));
        // Switching back to DIRECT or resetting works cleanly.
        dialers.change("landing", Some(DIRECT)).unwrap();
        assert_eq!(dialers.snapshot(Some("landing")).unwrap()["now"], "DIRECT");
        dialers.change("landing", None).unwrap();
        assert!(dialers.snapshot(Some("landing")).unwrap()["override"].is_null());
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let near = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        Ok((near, listener.accept().await?.0))
    }

    // Exercises the wrapper that Engine::build installs for every node, not a
    // directly constructed dirtls outbound.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn wrapper_forwards_raw_relay_and_pins_one_graph_entry() -> Result<()> {
        use std::time::Duration;
        use tokio::{io::AsyncReadExt, time::timeout};

        const WAIT: Duration = Duration::from_secs(5);
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = server.local_addr()?.port();
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            &format!(
                r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: a, type: socks5, server: 127.0.0.1, port: 9}}
  - name: v
    type: vless
    server: 127.0.0.1
    port: {port}
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    transport:
      type: dirtls-reality-vision
      config:
        server-name: example.com
        public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
        splice-secret: wrapper-test
groups:
  - {{name: pool, type: dialer, proxies: [a, DIRECT]}}
route: [ 'MATCH,v' ]
"#
            ),
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;
        let node = dialers.handler("v");
        let flow = || Flow {
            user: None,
            inbound: "app".into(),
            source: "127.0.0.1:1".parse().unwrap(),
            host: "example.org".into(),
            port: 443,
            ingress: Default::default(),
        };
        let reply = calibox_transport::TcpReply {
            ok: b"OK",
            err: b"NO",
        };

        // No dialer-proxy: the node takes the socket, dials and answers first.
        let (mut app, client) = pair().await?;
        let held = node.clone();
        let relay = tokio::spawn(async move {
            held.relay_direct_tcp(client, flow(), &[], reply, None)
                .await
        });
        let (mut upstream, _) = timeout(WAIT, server.accept()).await??;
        let mut ok = [0u8; 2];
        timeout(WAIT, app.read_exact(&mut ok)).await??;
        assert_eq!(&ok, b"OK");

        // Later connections follow the new graph and decline without any I/O.
        dialers.change("v", Some("a")).unwrap();
        let (mut app2, client2) = pair().await?;
        let declined = node
            .relay_direct_tcp(client2, flow(), &[], reply, None)
            .await?;
        assert!(declined.is_some());
        assert!(
            timeout(Duration::from_millis(100), server.accept())
                .await
                .is_err()
        );
        drop(declined);
        assert_eq!(timeout(WAIT, app2.read(&mut ok)).await??, 0);

        // The first connection keeps the entry it started with.
        assert!(!relay.is_finished());
        assert!(
            timeout(Duration::from_millis(100), upstream.read(&mut ok))
                .await
                .is_err()
        );

        // Cancellation drops the relay and both sockets with it.
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        assert_eq!(timeout(WAIT, upstream.read(&mut ok)).await??, 0);
        assert_eq!(timeout(WAIT, app.read(&mut ok)).await??, 0);
        Ok(())
    }

    #[tokio::test]
    async fn wireguard_needs_a_dialer_with_udp() -> Result<()> {
        let build = |kind: &str| {
            let yaml = format!(
                r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: hop, type: {kind}, server: 127.0.0.1, port: 1234}}
  - name: wg
    type: wireguard
    server: 127.0.0.1
    port: 51820
    private-key: '{}'
    public-key: '{}'
    addresses: [10.0.0.2/32]
    dialer-proxy: hop
route: ['MATCH,wg']
"#,
                format!("{}=", "A".repeat(43)),
                format!("{}=", "B".repeat(42) + "A"),
            );
            let cfg = Config::parse(std::path::Path::new("test.yaml"), &yaml)?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Dialers::new(&cfg, &groups, None, None)
        };
        assert!(build("socks5").is_ok());
        let error = build("http").err().expect("HTTP has no UDP").to_string();
        assert!(error.contains("wg requires UDP from dialer hop"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn custom_direct_outbound_as_dialer_proxy_preserves_and_applies_options() -> Result<()> {
        use tokio::net::{TcpListener, UdpSocket};

        let tcp_server = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp_server.local_addr()?;
        let udp_server = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_addr = udp_server.local_addr()?;

        let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
            Box::pin(async move {
                if host == "tcp.test" && port == tcp_addr.port() {
                    Ok(vec![tcp_addr])
                } else if host == "udp.test" && port == udp_addr.port() {
                    Ok(vec![udp_addr])
                } else {
                    Ok(vec![])
                }
            })
        });

        let yaml = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - name: direct-v6
    type: direct
    enable-tfo: true
    happy-eyeballs:
      enable: true
      try-delay-ms: 50
      enable-prioritize-ipv6: true
      interleave: 2
      max-concurrent-try: 3
  - name: direct-plain
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: false
  - {name: a, type: socks5, server: 127.0.0.1, port: 1234, dialer-proxy: direct-v6}
groups:
  - {name: pool, type: dialer, proxies: [direct-v6, direct-plain, DIRECT]}
route: ['MATCH,a']
"#;
        let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, Some(resolver), None)?;

        let direct_v6 = &dialers.direct_handlers["direct-v6"];
        assert!(direct_v6.options.tfo);
        assert_eq!(
            direct_v6.happy_eyeballs,
            Some(calibox_transport::net::HappyEyeballs {
                try_delay: std::time::Duration::from_millis(50),
                prioritize_ipv6: Some(true),
                interleave: 2,
                max_concurrent_try: 3,
            })
        );
        let direct_plain = &dialers.direct_handlers["direct-plain"];
        assert!(!direct_plain.options.tfo);
        assert!(direct_plain.happy_eyeballs.is_none());

        assert_eq!(dialers.snapshot(Some("a")).unwrap()["now"], "direct-v6");
        let before = dialers.graph.read().entries["a"].clone();
        assert_eq!(before.via.as_deref(), Some("direct-v6"));

        // Switching between custom direct outbounds and built-in DIRECT rebuilds the entry.
        dialers.change("a", Some("direct-plain")).unwrap();
        let mid = dialers.graph.read().entries["a"].clone();
        assert!(!Arc::ptr_eq(&before, &mid));
        assert_eq!(mid.via.as_deref(), Some("direct-plain"));

        dialers.change("a", Some(DIRECT)).unwrap();
        let after = dialers.graph.read().entries["a"].clone();
        assert!(!Arc::ptr_eq(&mid, &after));
        assert_eq!(after.via, None);

        // Verify DirectDialer TCP & UDP paths use the configured resolver and options.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let accept = tokio::spawn(async move {
            let (mut peer, _) = tcp_server.accept().await?;
            let mut buf = [0u8; 2];
            peer.read_exact(&mut buf).await?;
            std::io::Result::Ok(buf)
        });
        let mut stream = direct_v6
            .connect(Flow {
                user: None,
                inbound: "dialer/0".into(),
                source: "127.0.0.1:0".parse().unwrap(),
                host: "tcp.test".into(),
                port: tcp_addr.port(),
                ingress: Default::default(),
            })
            .await?;
        stream.write_all(b"hi").await?;
        assert_eq!(&accept.await??, b"hi");

        let mut assoc = direct_v6
            .associate(Flow {
                user: None,
                inbound: "dialer/1".into(),
                source: "127.0.0.1:0".parse().unwrap(),
                host: "udp.test".into(),
                port: udp_addr.port(),
                ingress: Default::default(),
            })
            .await?
            .expect("direct dialer must support UDP");
        assoc.send(b"ping".to_vec()).await?;
        let mut buf = [0u8; 16];
        let (n, _) = udp_server.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    #[test]
    fn persisted_incompatible_dialer_group_selection_falls_back_on_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let parse = |yaml: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // Initial config: non-hidden dialer group switched to HTTP node (no UDP) and persisted.
        let yaml_initial = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: udp_ok, type: socks5, server: 127.0.0.1, port: 1234}
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: edge, type: socks5, server: 127.0.0.1, port: 1236, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [udp_ok, no_udp]}
route: ['MATCH,edge']
"#;
        let (cfg1, groups1) = parse(yaml_initial)?;
        let dialers1 = Dialers::new(&cfg1, &groups1, None, Some(store.clone()))?;
        dialers1.select(&groups1, "relay", "no_udp").unwrap();
        assert_eq!(groups1.resolve("relay")?, "no_udp");

        // Reload config where HY2 binds to the non-hidden dialer group: stale persisted `no_udp`
        // falls back to `udp_ok` instead of blocking startup/reload, and Groups stays in sync.
        let yaml_hy2 = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: udp_ok, type: socks5, server: 127.0.0.1, port: 1234}
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: edge, type: hy2, server: example.com, port: 443, password: secret, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [udp_ok, no_udp]}
route: ['MATCH,edge']
"#;
        let reopened = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let (cfg2, mut groups2) = parse(yaml_hy2)?;
        groups2.restore(reopened.load_group_selections()?);
        assert_eq!(groups2.resolve("relay")?, "no_udp");

        let dialers2 = Dialers::new(&cfg2, &groups2, None, Some(reopened.clone()))?;
        assert_eq!(dialers2.snapshot(Some("edge")).unwrap()["now"], "udp_ok");
        assert_eq!(groups2.resolve("relay")?, "udp_ok");

        // If NO member in the group supports UDP, startup/reload must still fail.
        let yaml_no_compatible = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: no_udp2, type: http, server: 127.0.0.1, port: 1236}
  - {name: edge, type: hy2, server: example.com, port: 443, password: secret, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [no_udp, no_udp2]}
route: ['MATCH,edge']
"#;
        let (cfg3, mut groups3) = parse(yaml_no_compatible)?;
        groups3.restore(reopened.load_group_selections()?);
        assert!(Dialers::new(&cfg3, &groups3, None, Some(reopened)).is_err());
        Ok(())
    }

    #[test]
    fn adtp_forbids_own_dialer_proxy_but_allows_downstream_chaining() -> Result<()> {
        let psk = "ab".repeat(32);
        let parse = |yaml: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // 1. ADTP node with its own dialer-proxy is rejected with a clear error
        let bad_yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: hop, type: socks5, server: 127.0.0.1, port: 1234}}
  - name: adtp_node
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    dialer-proxy: hop
    transport:
      type: adtp-udp
      config:
        psk: "{psk}"
route: ['MATCH,adtp_node']
"#
        );
        let (cfg_bad, groups_bad) = parse(&bad_yaml)?;
        let err = Dialers::new(&cfg_bad, &groups_bad, None, None)
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("cannot configure dialer-proxy"),
            "{err:#}"
        );

        // 2. Downstream node pointing dialer-proxy to an ADTP node succeeds
        let ok_yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - name: adtp_node
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    transport:
      type: adtp-udp
      config:
        psk: "{psk}"
  - {{name: downstream, type: socks5, server: 127.0.0.1, port: 1235, dialer-proxy: adtp_node}}
route: ['MATCH,downstream']
"#
        );
        let (cfg_ok, groups_ok) = parse(&ok_yaml)?;
        let dialers = Dialers::new(&cfg_ok, &groups_ok, None, None)?;
        assert_eq!(
            dialers.snapshot(Some("downstream")).unwrap()["now"],
            "adtp_node"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_and_direct_dialer_bind_source_ip_and_live_switch() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp_server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_server.local_addr()?.port();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = tcp_server.accept().await {
                let _ = peer_tx.send(peer.ip());
                tokio::spawn(async move {
                    let mut buf = [0u8; 3];
                    if sock.read_exact(&mut buf).await.is_ok() {
                        // Minimal SOCKS5 greeting + CONNECT reply so proxy Outbound succeeds
                        let _ = sock.write_all(&[5, 0]).await;
                        let mut req = [0u8; 10];
                        if sock.read_exact(&mut req).await.is_ok() {
                            let _ = sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        }
                    }
                });
            }
        });

        let yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: wan1, type: direct, bind-address: '127.0.0.2'}}
  - {{name: wan2, type: direct, bind-address: '127.0.0.3'}}
  - name: direct_bound
    type: socks5
    server: 127.0.0.1
    port: {tcp_port}
    bind-address: '127.0.0.4'
  - name: dynamic_edge
    type: socks5
    server: 127.0.0.1
    port: {tcp_port}
    dialer-proxy: wan_pool
    allowed-dialer-group: [wan_pool]
groups:
  - {{name: wan_pool, type: dialer, proxies: [wan1, wan2]}}
route: ['MATCH,DIRECT']
"#
        );
        let cfg = Config::parse(std::path::Path::new("test.yaml"), &yaml)?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;

        let mk_flow = || Flow {
            user: None,
            inbound: "app".into(),
            source: "127.0.0.1:12345".parse().unwrap(),
            host: "127.0.0.1".into(),
            port: 80,
            ingress: Default::default(),
        };

        // 1. Proxy outbound with its own bind-address: 127.0.0.4
        let _s = dialers.handler("direct_bound").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 4)))
        );

        // 2. Proxy outbound chained over dialer group wan_pool (defaults to wan1 = 127.0.0.2)
        let _s = dialers.handler("dynamic_edge").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)))
        );

        // 3. Live switch dynamic_edge to wan2 = 127.0.0.3
        dialers.change("dynamic_edge", Some("wan2")).unwrap();
        let _s = dialers.handler("dynamic_edge").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 3)))
        );

        Ok(())
    }

    #[test]
    fn h5_and_m8_change_and_select_return_exact_transitive_affected_set_and_group_behavior()
    -> Result<()> {
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: hop1, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: hop2, type: socks5, server: 127.0.0.1, port: 1082}
  - {name: mid, type: socks5, server: 127.0.0.1, port: 1083, dialer-proxy: hidden-pool, allowed-dialer-group: [hidden-pool]}
  - {name: leaf, type: socks5, server: 127.0.0.1, port: 1084, dialer-proxy: mid}
  - {name: unrelated, type: socks5, server: 127.0.0.1, port: 1085}
groups:
  - {name: hidden-pool, type: dialer, switch-behavior: keep-conn, proxies: [hop1, hop2]}
  - {name: vis-pool, type: dialer, enable-hidden: false, switch-behavior: trans-conn, proxies: [hop1, hop2]}
  - {name: pick, type: select, proxies: [leaf, unrelated]}
route: ['MATCH,pick']
"#,
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;

        // Hidden dialer group behavior is resolved for `mid`!
        assert_eq!(
            dialers.group_behavior("hidden-pool"),
            Some(SwitchBehavior::KeepConn)
        );
        assert_eq!(
            dialers.behavior_for_change("mid", Some("hop2")),
            SwitchBehavior::KeepConn
        );
        assert_eq!(
            dialers.behavior_for_change("unrelated", Some("hop2")),
            SwitchBehavior::ResetConn
        );

        // Changing `mid` from hop1 -> hop2 affects BOTH `mid` AND transitive dependent `leaf`, not `unrelated`.
        let affected = dialers.change("mid", Some("hop2")).unwrap();
        assert_eq!(
            affected,
            HashSet::from(["mid".to_owned(), "leaf".to_owned()])
        );

        // No-op change returns empty set.
        let noop = dialers.change("mid", Some("hop2")).unwrap();
        assert!(noop.is_empty());

        // Ordinary non-dialer `select` returns empty affected dialer set.
        let non_dialer = dialers.select(&groups, "pick", "unrelated").unwrap();
        assert!(non_dialer.is_empty());
        Ok(())
    }

    /// Both direct dial paths must set the algorithm on their own socket, and
    /// a node without `tcp-congestion` must keep the system default.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_tcp_congestion_applies_to_each_dialed_socket() -> Result<()> {
        use std::os::fd::AsRawFd;
        fn algorithm(stream: &tokio::net::TcpStream) -> String {
            let mut name = [0u8; 16];
            let mut len = name.len() as libc::socklen_t;
            // SAFETY: `name` and `len` outlive the call and describe the same buffer.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    name.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            String::from_utf8_lossy(&name[..end]).into_owned()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let system = algorithm(&tokio::net::TcpStream::connect(addr).await?);
        let available =
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")?;
        let has_bbr = available.split_whitespace().any(|name| name == "bbr");

        for (json, configured) in [
            (r#"{"tcp-congestion":{"prefer":"kernel"}}"#, true),
            ("{}", false),
        ] {
            let options: calibox_outbound::DirectOptions = serde_json::from_str(json)?;
            let dns = calibox_dns::Resolver::new(calibox_dns::Config::default(), "")?;
            let handlers: [Arc<dyn Handler>; 2] = [
                Arc::new(calibox_outbound::Direct::with_options(dns, options.clone())),
                Arc::new(DirectDialer::new(None, options, Default::default())),
            ];
            for handler in handlers {
                let stream = handler
                    .connect(Flow {
                        user: None,
                        inbound: "test".into(),
                        source: addr,
                        host: addr.ip().to_string(),
                        port: addr.port(),
                        ingress: Default::default(),
                    })
                    .await?;
                let stream = (stream.as_ref() as &dyn std::any::Any)
                    .downcast_ref::<tokio::net::TcpStream>()
                    .expect("direct returns the raw socket for splice");
                let got = algorithm(stream);
                if !configured {
                    assert_eq!(got, system);
                } else if has_bbr {
                    assert_eq!(got, "bbr");
                }
            }
        }
        Ok(())
    }
