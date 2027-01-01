use std::path::PathBuf;

use super::*;

#[test]
fn path_capacity_defaults_to_128_and_is_configurable() {
    assert_eq!(ClientConfig::default().path_cache_capacity, 128);
    assert_eq!(ServerConfig::default().path_cache_capacity, 128);
    let client: ClientConfig = serde_json::from_str(r#"{"path-cache-capacity":7}"#).unwrap();
    let server: ServerConfig = serde_json::from_str(r#"{"path-cache-capacity":0}"#).unwrap();
    assert_eq!(client.path_cache_capacity, 7);
    assert_eq!(server.path_cache_capacity, 0);
}

#[test]
fn warm_start_defaults_on() {
    assert!(ClientConfig::default().congestion.rx_warm_start);
    assert!(ServerConfig::default().congestion.rx_warm_start);
    let rx_off: CongestionConfig = serde_json::from_str(r#"{"rx-warm-start":false}"#).unwrap();
    assert!(!rx_off.rx_warm_start && rx_off.warm_start);
    assert!(ClientConfig::default().congestion.warm_start);
    assert!(ServerConfig::default().congestion.warm_start);
    let cfg: CongestionConfig = serde_json::from_str(r#"{"warm-start":false}"#).unwrap();
    assert!(!cfg.warm_start);
    assert!(!cfg.ml_startup);
}

#[test]
fn startup_is_local_and_validated_on_both_endpoints() {
    assert_eq!(ClientConfig::default().startup, Startup::Normal);
    assert_eq!(ServerConfig::default().startup, Startup::Normal);
    for (name, policy) in [
        ("conservative", Startup::Conservative),
        ("normal", Startup::Normal),
        ("aggressive", Startup::Aggressive),
        ("insane", Startup::Insane),
    ] {
        for mode in ["fec", "retransmit"] {
            let json = serde_json::json!({"startup": name, "mode": mode});
            let client: ClientConfig = serde_json::from_value(json.clone()).unwrap();
            let server: ServerConfig = serde_json::from_value(json).unwrap();
            assert_eq!(client.startup, policy);
            assert_eq!(server.startup, policy);
            client.validate().unwrap();
            server.validate().unwrap();
        }
    }
    assert!(serde_json::from_str::<ClientConfig>(r#"{"startup":"unknown"}"#).is_err());
    let mut client = ClientConfig {
        mode: AdtpMode::Retransmit,
        startup: Startup::Aggressive,
        ..Default::default()
    };
    client.congestion.ml_startup = true;
    assert!(client.validate().is_err());
    client.congestion.ml_startup = false;
    client.congestion.algo = CcAlgo::Copa;
    assert!(client.validate().is_err());
}

#[test]
fn ml_startup_is_opt_in_and_retransmit_only() {
    let mut cfg: CongestionConfig = serde_json::from_str(r#"{"ml-startup":true}"#).unwrap();
    assert!(cfg.ml_startup && cfg.validate().is_ok());
    assert!(!CongestionConfig::default().ml_startup);
    cfg.algo = CcAlgo::Bbr3;
    let mut client = ClientConfig {
        congestion: cfg,
        ..Default::default()
    };
    assert!(client.validate().is_err());
    client.mode = AdtpMode::Retransmit;
    assert!(client.validate().is_ok());
    cfg.algo = CcAlgo::Copa;
    assert!(cfg.validate().is_err());
}

#[test]
fn client_and_server_config_validation() {
    // Default cipher is None: psk/psks are optional.
    let mut client = ClientConfig::default();
    assert_eq!(client.cipher, CipherSuite::None);
    assert!(client.psk.is_none());
    assert!(client.validate().is_ok());

    // All-zero explicit PSK is rejected even with cipher=none.
    client.psk = Some([0u8; 32]);
    assert!(client.validate().is_err());

    // Encrypted cipher requires non-empty PSK.
    client.cipher = CipherSuite::ChaCha20Poly1305;
    client.psk = None;
    assert!(client.validate().is_err());
    client.psk = Some([7u8; 32]);
    assert!(client.validate().is_ok());

    client.mtu.initial = 1000;
    assert!(client.validate().is_err());
    client.mtu = MtuConfig::default();

    client.fec.policy = FecPolicy::Fixed;
    client.fec.fixed_redundancy_bps = 10_001;
    assert!(client.validate().is_err());

    let mut server = ServerConfig::default();
    assert_eq!(server.cipher, CipherSuite::None);
    assert!(server.validate().is_ok());
    server.cipher = CipherSuite::Aes128Gcm;
    assert!(server.validate().is_err());
    server.psks.push([9u8; 32]);
    assert!(server.validate().is_ok());

    // Mode-scoped validation: dial is FEC-only; congestion is Retransmit-only.
    let mut retx_client = ClientConfig {
        mode: AdtpMode::Retransmit,
        ..Default::default()
    };
    assert!(retx_client.validate().is_ok());
    retx_client.congestion.algo = CcAlgo::Bbr3;
    assert!(retx_client.validate().is_ok());
    retx_client.dial = 15;
    assert!(retx_client.validate().is_err());

    let mut fec_client = ClientConfig {
        mode: AdtpMode::Fec,
        dial: -25,
        ..Default::default()
    };
    assert!(fec_client.validate().is_ok());
    fec_client.congestion.algo = CcAlgo::Copa;
    assert!(fec_client.validate().is_err());

    let mut retx_server = ServerConfig {
        mode: AdtpMode::Retransmit,
        dial: 10,
        ..Default::default()
    };
    assert!(retx_server.validate().is_err());
    retx_server.dial = 0;
    retx_server.congestion.algo = CcAlgo::Bbr3;
    assert!(retx_server.validate().is_ok());

    // The client chooses the mode, so a server may have the options for both.
    let fec_server = ServerConfig {
        mode: AdtpMode::Fec,
        startup_overrides: StartupOverrides {
            retx_stall_rounds: Some(5),
            ..Default::default()
        },
        congestion: CongestionConfig {
            algo: CcAlgo::Bbr3,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(fec_server.validate().is_ok());
}

#[test]
fn perf_profiles_match_spec() {
    let low = AdtpPerf::from_profile(PerfProfile::LowMemory);
    assert_eq!(low.conn_window, 1024 * 1024);
    assert_eq!(low.stream_window, 256 * 1024);
    assert_eq!(low.fec_max_window, 16);

    let bal = AdtpPerf::from_profile(PerfProfile::Balanced);
    assert_eq!(bal.conn_window, 4 * 1024 * 1024);
    assert_eq!(bal.stream_window, 1024 * 1024);
    assert_eq!(bal.fec_max_window, 32);

    let max = AdtpPerf::from_profile(PerfProfile::MaxThroughput);
    assert_eq!(max.conn_window, 16 * 1024 * 1024);
    assert_eq!(max.stream_window, 4 * 1024 * 1024);
    assert_eq!(max.fec_max_window, 64);

    let parsed_max: AdtpPerf =
        serde_json::from_value(serde_json::json!({ "profile": "max-throughput" })).unwrap();
    assert_eq!(parsed_max.conn_window, 16 * 1024 * 1024);
    assert_eq!(parsed_max.stream_window, 4 * 1024 * 1024);
    assert_eq!(parsed_max.fec_max_window, 64);

    let parsed_override: AdtpPerf = serde_json::from_value(serde_json::json!({
        "profile": "max-throughput",
        "stream-window": 8 * 1024 * 1024
    }))
    .unwrap();
    assert_eq!(parsed_override.conn_window, 16 * 1024 * 1024);
    assert_eq!(parsed_override.stream_window, 8 * 1024 * 1024);

    let mut node_perf: AdtpPerf = serde_json::from_value(serde_json::json!({
        "conn-window": 8 * 1024 * 1024
    }))
    .unwrap();
    node_perf.inherit_defaults_from(max);
    assert_eq!(node_perf.conn_window, 8 * 1024 * 1024);
    assert_eq!(node_perf.stream_window, 4 * 1024 * 1024);
    assert_eq!(node_perf.fec_max_window, 64);

    let obj_builtin: EbpfObject = serde_json::from_value(serde_json::json!("built-in")).unwrap();
    assert_eq!(obj_builtin, EbpfObject::BuiltIn);
    let obj_path: EbpfObject = serde_json::from_value(serde_json::json!("./adtp_mimic.o")).unwrap();
    assert_eq!(obj_path, EbpfObject::Path(PathBuf::from("./adtp_mimic.o")));

    let cidr: TunIpCidr = serde_json::from_value(serde_json::json!("100.127.250.1/30")).unwrap();
    assert_eq!(
        (cidr.addr, cidr.prefix_len),
        ("100.127.250.1".parse().unwrap(), 30)
    );
    for (host, peer) in [
        ("100.127.250.1/30", "100.127.250.2"),
        ("100.127.250.2/30", "100.127.250.1"),
        ("fd12::1/126", "fd12::2"),
        ("fd12::3/126", "fd12::2"),
        ("fd12::ffff/64", "fd12::1:0"),
    ] {
        let cidr = TunIpCidr::parse_str(host).unwrap();
        assert_eq!(
            cidr.peer(),
            peer.parse::<std::net::IpAddr>().unwrap(),
            "{host}"
        );
    }
    for wrong in [
        "::/126",
        "fd12::/126",
        "fd12::1/127",
        "::ffff:100.127.250.1/126",
    ] {
        assert!(TunIpCidr::parse_str(wrong).is_err(), "{wrong}");
    }
    assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("0.0.0.0/24")).is_err());
    assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("10.200.0.1")).is_err());
    assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("10.200.0.0/24")).is_err());

    // Legacy backend/backend-opts fields must be rejected, and carrier-scoped options enforced.
    assert!(
        serde_json::from_value::<ClientConfig>(serde_json::json!({ "backend": "udp" })).is_err()
    );
    let mut wrong_scope = ClientConfig {
        carrier: CarrierKind::Udp,
        tun_name: Some("adtp0".into()),
        ..Default::default()
    };
    assert!(wrong_scope.validate().is_err());
    wrong_scope.carrier = CarrierKind::Ftcp;
    assert!(wrong_scope.validate().is_ok());

    let mut fallback = ServerConfig {
        allow_udp_fallback: true,
        ..Default::default()
    };
    for (carrier, modes, ok) in [
        (CarrierKind::Udp, FtcpModes::Auto, false),
        (CarrierKind::Ftcp, FtcpModes::Auto, false),
        (CarrierKind::Ftcp, FtcpMode::Raw.into(), false),
        (CarrierKind::Ftcp, FtcpMode::Driver.into(), true),
        (
            CarrierKind::Ftcp,
            FtcpModes::List(vec![FtcpMode::Driver, FtcpMode::Raw]),
            false,
        ),
    ] {
        (fallback.carrier, fallback.ftcp_mode) = (carrier, modes);
        assert_eq!(fallback.validate().is_ok(), ok, "{fallback:?}");
    }
}

#[test]
fn options_of_a_mode_need_that_mode() {
    use serde_json::json;
    for (options, mode) in [
        (json!({ "tun-name": "adtp0" }), "tun"),
        (json!({ "tun-ip": "100.127.250.1/30" }), "tun"),
        (json!({ "driver-type": "ebpf" }), "driver"),
        (json!({ "driver-iface": "eth0" }), "driver"),
        (json!({ "ebpf-object": "custom.o" }), "driver"),
    ] {
        for (modes, ok) in [
            (json!("auto"), true),
            (json!(mode), true),
            (json!(["raw", mode]), true),
            (json!("raw"), false),
        ] {
            let mut options = options.clone();
            options["ftcp-mode"] = modes;
            let mut config: ClientConfig = serde_json::from_value(options.clone()).unwrap();
            config.carrier = CarrierKind::Ftcp;
            assert_eq!(config.validate().is_ok(), ok, "{options}");
        }
    }

    let mut config: ClientConfig = serde_json::from_value(json!({ "ftcp-mode": "raw" })).unwrap();
    assert!(config.validate().is_err(), "adtp-udp has no ftcp-mode");
    config.carrier = CarrierKind::Ftcp;
    assert!(config.supports_interface_name());
    config.ftcp_mode = FtcpModes::Auto;
    assert!(config.supports_interface_name());
    config.ftcp_mode = FtcpModes::List(vec![FtcpMode::Driver, FtcpMode::Tun]);
    assert!(!config.supports_interface_name());
}

#[test]
fn driver_type_is_default_or_ebpf() {
    let parse = |v| serde_json::from_value::<ClientConfig>(serde_json::json!({ "driver-type": v }));
    for (name, driver_type) in [("default", DriverType::Default), ("ebpf", DriverType::Ebpf)] {
        let mut config = parse(name).unwrap();
        config.carrier = CarrierKind::Ftcp;
        assert_eq!(config.driver_type, driver_type);
        assert!(config.validate().is_ok());
    }
    assert_eq!(ClientConfig::default().driver_type, DriverType::Default);
    assert!(parse("ko").is_err());
}

#[test]
fn obfs_password_belongs_to_adtp_udp_obfs() {
    for (carrier, password, ok) in [
        (CarrierKind::UdpObfs, None, false),
        (CarrierKind::UdpObfs, Some(3), false),
        (CarrierKind::UdpObfs, Some(4), true),
        (CarrierKind::UdpObfs, Some(4096), true),
        (CarrierKind::UdpObfs, Some(4097), false),
        (CarrierKind::Udp, Some(16), false),
        (CarrierKind::Ftcp, Some(16), false),
    ] {
        let obfs_password = password.map(|len| "x".repeat(len));
        let client = ClientConfig {
            carrier,
            obfs_password: obfs_password.clone(),
            ..Default::default()
        };
        let server = ServerConfig {
            carrier,
            obfs_password,
            ..Default::default()
        };
        assert_eq!(client.validate().is_ok(), ok, "{carrier:?} {password:?}");
        assert_eq!(server.validate().is_ok(), ok, "{carrier:?} {password:?}");
    }
}

#[test]
fn client_and_server_forward_bind_options_into_carrier_options() {
    let bind = calibox_transport::net::BindOptions::default()
        .with_interface(Some("eth0"))
        .with_routing_mark(Some(0x1234));
    let client = ClientConfig {
        bind: bind.clone(),
        ..Default::default()
    };
    assert_eq!(client.carrier_options().bind, bind);

    let server = ServerConfig {
        bind: bind.clone(),
        ..Default::default()
    };
    assert_eq!(server.carrier_options().bind, bind);
}

#[test]
fn psk_deserializes_from_hex_base64_and_bytes() {
    let key = [0xABu8; 32];
    let hex_key = "ab".repeat(32);
    let b64_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);

    let c_empty: ClientConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(c_empty.cipher, CipherSuite::None);
    assert_eq!(c_empty.psk, None);

    let c_hex: ClientConfig =
        serde_json::from_value(serde_json::json!({ "psk": hex_key })).unwrap();
    assert_eq!(c_hex.psk, Some(key));

    let c_b64: ClientConfig =
        serde_json::from_value(serde_json::json!({ "psk": b64_key })).unwrap();
    assert_eq!(c_b64.psk, Some(key));

    let c_arr: ClientConfig =
        serde_json::from_value(serde_json::json!({ "psk": key.to_vec() })).unwrap();
    assert_eq!(c_arr.psk, Some(key));

    let s: ServerConfig = serde_json::from_value(serde_json::json!({
        "psks": [hex_key, b64_key, key.to_vec()]
    }))
    .unwrap();
    assert_eq!(s.psks, vec![key, key, key]);
}

#[test]
fn startup_overrides_validation_and_serde() {
    // Default/empty overrides are omitted from JSON and valid even with Copa / ml-startup.
    let default_client = ClientConfig::default();
    let serialized = serde_json::to_value(&default_client).unwrap();
    assert!(serialized.get("startup-overrides").is_none());

    for algo in [CcAlgo::Copa, CcAlgo::Bbr3] {
        let mut c = ClientConfig {
            mode: AdtpMode::Retransmit,
            ..Default::default()
        };
        c.congestion.algo = algo;
        c.congestion.ml_startup = algo == CcAlgo::Bbr3;
        c.validate().unwrap();
    }

    // Round-trip valid kebab-case FEC overrides.
    let fec_json = serde_json::json!({
        "mode": "fec",
        "startup": "normal",
        "startup-overrides": {
            "initial-cwnd-kib": 32,
            "initial-pacing-mib-s": 80
        }
    });
    let fec_cfg: ClientConfig = serde_json::from_value(fec_json).unwrap();
    fec_cfg.validate().unwrap();
    let fec_rt: ClientConfig =
        serde_json::from_value(serde_json::to_value(&fec_cfg).unwrap()).unwrap();
    assert_eq!(fec_rt.startup_overrides, fec_cfg.startup_overrides);

    // Round-trip valid kebab-case Retransmit overrides.
    let retx_json = serde_json::json!({
        "mode": "retransmit",
        "startup": "aggressive",
        "startup-overrides": {
            "ack-growth-percent": 150,
            "warm-cap-kib": 1024,
            "probe-limit-percent": 110,
            "retx-warm-percent": 80,
            "retx-warm-bdp-percent": 90,
            "retx-warm-cap-mb-s": 100,
            "retx-pacing-gain-percent": 250,
            "retx-cwnd-gain-percent": 220,
            "retx-progress-percent": 115,
            "retx-stall-rounds": 4,
            "retx-flight-limit-percent": 150,
            "retx-early-brake": true
        }
    });
    let retx_cfg: ServerConfig = serde_json::from_value(retx_json).unwrap();
    retx_cfg.validate().unwrap();
    assert_eq!(retx_cfg.startup_overrides.retx_early_brake, Some(true));

    // Unknown field rejected.
    assert!(
        serde_json::from_str::<ClientConfig>(r#"{"startup-overrides":{"unknown-knob":1}}"#)
            .is_err()
    );

    // Cross-mode fields rejected.
    for bad in [
        r#"{"mode":"fec","startup-overrides":{"retx-warm-percent":80}}"#,
        r#"{"mode":"fec","startup-overrides":{"retx-early-brake":true}}"#,
        r#"{"mode":"retransmit","congestion":{"ml-startup":true},"startup-overrides":{"initial-cwnd-kib":32}}"#,
        r#"{"mode":"retransmit","congestion":{"algo":"copa"},"startup-overrides":{"initial-cwnd-kib":32}}"#,
        r#"{"mode":"fec","startup-overrides":{"initial-cwnd-kib":5}}"#,
        r#"{"mode":"fec","startup-overrides":{"ack-growth-percent":150}}"#,
        r#"{"mode":"retransmit","startup-overrides":{"retx-progress-percent":100}}"#,
        r#"{"mode":"retransmit","startup-overrides":{"initial-cwnd-kib":64,"warm-cap-kib":32}}"#,
        r#"{"mode":"retransmit","startup":"aggressive","startup-overrides":{"warm-cap-kib":32}}"#,
    ] {
        let cfg: ClientConfig = serde_json::from_str(bad).unwrap();
        assert!(
            cfg.validate().is_err(),
            "expected validation failure for {bad}"
        );
    }
}

#[test]
fn max_rate_defaults_off_and_is_validated_in_both_modes() {
    assert_eq!(ClientConfig::default().max_rate_bps, 0);
    assert_eq!(ServerConfig::default().max_rate_bps, 0);
    for (value, ok) in [
        (0u64, true),
        (12_500_000, true),
        (16_384, true),
        (16_383, false),
        (400_000_001, false),
    ] {
        for mode in ["fec", "retransmit"] {
            let json = serde_json::json!({"max-rate-bps": value, "mode": mode});
            let client: ClientConfig = serde_json::from_value(json.clone()).unwrap();
            let server: ServerConfig = serde_json::from_value(json).unwrap();
            assert_eq!(client.max_rate_bps, value);
            assert_eq!(client.validate().is_ok(), ok, "{value}");
            assert_eq!(server.validate().is_ok(), ok, "{value}");
        }
    }
}

#[test]
fn multi_socket_and_hop_ports_validation() {
    let ports = HopPorts::parse("8443, 20000-20003").unwrap();
    assert_eq!(ports.len(), 5);
    assert!(ports.contains(8443));
    assert!(ports.contains(20002));
    assert!(!ports.contains(20004));
    assert_ne!(ports.pick_different(8443), 8443);
    for bad in ["", "0", "20010-20000", "100-105,105-110", "100,,200", "abc"] {
        assert!(HopPorts::parse(bad).is_err(), "expected error for {bad}");
    }

    // Defaults remain single-socket, hopping disabled.
    assert_eq!(ClientConfig::default().sockets, 1);
    assert_eq!(ClientConfig::default().hop_interval_sec, 0);
    assert!(ClientConfig::default().hop_ports.is_none());
    assert_eq!(ServerConfig::default().max_paths, 8);

    // Valid for both UDP and Fake-TCP carriers.
    for carrier in [CarrierKind::Udp, CarrierKind::UdpObfs, CarrierKind::Ftcp] {
        let cfg = ClientConfig {
            carrier,
            obfs_password: (carrier == CarrierKind::UdpObfs).then(|| "test password".into()),
            sockets: 4,
            hop_interval_sec: 15,
            hop_ports: Some("8443,20000-20010".into()),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok(), "expected ok for {carrier:?}");
    }

    // Invalid bounds & incompatible pinned port / static TUN settings.
    let mut c = ClientConfig::default();
    c.sockets = 0;
    assert!(c.validate().is_err());
    c.sockets = 9;
    assert!(c.validate().is_err());
    c.sockets = 1;
    c.hop_interval_sec = 4;
    assert!(c.validate().is_err());
    c.hop_interval_sec = 3601;
    assert!(c.validate().is_err());
    c.hop_interval_sec = 0;
    c.hop_ports = Some("20000-20010".into());
    assert!(c.validate().is_err());
    c.sockets = 2;
    c.bind_addr = Some("127.0.0.1:45000".parse().unwrap());
    assert!(c.validate().is_err());
    c.bind_addr = Some("127.0.0.1:0".parse().unwrap());
    assert!(c.validate().is_ok());
    c.carrier = CarrierKind::Ftcp;
    c.tun_name = Some("adtp0".into());
    assert!(c.validate().is_err());

    let mut s = ServerConfig::default();
    s.max_paths = 0;
    assert!(s.validate().is_err());
    s.max_paths = 9;
    assert!(s.validate().is_err());
    s.max_paths = 4;
    assert!(s.validate().is_ok());
}

#[test]
fn fast_open_belongs_to_fake_tcp() {
    for (carrier, tfo, ok) in [
        (CarrierKind::Ftcp, serde_json::json!(true), true),
        (CarrierKind::Ftcp, serde_json::json!("auto"), true),
        (CarrierKind::FtcpTls, serde_json::json!(true), true),
        (CarrierKind::Udp, serde_json::json!(true), false),
        (CarrierKind::UdpObfs, serde_json::json!("auto"), false),
    ] {
        let options = serde_json::json!({ "tfo": tfo });
        let mut client: ClientConfig = serde_json::from_value(options.clone()).unwrap();
        let mut server: ServerConfig = serde_json::from_value(options).unwrap();
        (client.carrier, server.carrier) = (carrier, carrier);
        client.obfs_password = (carrier == CarrierKind::UdpObfs).then(|| "x".repeat(16));
        server.obfs_password = client.obfs_password.clone();
        if carrier == CarrierKind::FtcpTls {
            (client.cipher, server.cipher) = (CipherSuite::Auto, CipherSuite::Auto);
            (client.psk, server.psks) = (Some([7; 32]), vec![[7; 32]]);
            client.sni = Some("www.example.com".to_owned());
            server.target = Some("www.example.com:443".to_owned());
        }
        assert_eq!(client.validate().is_ok(), ok, "{carrier:?}");
        assert_eq!(server.validate().is_ok(), ok, "{carrier:?}");
    }
    assert!(!ClientConfig::default().tfo && !ServerConfig::default().tfo);
}

#[test]
fn udp_quic_needs_a_name_a_key_and_encryption() {
    let client = ClientConfig {
        carrier: CarrierKind::UdpQuic,
        psk: Some([7; 32]),
        cipher: CipherSuite::Auto,
        sni: Some("www.example.com".into()),
        sockets: 4,
        ..Default::default()
    };
    client.validate().unwrap();
    for sni in ["", "192.0.2.1", "bad name", "-a.example", "a..example"] {
        let sni = Some(sni.into());
        assert!(
            ClientConfig {
                sni,
                ..client.clone()
            }
            .validate()
            .is_err()
        );
    }
    for broken in [
        ClientConfig {
            sni: None,
            ..client.clone()
        },
        ClientConfig {
            cipher: CipherSuite::None,
            ..client.clone()
        },
        ClientConfig {
            carrier: CarrierKind::Udp,
            ..client.clone()
        },
    ] {
        assert!(broken.validate().is_err());
    }

    let server = ServerConfig {
        carrier: CarrierKind::UdpQuic,
        psks: vec![[7; 32]],
        cipher: CipherSuite::Auto,
        ..Default::default()
    };
    server.validate().unwrap();
    for broken in [
        ServerConfig {
            cipher: CipherSuite::None,
            ..server.clone()
        },
        ServerConfig {
            psks: Vec::new(),
            ..server.clone()
        },
    ] {
        assert!(broken.validate().is_err());
    }
    assert!(
        serde_json::from_value::<ServerConfig>(serde_json::json!({ "sni": "www.example.com" }))
            .is_err()
    );
    assert!(
        serde_json::from_value::<ClientConfig>(serde_json::json!({ "target": "443" })).is_err()
    );
    for (target, valid) in [
        ("8443", true),
        ("www.example.com:443", true),
        ("[2001:db8::1]:443", true),
        ("www.example.com", false),
        ("/run/site.sock", false),
    ] {
        let mut server = ServerConfig {
            target: Some(target.into()),
            ..server.clone()
        };
        assert_eq!(server.validate().is_ok(), valid, "{target}");
        server.carrier = CarrierKind::Udp;
        assert!(server.validate().is_err());
    }
}

#[test]
fn fingerprint_cronet_is_for_full_handshakes_of_udp_quic_clients() {
    let parse = |value: serde_json::Value| serde_json::from_value::<ClientConfig>(value);
    let config = |fingerprint: &str| {
        parse(serde_json::json!({
            "fingerprint": fingerprint,
            "psk": "11".repeat(32),
            "cipher": "auto",
            "sni": "www.example.com",
        }))
        .map(|config| ClientConfig {
            carrier: CarrierKind::UdpQuic,
            ..config
        })
    };
    let default = parse(serde_json::json!({})).unwrap();
    assert_eq!(default.fingerprint, Fingerprint::Basic);
    assert!(config("chrome").is_err());
    assert!(
        serde_json::from_value::<ServerConfig>(serde_json::json!({ "fingerprint": "basic" }))
            .is_err()
    );

    config("basic").unwrap().validate().unwrap();
    let cronet = config("cronet").unwrap();
    let supported = cfg!(any(target_os = "linux", windows));
    assert_eq!(cronet.validate().is_ok(), supported);
    assert_eq!(cronet.carrier_options().fingerprint, Fingerprint::Cronet);
    for broken in [
        ClientConfig {
            send_earlydata: Some(true),
            ..cronet.clone()
        },
        ClientConfig {
            carrier: CarrierKind::FtcpTls,
            ..cronet.clone()
        },
    ] {
        let error = broken.validate().unwrap_err().to_string();
        assert!(error.contains("fingerprint"), "{error}");
    }
}

#[test]
fn fill_holes_is_for_clients_of_adtp_ftcp_tls() {
    let parse = |value: serde_json::Value| serde_json::from_value::<ClientConfig>(value).unwrap();
    assert!(!parse(serde_json::json!({})).fill_holes);
    let config = ClientConfig {
        carrier: CarrierKind::FtcpTls,
        ..parse(serde_json::json!({
            "fill-holes": true,
            "psk": "11".repeat(32),
            "cipher": "auto",
            "sni": "www.example.com",
        }))
    };
    config.validate().unwrap();
    assert!(config.carrier_options().fill_holes);
    let quic = ClientConfig {
        carrier: CarrierKind::UdpQuic,
        ..config
    };
    let error = quic.validate().unwrap_err().to_string();
    assert!(error.contains("fill-holes"), "{error}");
    let server = serde_json::json!({ "fill-holes": true });
    assert!(serde_json::from_value::<ServerConfig>(server).is_err());
}

#[test]
fn zero_rtt_is_off_by_default_only_on_adtp_udp_quic() {
    for (carrier, default) in [
        (CarrierKind::Udp, true),
        (CarrierKind::UdpObfs, true),
        (CarrierKind::UdpQuic, false),
        (CarrierKind::Ftcp, true),
        (CarrierKind::FtcpTls, false),
    ] {
        for (chosen, expected) in [(None, default), (Some(true), true), (Some(false), false)] {
            let client = ClientConfig {
                carrier,
                send_earlydata: chosen,
                ..Default::default()
            };
            assert_eq!(client.zero_rtt(), expected);
        }
    }
}

#[test]
fn ftcp_tls_config_validation() {
    // Removed `look` field must be rejected as an unknown field on both client and server configs.
    assert!(serde_json::from_value::<ClientConfig>(serde_json::json!({ "look": "tls" })).is_err());
    assert!(serde_json::from_value::<ServerConfig>(serde_json::json!({ "look": "tls" })).is_err());
    assert!(
        serde_json::from_value::<CarrierOptions>(serde_json::json!({ "look": "none" })).is_err()
    );

    let client = ClientConfig {
        carrier: CarrierKind::FtcpTls,
        psk: Some([5; 32]),
        cipher: CipherSuite::Auto,
        sni: Some("www.example.com".into()),
        ..Default::default()
    };
    client.validate().unwrap();
    assert!(client.supports_interface_name());
    assert!(
        !ClientConfig {
            ftcp_mode: FtcpModes::List(vec![FtcpMode::Driver, FtcpMode::Tun]),
            ..client.clone()
        }
        .supports_interface_name()
    );

    // All client ftcp-mode values remain valid under adtp-ftcp-tls.
    for mode in [
        FtcpModes::Auto,
        FtcpMode::Raw.into(),
        FtcpMode::Driver.into(),
        FtcpMode::Tun.into(),
    ] {
        ClientConfig {
            ftcp_mode: mode,
            ..client.clone()
        }
        .validate()
        .unwrap();
    }

    for broken_client in [
        ClientConfig {
            sni: None,
            ..client.clone()
        },
        ClientConfig {
            sni: Some("192.0.2.1".into()),
            ..client.clone()
        },
        ClientConfig {
            cipher: CipherSuite::None,
            ..client.clone()
        },
        ClientConfig {
            psk: None,
            ..client.clone()
        },
        ClientConfig {
            carrier: CarrierKind::Udp,
            ..client.clone()
        },
        ClientConfig {
            carrier: CarrierKind::Ftcp,
            ..client.clone()
        },
    ] {
        assert!(broken_client.validate().is_err());
    }

    #[cfg(target_os = "linux")]
    {
        let server = ServerConfig {
            listen_addr: "0.0.0.0:443".parse().unwrap(),
            carrier: CarrierKind::FtcpTls,
            ftcp_mode: FtcpMode::Raw.into(),
            psks: vec![[5; 32]],
            cipher: CipherSuite::Auto,
            target: Some("127.0.0.1:8443".into()),
            ..Default::default()
        };
        server.validate().unwrap();
        ServerConfig {
            ftcp_mode: FtcpModes::Auto,
            ..server.clone()
        }
        .validate()
        .unwrap();

        for broken_server in [
            ServerConfig {
                target: None,
                ..server.clone()
            },
            ServerConfig {
                cipher: CipherSuite::None,
                ..server.clone()
            },
            ServerConfig {
                psks: Vec::new(),
                ..server.clone()
            },
            ServerConfig {
                ftcp_mode: FtcpMode::Driver.into(),
                ..server.clone()
            },
            ServerConfig {
                ftcp_mode: FtcpMode::Tun.into(),
                ..server.clone()
            },
            ServerConfig {
                ftcp_mode: FtcpModes::List(vec![FtcpMode::Raw, FtcpMode::Driver]),
                ..server.clone()
            },
            ServerConfig {
                allow_udp_fallback: true,
                ..server.clone()
            },
            ServerConfig {
                target: Some("443".into()),
                ..server.clone()
            },
            ServerConfig {
                target: Some("127.0.0.1:443".into()),
                ..server.clone()
            },
            ServerConfig {
                target: Some("localhost:443".into()),
                ..server.clone()
            },
            ServerConfig {
                carrier: CarrierKind::Ftcp,
                ..server.clone()
            },
        ] {
            assert!(broken_server.validate().is_err());
        }
    }
}

#[test]
fn http_target_validates_exclusivity_fields_carriers_and_rejects_client_config() {
    let certified = rcgen::generate_simple_self_signed(vec!["own.example.com".to_owned()]).unwrap();
    let lines = |s: String| s.lines().map(str::to_owned).collect::<Vec<_>>();
    let good_http = crate::config::HttpTargetConfig {
        dest: Some("127.0.0.1:8080".into()),
        host: Some("origin.internal".into()),
        cert: Some(lines(certified.cert.pem())),
        key: Some(lines(certified.signing_key.serialize_pem())),
        ..Default::default()
    };

    // Valid on adtp-udp-quic (without target).
    let quic_srv = ServerConfig {
        carrier: CarrierKind::UdpQuic,
        psks: vec![[7; 32]],
        cipher: CipherSuite::ChaCha20Poly1305,
        http_target: Some(good_http.clone()),
        ..Default::default()
    };
    quic_srv.validate().unwrap();

    // Valid on adtp-ftcp-tls on Linux (replaces target).
    #[cfg(target_os = "linux")]
    {
        let ftcp_srv = ServerConfig {
            carrier: CarrierKind::FtcpTls,
            psks: vec![[7; 32]],
            cipher: CipherSuite::Auto,
            http_target: Some(good_http.clone()),
            ..Default::default()
        };
        ftcp_srv.validate().unwrap();

        // Mutual exclusion with `target`.
        assert!(
            ServerConfig {
                target: Some("127.0.0.1:8443".into()),
                ..ftcp_srv
            }
            .validate()
            .is_err()
        );
    }

    // Mutual exclusion on adtp-udp-quic.
    assert!(
        ServerConfig {
            target: Some("127.0.0.1:8443".into()),
            ..quic_srv.clone()
        }
        .validate()
        .is_err()
    );

    // Invalid carriers.
    for bad_carrier in [CarrierKind::Udp, CarrierKind::UdpObfs, CarrierKind::Ftcp] {
        assert!(
            ServerConfig {
                carrier: bad_carrier,
                obfs_password: (bad_carrier == CarrierKind::UdpObfs).then(|| "secret123".into()),
                ..quic_srv.clone()
            }
            .validate()
            .is_err()
        );
    }

    // Missing dest, missing cert, missing key, conflicting cert+cert_file, invalid alpn.
    for bad_http in [
        crate::config::HttpTargetConfig {
            dest: None,
            ..good_http.clone()
        },
        crate::config::HttpTargetConfig {
            cert: None,
            ..good_http.clone()
        },
        crate::config::HttpTargetConfig {
            key: None,
            ..good_http.clone()
        },
        crate::config::HttpTargetConfig {
            cert_file: Some("/tmp/c.crt".into()),
            ..good_http.clone()
        },
        crate::config::HttpTargetConfig {
            alpn: Some(vec!["h3".into()]),
            ..good_http.clone()
        },
    ] {
        assert!(
            ServerConfig {
                http_target: Some(bad_http),
                ..quic_srv.clone()
            }
            .validate()
            .is_err()
        );
    }

    // ClientConfig must reject `http-target`.
    let client_json = serde_json::json!({
        "sni": "own.example.com",
        "psk": "11".repeat(32),
        "cipher": "chacha20-poly1305",
        "http-target": { "dest": "127.0.0.1:8080" },
    });
    assert!(serde_json::from_value::<ClientConfig>(client_json).is_err());
}
