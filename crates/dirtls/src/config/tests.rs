use super::{
    Fallback, Inbound, LimitFallback, Proxy, VerLimit,
    inbound::{InboundRealityConfig, InboundTransport, User},
    outbound::{OutboundRealityConfig, OutboundTransport},
    parsers::client_version,
    tcp_cc::tcp_congestion,
    transport::{Dirtls, RealityExt},
};
use crate::{
    Outbound, OutboundMode, Server, ServerMode,
    http_target::HttpTargetConfig,
    splice::{EchLimit, EchOverflow},
    xudp::XudpReuseMode,
};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use calibox_link::OrAdtp;
use calibox_transport::net::{BbrOverrides, TcpCongestion};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) struct SampleOptions {
    pub outbound_server_name: String,
    pub inbound_server_name: Option<String>,
    pub inbound_server_names: Option<Vec<String>>,
    pub fingerprint: Option<String>,
    pub mldsa65_seed: Option<String>,
    pub mldsa65_verify: Option<String>,
    pub ver_limit: Option<VerLimit>,
    pub client_ver: Option<String>,
    /// ECH payload size in the application's ClientHello.
    pub app_ech: Option<usize>,
    pub ech_overflow: Option<EchOverflow>,
    /// Answers strangers instead of a target; see [`sample_full`].
    pub http_target: Option<HttpTargetConfig>,
}

impl Default for SampleOptions {
    fn default() -> Self {
        Self {
            outbound_server_name: "cover.example".into(),
            inbound_server_name: Some("cover.example".into()),
            inbound_server_names: None,
            fingerprint: None,
            mldsa65_seed: None,
            mldsa65_verify: None,
            ver_limit: None,
            client_ver: None,
            app_ech: None,
            ech_overflow: None,
            http_target: None,
        }
    }
}

/// A matching outbound and inbound for loopback tests.
pub(crate) fn sample(
    port: u16,
    target: &str,
    fingerprint: Option<&str>,
) -> Result<(Outbound, Server)> {
    let (outbound, server, _) = sample_with_fallback(port, target, 0, Vec::new(), fingerprint)?;
    Ok((outbound, server))
}

pub(crate) fn sample_with_fallback(
    port: u16,
    target: &str,
    xver: u8,
    fallbacks: Vec<Fallback>,
    fingerprint: Option<&str>,
) -> Result<(Outbound, Server, [u8; 32])> {
    sample_full(
        port,
        target,
        xver,
        fallbacks,
        SampleOptions {
            fingerprint: fingerprint.map(Into::into),
            inbound_server_name: None,
            inbound_server_names: Some(vec!["cover.example".into(), "panel.example.com".into()]),
            ..Default::default()
        },
    )
}

pub(crate) fn sample_with(
    port: u16,
    target: &str,
    opts: SampleOptions,
) -> Result<(Outbound, Server)> {
    let (outbound, server, _) = sample_full(port, target, 0, Vec::new(), opts)?;
    Ok((outbound, server))
}

fn sample_full(
    port: u16,
    target: &str,
    xver: u8,
    fallbacks: Vec<Fallback>,
    opts: SampleOptions,
) -> Result<(Outbound, Server, [u8; 32])> {
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::Reality(Box::new(OutboundRealityConfig {
            public_key: Some(encode(public)),
            server_name: Some(opts.outbound_server_name),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret.clone()),
                    ech_overflow: opts.ech_overflow,
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            short_id: Some("01".into()),
            mldsa65_verify: opts.mldsa65_verify,
            hybrid: None,
            client_fingerprint: opts.fingerprint,
            client_ver: opts.client_ver,
            tcp_congestion: None,
        }))
        .into(),
        udp: true,
        encryption: None,
        xudp_reuse_mode: XudpReuseMode::Source,
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::Reality(Box::new(InboundRealityConfig {
            private_key: Some(encode(private.to_bytes())),
            server_name: opts.inbound_server_name,
            server_names: opts.inbound_server_names,
            mldsa65_seed: opts.mldsa65_seed,
            ver_limit: opts.ver_limit,
            flow: Some("xtls-rprx-vision".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: opts.http_target,
            },
            // An empty target leaves the cover to `opts.http_target`.
            target: (!target.is_empty()).then(|| target.into()),
            xver,
            fallbacks,
            short_id: Some("01".into()),
            short_ids: None,
            max_time_diff: None,
            tcp_congestion: None,
        }))
        .into(),
        decryption: None,
        udp: true,
    })?;
    Ok((outbound, server, public))
}

pub(crate) fn sample_with_encryption(
    port: u16,
    target: &str,
    encryption: Option<String>,
    decryption: Option<String>,
) -> Result<(Outbound, Server)> {
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::Reality(Box::new(OutboundRealityConfig {
            public_key: Some(encode(public)),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret.clone()),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        udp: true,
        encryption,
        xudp_reuse_mode: XudpReuseMode::default(),
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::Reality(Box::new(InboundRealityConfig {
            private_key: Some(encode(private.to_bytes())),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            target: Some(target.into()),
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        decryption,
        udp: true,
    })?;
    Ok((outbound, server))
}

pub(crate) fn sample_with_xudp(
    port: u16,
    target: &str,
    mode: XudpReuseMode,
    max_sessions: Option<usize>,
) -> Result<(Outbound, Server)> {
    sample_with_xudp_encryption(port, target, mode, max_sessions, None, None)
}

pub(crate) fn sample_with_xudp_encryption(
    port: u16,
    target: &str,
    mode: XudpReuseMode,
    max_sessions: Option<usize>,
    encryption: Option<String>,
    decryption: Option<String>,
) -> Result<(Outbound, Server)> {
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::Reality(Box::new(OutboundRealityConfig {
            public_key: Some(encode(public)),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret.clone()),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        udp: true,
        encryption,
        xudp_reuse_mode: mode,
        xudp_max_sessions: max_sessions,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::Reality(Box::new(InboundRealityConfig {
            private_key: Some(encode(private.to_bytes())),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some(secret),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            target: Some(target.into()),
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        decryption,
        udp: true,
    })?;
    Ok((outbound, server))
}

fn test_keys() -> (String, String, String, String) {
    let priv_key = [7u8; 32];
    let pub_key = PublicKey::from(&StaticSecret::from(priv_key)).to_bytes();
    let mldsa_seed = [9u8; 32];
    let mldsa_pub = calibox_reality::mldsa65_public_key(&mldsa_seed).unwrap();
    (
        URL_SAFE_NO_PAD.encode(priv_key),
        URL_SAFE_NO_PAD.encode(pub_key),
        URL_SAFE_NO_PAD.encode(mldsa_seed),
        URL_SAFE_NO_PAD.encode(mldsa_pub),
    )
}

impl Inbound {
    fn reality_cfg(&mut self) -> &mut InboundRealityConfig {
        match &mut self.transport.kind {
            InboundTransport::Reality(config) => config,
            _ => unreachable!(),
        }
    }
}

impl Proxy {
    fn reality_cfg(&mut self) -> &mut OutboundRealityConfig {
        match &mut self.transport.kind {
            OutboundTransport::Reality(config) => config,
            _ => unreachable!(),
        }
    }
}

fn base_inbound(priv_b64: &str) -> Inbound {
    Inbound {
        users: vec![User {
            uuid: uuid::Uuid::from_bytes([1; 16]).to_string(),
            transconf_override: None,
        }],
        transport: InboundTransport::Reality(Box::new(InboundRealityConfig {
            private_key: Some(priv_b64.into()),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some("shared-secret-value".into()),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            target: Some("127.0.0.1:443".into()),
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        decryption: None,
        udp: true,
    }
}

fn base_proxy(pub_b64: &str) -> Proxy {
    Proxy {
        server: "127.0.0.1".into(),
        port: 443,
        uuid: uuid::Uuid::from_bytes([1; 16]).to_string(),
        transport: OutboundTransport::Reality(Box::new(OutboundRealityConfig {
            public_key: Some(pub_b64.into()),
            server_name: Some("cover.example".into()),
            flow: Some("xtls-rprx-vision-udp443".into()),
            ext: RealityExt {
                dirtls: Dirtls {
                    enable: true,
                    secret: Some("shared-secret-value".into()),
                    ..Default::default()
                },
                vision_seed: None,
                http_target: None,
            },
            short_id: Some("01".into()),
            ..Default::default()
        }))
        .into(),
        udp: true,
        encryption: None,
        xudp_reuse_mode: XudpReuseMode::default(),
        xudp_max_sessions: None,
    }
}

#[test]
fn tcp_congestion_is_local_and_defaults_to_bbr_for_dirtls() {
    use calibox_transport::net::{BbrProfile, CcImpl, Congestion};
    let (private, public, _, _) = test_keys();
    let default_bbr = Some(TcpCongestion::Bbr {
        profile: BbrProfile::Standard,
        overrides: BbrOverrides::default(),
        warm_start: true,
        prefer: CcImpl::Ebpf,
    });
    let algorithm = |congestion: Option<Congestion>| congestion.map(|c| c.algorithm);
    let ServerMode::Reality(server) = Server::new(base_inbound(&private)).unwrap().mode else {
        panic!()
    };
    assert_eq!(algorithm(server.congestion), default_bbr);
    let out = Outbound::new(base_proxy(&public)).unwrap();
    assert_eq!(algorithm(out.options.congestion), default_bbr);

    let parse = |json: &str| -> Result<Option<TcpCongestion>> {
        let cfg: OutboundRealityConfig = serde_json::from_str(json)?;
        Ok(algorithm(tcp_congestion(cfg.tcp_congestion, true)?))
    };
    assert_eq!(
        parse(r#"{"tcp-congestion":{"algorithm":"system"}}"#).unwrap(),
        None
    );
    assert_eq!(
        parse(r#"{"tcp-congestion":{"bbr-profile":"insane"}}"#).unwrap(),
        Some(TcpCongestion::Bbr {
            profile: BbrProfile::Insane,
            overrides: BbrOverrides::default(),
            warm_start: true,
            prefer: CcImpl::Ebpf,
        })
    );
    assert_eq!(
        parse(r#"{"tcp-congestion":{"bbr-profile":"aggressive","warm-start":false,"prefer":"kernel"}}"#)
            .unwrap(),
        Some(TcpCongestion::Bbr {
            profile: BbrProfile::Aggressive,
            overrides: BbrOverrides::default(),
            warm_start: false,
            prefer: CcImpl::Kernel
        })
    );
    assert_eq!(
        parse(r#"{"tcp-congestion":{"algorithm":"brutal","brutal-rate":"100 Mbps","brutal-cwnd-gain":1.5}}"#)
            .unwrap(),
        Some(TcpCongestion::Brutal {
            rate: 12_500_000,
            cwnd_gain: 15,
            prefer: CcImpl::Ebpf
        })
    );
    for bad in [
        r#"{"tcp-congestion":{"algorithm":"system","bbr-overrides":{}}}"#,
        r#"{"tcp-congestion":{"algorithm":"brutal","brutal-rate":"10 Mbps","bbr-overrides":{}}}"#,
        r#"{"tcp-congestion":{"algorithm":"brutal"}}"#,
        r#"{"tcp-congestion":{"algorithm":"brutal","brutal-rate":"100 Kbps"}}"#,
        r#"{"tcp-congestion":{"algorithm":"brutal","brutal-rate":"10 Mbps","brutal-cwnd-gain":9}}"#,
        r#"{"tcp-congestion":{"algorithm":"brutal","brutal-rate":"10 Mbps","bbr-profile":"standard"}}"#,
        r#"{"tcp-congestion":{"brutal-rate":"10 Mbps"}}"#,
        r#"{"tcp-congestion":{"algorithm":"system","warm-start":true}}"#,
        r#"{"tcp-congestion":{"algorithm":"cubic"}}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    // Plain REALITY keeps the system default unless configured.
    assert!(tcp_congestion(None, false).unwrap().is_none());
}

#[test]
fn bbr_overrides_use_cbcc_profile_order_and_preserve_explicit_zeros() {
    let parse = |json: &str| -> Result<BbrOverrides> {
        let cfg = serde_json::from_str(json)?;
        let congestion = tcp_congestion(Some(cfg), true)?.map(|c| c.algorithm);
        let Some(TcpCongestion::Bbr { overrides, .. }) = congestion else {
            anyhow::bail!("expected BBR")
        };
        Ok(overrides)
    };
    assert_eq!(
        parse(r#"{"bbr-overrides":{}}"#).unwrap(),
        BbrOverrides::default()
    );
    let sparse = parse(r#"{"bbr-overrides":{"warm-cwnd-cap":0,"drain-gain":0.9}}"#).unwrap();
    assert_eq!(sparse.mask, (1 << 15) | (1 << 2));
    assert_eq!(sparse.values[2], 230);
    assert_eq!(parse(r#"{"ecn":"auto"}"#).unwrap(), BbrOverrides::default());
    let off = parse(r#"{"ecn":"off","bbr-overrides":{"warm-rounds":1}}"#).unwrap();
    assert_eq!(off.mask, (0b111 << 21) | (1 << 19));
    assert_eq!(off.values[21..], [0; 3]);
    let auto = parse(r#"{"ecn":"auto","bbr-overrides":{"ecn-classic-cut-pct":0}}"#).unwrap();
    assert_eq!((auto.mask, auto.values[23]), (1 << 23, 0));
    for bad in [
        r#"{"ecn":"on"}"#,
        r#"{"ecn":"off","bbr-overrides":{"ecn-factor-pct":10}}"#,
        r#"{"algorithm":"brutal","brutal-rate":"10 Mbps","ecn":"auto"}"#,
        r#"{"algorithm":"system","ecn":"off"}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    let all = parse(
        r#"{"bbr-overrides":{
        "startup-pacing-gain":1,"startup-cwnd-gain":2,"drain-gain":0.5,
        "cwnd-gain":1.25,"probe-up-gain":1.5,"probe-down-gain":0.75,
        "full-bw-thresh":16,"full-bw-cnt":255,"startup-loss-pct":100,
        "min-rtt-win-ms":3600000,"probe-rtt-ms":60000,"extra-acked-gain":0,
        "loss-thresh-pct":3,"cwnd-min-target":65535,"warm-cwnd-cap":4294967295,
        "warm-rx-cwnd-cap":100,"warm-pacing-pct":1000,"warm-bdp-pct":120,
        "warm-rounds":255,"downgrade-pct":55,
        "ecn-factor-pct":33,"ecn-thresh-pct":50,"ecn-classic-cut-pct":15
    }}"#,
    )
    .unwrap();
    assert_eq!(all.mask, 0xff_bfff);
    assert_eq!(
        all.values,
        [
            256,
            512,
            128,
            320,
            384,
            192,
            4096,
            255,
            100,
            3_600_000,
            60_000,
            0,
            3,
            65_535,
            0,
            u32::MAX,
            100,
            1000,
            120,
            255,
            55,
            33,
            50,
            15
        ]
    );
    for bad in [
        r#""warm-default":1"#,
        r#""cwnd-gain":0"#,
        r#""drain-gain":0.0001"#,
        r#""full-bw-thresh":16.01"#,
        r#""extra-acked-gain":-1"#,
        r#""full-bw-cnt":0"#,
        r#""warm-rounds":256"#,
        r#""loss-thresh-pct":101"#,
        r#""warm-pacing-pct":1001"#,
        r#""cwnd-min-target":0"#,
        r#""min-rtt-win-ms":0"#,
        r#""probe-rtt-ms":60001"#,
        r#""warm-cwnd-cap":1.2"#,
        r#""warm-rx-cwnd-cap":4294967296"#,
        r#""warm-cwnd-cap":0,"warm-cwnd-cap":1"#,
        r#""ecn-factor-pct":101"#,
        r#""ecn-thresh-pct":101"#,
        r#""ecn-classic-cut-pct":91"#,
    ] {
        assert!(
            parse(&format!(r#"{{"bbr-overrides":{{{bad}}}}}"#)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn server_names_validation_and_sni_matching() {
    let (priv_b64, _, _, _) = test_keys();

    let mut both = base_inbound(&priv_b64);
    both.reality_cfg().server_names = Some(vec!["alt.example".into()]);
    assert!(Server::new(both).is_err());

    let mut neither = base_inbound(&priv_b64);
    neither.reality_cfg().server_name = None;
    assert!(Server::new(neither).is_err());

    let mut empty_list = base_inbound(&priv_b64);
    empty_list.reality_cfg().server_name = None;
    empty_list.reality_cfg().server_names = Some(vec![]);
    assert!(Server::new(empty_list).is_err());

    for bad in ["127.0.0.1", "127.0.0.1.", ".", "v1.mux.cool", "bad host"] {
        let mut invalid = base_inbound(&priv_b64);
        invalid.reality_cfg().server_name = None;
        invalid.reality_cfg().server_names = Some(vec!["cover.example".into(), bad.into()]);
        assert!(Server::new(invalid).is_err(), "{bad}");
    }

    let mut multi = base_inbound(&priv_b64);
    multi.reality_cfg().server_name = None;
    multi.reality_cfg().server_names = Some(vec!["Cover.Example.".into(), "alt.example".into()]);
    let server = Server::new(multi).unwrap();
    assert_eq!(server.identity().cover, "cover.example");
    assert!(
        server
            .identity()
            .matches_sni(&crate::hello::sni("cover.example"))
    );
    assert!(
        server
            .identity()
            .matches_sni(&crate::hello::sni("COVER.EXAMPLE."))
    );
    assert!(
        server
            .identity()
            .matches_sni(&crate::hello::sni("ALT.EXAMPLE"))
    );
    assert!(
        !server
            .identity()
            .matches_sni(&crate::hello::sni("other.example"))
    );
    assert!(!server.identity().matches_sni(&[]));
    assert!(!server.identity().matches_sni(&[0, 3, 0, 0, 0]));

    let mut dup_sni = Vec::new();
    let mut entries = Vec::new();
    for _ in 0..2 {
        entries.push(0);
        crate::hello::append(&mut entries, b"cover.example");
    }
    crate::hello::append(&mut dup_sni, &entries);
    assert!(!server.identity().matches_sni(&dup_sni));
}

#[test]
fn mldsa65_config_validation() {
    let (priv_b64, pub_b64, seed_b64, verify_b64) = test_keys();

    let mut valid_in = base_inbound(&priv_b64);
    valid_in.reality_cfg().mldsa65_seed = Some(seed_b64.clone());
    let server = Server::new(valid_in).unwrap();
    assert_eq!(server.reality().mldsa65_seed, Some([9u8; 32]));

    let mut same_key = base_inbound(&priv_b64);
    same_key.reality_cfg().mldsa65_seed = Some(priv_b64.clone());
    assert!(Server::new(same_key).is_err());

    for bad_seed in [
        "",
        "short",
        &URL_SAFE_NO_PAD.encode([1u8; 31]),
        &URL_SAFE_NO_PAD.encode([1u8; 33]),
        &base64::engine::general_purpose::URL_SAFE.encode([1u8; 32]),
    ] {
        let mut bad = base_inbound(&priv_b64);
        bad.reality_cfg().mldsa65_seed = Some(bad_seed.into());
        assert!(Server::new(bad).is_err(), "{bad_seed}");
    }

    let mut valid_out = base_proxy(&pub_b64);
    valid_out.reality_cfg().mldsa65_verify = Some(verify_b64);
    let outbound = Outbound::new(valid_out).unwrap();
    assert!(outbound.reality().mldsa65_verify.is_some());

    for bad_verify in [
        "",
        "short",
        &URL_SAFE_NO_PAD.encode([2u8; 1951]),
        &URL_SAFE_NO_PAD.encode([2u8; 1953]),
        &base64::engine::general_purpose::URL_SAFE.encode([2u8; 1952]),
    ] {
        let mut bad = base_proxy(&pub_b64);
        bad.reality_cfg().mldsa65_verify = Some(bad_verify.into());
        assert!(Outbound::new(bad).is_err(), "{bad_verify}");
    }
}

#[test]
fn client_version_config_validation() {
    let (priv_b64, pub_b64, _, _) = test_keys();
    for (raw, expected) in [
        ("0", [0, 0, 0]),
        ("1", [1, 0, 0]),
        ("1.8", [1, 8, 0]),
        ("1.8.0", [1, 8, 0]),
        ("26.3.27", [26, 3, 27]),
        ("255.255.255", [255, 255, 255]),
    ] {
        assert_eq!(client_version(raw).unwrap(), expected);
    }
    for bad in [
        "", "1.", ".1", "1..2", "1.2.3.4", "256.0.0", "+1.0.0", "-1.0.0", "1.8.0 ",
    ] {
        assert!(client_version(bad).is_err(), "{bad}");
    }

    // Omitted `enabled` defaults to true.
    let limit_default: VerLimit = serde_json::from_str(r#"{"min":"1.8","max":"26.3.27"}"#).unwrap();
    assert!(limit_default.enabled);
    let mut ok = base_inbound(&priv_b64);
    ok.reality_cfg().ver_limit = Some(limit_default);
    let server = Server::new(ok).unwrap();
    assert_eq!(server.reality().min_client_version, Some([1, 8, 0]));
    assert_eq!(server.reality().max_client_version, Some([26, 3, 27]));

    // `enable: false` still checks syntax/order, but clears enforced bounds.
    let mut disabled = base_inbound(&priv_b64);
    disabled.reality_cfg().ver_limit =
        Some(serde_json::from_str(r#"{"enable":false,"min":"1.8.0","max":"26.3.27"}"#).unwrap());
    let server = Server::new(disabled).unwrap();
    assert_eq!(server.reality().min_client_version, None);
    assert_eq!(server.reality().max_client_version, None);

    let mut disabled_inverted = base_inbound(&priv_b64);
    disabled_inverted.reality_cfg().ver_limit =
        Some(serde_json::from_str(r#"{"enable":false,"min":"2.0.0","max":"1.9.9"}"#).unwrap());
    assert!(Server::new(disabled_inverted).is_err());

    assert!(serde_json::from_str::<VerLimit>(r#"{"enabled":false}"#).is_err());

    let mut inverted = base_inbound(&priv_b64);
    inverted.reality_cfg().ver_limit = Some(VerLimit {
        enabled: true,
        min: Some("2.0.0".into()),
        max: Some("1.9.9".into()),
    });
    assert!(Server::new(inverted).is_err());

    // Legacy fields must be rejected.
    let uuid = uuid::Uuid::from_bytes([1; 16]).to_string();
    for legacy in [
        serde_json::json!({"users": [{"uuid": uuid}], "private-key": priv_b64, "transport": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "short-id": "01", "transport": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "short-ids": ["01"], "transport": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "min-client-ver": "1.8.0", "transport": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "max-client-ver": "26.3.27", "transport": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "security": {"type": "reality"}}),
        serde_json::json!({"users": [{"uuid": uuid}], "transport": {"type": "tls"}, "tls": {"certs": []}}),
    ] {
        assert!(serde_json::from_value::<Inbound>(legacy).is_err());
    }
    for legacy in [
        serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "public-key": pub_b64, "transport": {"type": "reality"}}),
        serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "short-id": "01", "transport": {"type": "reality"}}),
        serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "security": {"type": "tls"}}),
        serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "transport": {"type": "tls"}, "tls": {"disable-cert-verify": true}}),
    ] {
        assert!(serde_json::from_value::<Proxy>(legacy).is_err());
    }
}

#[test]
fn inbound_rejects_empty_users() {
    let (priv_b64, _, _, _) = test_keys();
    let mut empty = base_inbound(&priv_b64);
    empty.users.clear();
    assert!(Server::new(empty).is_err());
}

#[test]
fn user_transconf_override_validation() {
    let (priv_b64, pub_b64, _, _) = test_keys();
    let uuid = uuid::Uuid::from_bytes([1; 16]).to_string();
    let valid: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{
            "uuid": uuid,
            "transconf-override": {
                "flow": "xtls-rprx-vision",
                "ext": { "vision-seed": { "packets": 1 } }
            }
        }],
        "transport": {
            "type": "reality",
            "config": {
                "flow": "xtls-rprx-vision",
                "private-key": priv_b64,
                "server-name": "cover.example",
                "ext": { "dirtls": { "enable": true, "secret": "shared-secret-value" } },
                "target": "127.0.0.1:443",
                "short-id": "01"
            }
        }
    }))
    .unwrap();
    assert!(Server::new(valid).is_ok());

    let valid_out: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "reality",
            "config": {
                "flow": "xtls-rprx-vision",
                "public-key": pub_b64,
                "server-name": "cover.example",
                "ext": { "dirtls": { "enable": true, "secret": "shared-secret-value" } },
                "short-id": "01"
            }
        }
    }))
    .unwrap();
    assert!(Outbound::new(valid_out).is_ok());

    for legacy in [
        serde_json::json!({
            "users": [{
                "uuid": uuid,
                "security": {
                    "type": "reality",
                    "config": { "ext": { "vision-seed": { "packets": 1 } } }
                }
            }],
            "transport": { "type": "reality" }
        }),
        serde_json::json!({
            "users": [{
                "uuid": uuid,
                "security-override": { "ext": { "vision-seed": { "packets": 1 } } }
            }],
            "transport": { "type": "reality" }
        }),
        serde_json::json!({
            "users": [{ "uuid": uuid, "flow": "xtls-rprx-vision" }],
            "transport": { "type": "reality" }
        }),
        serde_json::json!({
            "users": [{ "uuid": uuid }],
            "flow": "xtls-rprx-vision",
            "transport": { "type": "reality" }
        }),
        serde_json::json!({
            "users": [{ "uuid": uuid }],
            "transport": {
                "type": "reality",
                "config": {
                    "limit-fallback-upload": { "rate": "1 MiB" }
                }
            }
        }),
    ] {
        assert!(serde_json::from_value::<Inbound>(legacy).is_err());
    }

    assert!(
        serde_json::from_value::<Proxy>(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "transport": { "type": "reality" }
        }))
        .is_err()
    );

    for std_type in ["tls", "ws", "wss", "tcp"] {
        let std_with_override: Inbound = serde_json::from_value(serde_json::json!({
            "users": [{
                "uuid": uuid,
                "transconf-override": { "ext": { "vision-seed": { "packets": 1 } } }
            }],
            "transport": { "type": std_type }
        }))
        .unwrap();
        assert!(Server::new(std_with_override).is_err());
    }
}

#[test]
fn fallback_rate_limit_parses_units_and_rejects_legacy_or_invalid() {
    let parsed: LimitFallback = serde_json::from_value(serde_json::json!({
        "after": "64 KiB",
        "rate": "1 MiB/s",
        "burst-rate": "16 Mbps"
    }))
    .unwrap();
    assert_eq!(parsed.after, 65_536);
    assert_eq!(parsed.rate, 1_048_576);
    assert_eq!(parsed.burst_rate, 2_000_000);

    let mixed_units: LimitFallback = serde_json::from_value(serde_json::json!({
        "after": "64kib",
        "rate": "2 mb",
        "burst-rate": 4_194_304
    }))
    .unwrap();
    assert_eq!(mixed_units.after, 65_536);
    assert_eq!(mixed_units.rate, 2_000_000);
    assert_eq!(mixed_units.burst_rate, 4_194_304);

    let fractional: LimitFallback = serde_json::from_value(serde_json::json!({
        "after": "1.5 MiB",
        "rate": "8mbps",
        "burst-rate": "512 kibps"
    }))
    .unwrap();
    assert_eq!(fractional.after, 1_572_864);
    assert_eq!(fractional.rate, 1_000_000);
    assert_eq!(fractional.burst_rate, 65_536);

    let zeroed: LimitFallback = serde_json::from_value(serde_json::json!({
        "after": "0",
        "rate": "0 Mbps",
        "burst-rate": "0 B/s"
    }))
    .unwrap();
    assert_eq!(zeroed.after, 0);
    assert_eq!(zeroed.rate, 0);
    assert_eq!(zeroed.burst_rate, 0);

    for invalid in [
        serde_json::json!({ "after-bytes": 65536 }),
        serde_json::json!({ "bytes-per-sec": 1024 }),
        serde_json::json!({ "burst-bytes-per-sec": 2048 }),
        serde_json::json!({ "after": "10 Mbps" }),
        serde_json::json!({ "after": "1 MiB/s" }),
        serde_json::json!({ "after": "-1 KiB" }),
        serde_json::json!({ "rate": "-8 Mbps" }),
        serde_json::json!({ "rate": "4 bps" }),
        serde_json::json!({ "rate": "10 foobytes" }),
        serde_json::json!({ "after": "" }),
        serde_json::json!({ "rate": "20000000 TiB/s" }),
    ] {
        assert!(
            serde_json::from_value::<LimitFallback>(invalid.clone()).is_err(),
            "expected rejection for {invalid}"
        );
    }
}

#[test]
fn outbound_reality_allows_omitted_secret_and_rejects_short() {
    let (_, pub_b64, _, _) = test_keys();

    let mut without_splice = base_proxy(&pub_b64);
    without_splice.reality_cfg().ext = RealityExt::default();
    let outbound = Outbound::new(without_splice).unwrap();
    assert_eq!(outbound.reality().server_name, "cover.example");

    let mut short_splice = base_proxy(&pub_b64);
    short_splice.reality_cfg().ext.dirtls.secret = Some("short".into());
    assert!(Outbound::new(short_splice).is_err());
}

fn reality_client(config: serde_json::Value) -> Result<Outbound> {
    let mut all = serde_json::json!({
        "public-key": test_keys().1, "server-name": "cover.example", "short-id": "01"
    });
    all.as_object_mut()
        .unwrap()
        .extend(config.as_object().unwrap().clone());
    Outbound::new(serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid::Uuid::from_bytes([7; 16]).to_string(),
        "transport": { "type": "reality", "config": all }
    }))?)
}

fn reality_server(config: serde_json::Value, user: serde_json::Value) -> Result<Server> {
    let mut all = serde_json::json!({
        "private-key": test_keys().0,
        "server-names": ["cover.example", "alt.example"],
        "target": "127.0.0.1:8443",
        "short-ids": ["01", ""]
    });
    all.as_object_mut()
        .unwrap()
        .extend(config.as_object().unwrap().clone());
    Server::new(serde_json::from_value(serde_json::json!({
        "users": [{
            "uuid": uuid::Uuid::from_bytes([7; 16]).to_string(),
            "transconf-override": user
        }],
        "transport": { "type": "reality", "config": all }
    }))?)
}

#[test]
fn reality_flow_and_ext() {
    use serde_json::json;
    let secret = "0123456789abcdef0123456789abcdef";

    for (flow, vision, udp443) in [
        (json!(null), false, true),
        (json!(""), false, true),
        (json!("xtls-rprx-vision"), true, false),
        (json!("xtls-rprx-vision-udp443"), true, true),
    ] {
        let outbound = reality_client(json!({ "flow": flow })).unwrap();
        assert_eq!(outbound.reality().server_name, "cover.example");
        assert_eq!(outbound.udp443, udp443);
        let OutboundMode::Reality(reality) = &outbound.mode else {
            unreachable!()
        };
        assert_eq!(reality.vision, vision);
        assert!(reality.identity.is_none());
    }
    let vision = "xtls-rprx-vision";
    let dirtls =
        json!({ "flow": vision, "ext": { "dirtls": { "enable": true, "secret": secret } } });
    assert!(reality_client(dirtls.clone()).is_ok());
    let identity = |config| match reality_client(config).unwrap().mode {
        OutboundMode::Reality(reality) => reality.identity,
        _ => unreachable!(),
    };
    assert!(identity(dirtls.clone()).is_some());
    for off in [
        json!({ "flow": vision, "ext": { "dirtls": { "secret": secret } } }),
        json!({ "ext": { "dirtls": { "enable": false, "secret": secret } } }),
    ] {
        assert!(identity(off.clone()).is_none());
        assert!(
            matches!(reality_server(off, json!({})).unwrap().mode, ServerMode::Reality(r) if r.identity.is_none())
        );
    }
    let with = |options: serde_json::Value| {
        let mut config = dirtls.clone();
        let all = config["ext"]["dirtls"].as_object_mut().unwrap();
        all.extend(options.as_object().unwrap().clone());
        config
    };
    for (options, max, overflow) in [
        (json!({}), 240, EchOverflow::RealityChrome),
        (json!({ "max-ech": 144 }), 144, EchOverflow::RealityChrome),
        (
            json!({ "ech-overflow": "reality-chrome" }),
            240,
            EchOverflow::RealityChrome,
        ),
        (
            json!({ "ech-overflow": "side-channel" }),
            240,
            EchOverflow::SideChannel,
        ),
        (
            json!({ "max-ech": 400, "ech-overflow": "ignore" }),
            400,
            EchOverflow::Ignore,
        ),
    ] {
        let OutboundMode::Reality(reality) = reality_client(with(options.clone())).unwrap().mode
        else {
            unreachable!()
        };
        assert_eq!(reality.ech, EchLimit { max, overflow }, "{options}");
        assert_eq!(reality.side.is_some(), overflow == EchOverflow::SideChannel);
        let server = reality_server(with(options.clone()), json!({}));
        assert_eq!(server.is_ok(), options == json!({}), "{options}");
    }
    for options in [
        json!({ "max-ech": 143 }),
        json!({ "max-ech": 16001 }),
        json!({ "ech-overflow": "drop" }),
    ] {
        assert!(reality_client(with(options.clone())).is_err(), "{options}");
    }
    for bad in [
        json!({ "flow": "xtls-rprx-direct" }),
        json!({ "flow": vision, "ext": { "dirtls": { "enable": true } } }),
        json!({ "ext": { "dirtls": { "enable": true, "secret": secret } } }),
        json!({ "ext": { "vision-seed": { "packets": 1 } } }),
        json!({ "flow": vision, "dirtls": { "enable": true, "secret": secret } }),
        json!({ "flow": vision, "vision-seed": { "packets": 1 } }),
        json!({ "flow": vision, "ext": { "other": 1 } }),
    ] {
        assert!(reality_client(bad.clone()).is_err(), "{bad}");
    }

    let seed = |server: Server| server.users.into_values().next().unwrap().seed;
    let server = reality_server(json!({}), json!({})).unwrap();
    assert_eq!(server.reality().dest, "cover.example");
    assert!(seed(server).is_none());
    for (config, user, vision) in [
        (json!({ "flow": vision }), json!({}), true),
        (json!({ "flow": vision }), json!({ "flow": "" }), false),
        (json!({}), json!({ "flow": vision }), true),
        (
            json!({}),
            json!({ "flow": vision, "ext": { "vision-seed": { "packets": 1 } } }),
            true,
        ),
        (dirtls, json!({}), true),
    ] {
        let server = reality_server(config, user).unwrap();
        assert_eq!(seed(server).is_some(), vision);
    }
    for (config, user) in [
        (json!({ "flow": "xtls-rprx-vision-udp443" }), json!({})),
        (
            json!({ "ext": { "dirtls": { "enable": true, "secret": secret } } }),
            json!({}),
        ),
        (
            json!({}),
            json!({ "ext": { "vision-seed": { "packets": 1 } } }),
        ),
        (
            json!({ "flow": vision, "dirtls": { "enable": true, "secret": secret } }),
            json!({}),
        ),
        (
            json!({ "flow": vision }),
            json!({ "vision-seed": { "packets": 1 } }),
        ),
        (
            json!({ "flow": vision }),
            json!({ "ext": { "dirtls": { "enable": true, "secret": secret } } }),
        ),
    ] {
        assert!(
            reality_server(config.clone(), user.clone()).is_err(),
            "{config} {user}"
        );
    }

    for kind in ["reality-vision", "dirtls-reality-vision"] {
        let old = json!({
            "server": "127.0.0.1", "port": 443, "uuid": "u", "transport": { "type": kind }
        });
        assert!(serde_json::from_value::<Proxy>(old).is_err());
    }
}

#[test]
fn adtp_perf_inherit_rejects_inverted_windows_on_inbound_and_outbound() {
    use calibox_adtp::{AdtpPerf, PerfProfile};

    let uuid = uuid::Uuid::from_bytes([0x42; 16]).to_string();
    let psk = "11".repeat(32);

    // Case 1: global max-throughput (stream_window=4 MiB) + small node conn-window (2 MiB)
    let global_max = AdtpPerf::from_profile(PerfProfile::MaxThroughput);
    let inb_small_conn: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk],
                "perf": { "conn-window": 2 * 1024 * 1024 }
            }
        }
    }))
    .unwrap();
    assert!(
        Server::new_with_perf(inb_small_conn, Some(global_max)).is_err(),
        "inbound must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
    );

    for server in ["127.0.0.1", "adtp.example.test"] {
        let out_small_conn: Proxy = serde_json::from_value(serde_json::json!({
            "server": server,
            "port": 443,
            "uuid": uuid,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "psk": psk,
                    "perf": { "conn-window": 2 * 1024 * 1024 }
                }
            }
        }))
        .unwrap();
        assert!(
            Outbound::new_with_perf(out_small_conn, Some(global_max)).is_err(),
            "outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
        );
    }

    // Case 2: global low-memory (conn_window=1 MiB) + large node stream-window (2 MiB)
    let global_low = AdtpPerf::from_profile(PerfProfile::LowMemory);
    let inb_large_stream: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk],
                "perf": { "stream-window": 2 * 1024 * 1024 }
            }
        }
    }))
    .unwrap();
    assert!(
        Server::new_with_perf(inb_large_stream, Some(global_low)).is_err(),
        "inbound must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
    );

    for server in ["127.0.0.1", "adtp.example.test"] {
        let out_large_stream: Proxy = serde_json::from_value(serde_json::json!({
            "server": server,
            "port": 443,
            "uuid": uuid,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "psk": psk,
                    "perf": { "stream-window": 2 * 1024 * 1024 }
                }
            }
        }))
        .unwrap();
        assert!(
            Outbound::new_with_perf(out_large_stream, Some(global_low)).is_err(),
            "outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
        );
    }
}

#[test]
fn tfo_belongs_to_the_transport() {
    let uuid = uuid::Uuid::from_bytes([1; 16]).to_string();
    let proxy = |transport: serde_json::Value| {
        serde_json::from_value::<Proxy>(serde_json::json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid, "transport": transport
        }))
    };
    let inbound = |transport: serde_json::Value| {
        serde_json::from_value::<Inbound>(serde_json::json!({
            "users": [{ "uuid": uuid }], "transport": transport
        }))
    };
    for kind in ["reality", "reality", "tls", "ws", "wss", "xhttp", "tcp"] {
        let transport = serde_json::json!({ "type": kind, "config": { "tfo": true } });
        assert!(
            proxy(transport.clone()).unwrap().transport.tfo.enabled(),
            "{kind}"
        );
        assert!(
            inbound(transport).unwrap().transport.tfo.enabled(),
            "{kind}"
        );
        assert!(
            !proxy(serde_json::json!({ "type": kind }))
                .unwrap()
                .transport
                .tfo
                .enabled()
        );
    }
    // The Fake-TCP carriers have their own, which does not depend on the kernel.
    let raw = serde_json::json!({ "type": "adtp-ftcp", "config": { "tfo": true } });
    let raw = proxy(raw).unwrap().transport;
    assert!(!raw.tfo.enabled());
    assert!(matches!(
        raw.kind,
        OutboundTransport::Link(OrAdtp::Adtp(config)) if config.tfo
    ));
    let ws = serde_json::json!({ "type": "ws", "config": { "path": "/a", "tfo": false } });
    assert!(!proxy(ws).unwrap().transport.tfo.enabled());
    for bad in [
        serde_json::json!({ "type": "tcp", "config": { "tfo": "yes" } }),
        serde_json::json!({ "type": "tcp", "tfo": true }),
        serde_json::json!({ "type": "wss", "config": { "tls": { "tfo": true } } }),
    ] {
        assert!(proxy(bad.clone()).is_err(), "{bad}");
        assert!(inbound(bad.clone()).is_err(), "{bad}");
    }
    assert!(
        serde_json::from_value::<Proxy>(serde_json::json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid, "tfo": true
        }))
        .is_err()
    );
}

#[tokio::test]
async fn tfo_warns_once_and_falls_back_to_plain_tcp_when_unsupported() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    struct WarnCounter(Arc<AtomicUsize>);
    impl tracing::Subscriber for WarnCounter {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    let count = Arc::new(AtomicUsize::new(0));
    let subscriber = WarnCounter(count.clone());
    tracing::subscriber::with_default(subscriber, || {
        let warned = AtomicBool::new(false);
        assert!(!super::inbound::resolve_tfo_for_platform(
            false, false, &warned
        ));
        assert_eq!(count.load(Ordering::SeqCst), 0);

        assert!(!super::inbound::resolve_tfo_for_platform(
            true, false, &warned
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // Subsequent inbound/outbound nodes must not emit duplicate warnings.
        assert!(!super::inbound::resolve_tfo_for_platform(
            true, false, &warned
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);

        let supported_warned = AtomicBool::new(false);
        assert!(super::inbound::resolve_tfo_for_platform(
            true,
            true,
            &supported_warned
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    });

    let uuid = uuid::Uuid::from_bytes([2; 16]).to_string();
    let inbound_cfg: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": { "type": "tcp", "config": { "tfo": true } }
    }))
    .unwrap();
    let proxy_cfg: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": { "type": "tcp", "config": { "tfo": true } }
    }))
    .unwrap();

    let server = crate::Server::new(inbound_cfg).unwrap();
    let outbound = crate::Outbound::new(proxy_cfg).unwrap();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        assert!(!server.tfo);
        assert!(!outbound.options.tfo.enabled());
        let _listener = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        assert!(server.tfo);
        assert!(outbound.options.tfo.enabled());
    }
}

#[test]
fn http_target_parses_and_is_only_for_servers() {
    let (priv_b64, pub_b64, _, _) = test_keys();
    let uuid = uuid::Uuid::from_bytes([1; 16]).to_string();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["cover.example".to_owned()]).unwrap();
    let lines = |pem: String| pem.lines().map(str::to_owned).collect::<Vec<_>>();
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "reality",
            "config": {
                "private-key": priv_b64,
                "server-name": "cover.example",
                "ext": { "http-target": {
                    "dest": "127.0.0.1:8080",
                    "host": "site.example",
                    "cert": lines(cert.pem()),
                    "key": lines(key_pair.serialize_pem()),
                    "alpn": ["http/1.1"]
                } },
                "short-id": "01"
            }
        }
    }))
    .unwrap();
    match Server::new(inbound) {
        Ok(Server {
            mode: ServerMode::Reality(r),
            ..
        }) => assert!(matches!(r.cover, crate::Cover::Http(_))),
        Ok(_) => panic!("expected a REALITY server"),
        Err(error) => panic!("{error:#}"),
    }

    let outbound: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "reality",
            "config": {
                "public-key": pub_b64,
                "server-name": "cover.example",
                "ext": { "http-target": { "dest": "127.0.0.1:8080" } },
                "short-id": "01"
            }
        }
    }))
    .unwrap();
    let error = Outbound::new(outbound).err().unwrap().to_string();
    assert!(error.contains("option of the server"), "{error}");
}
