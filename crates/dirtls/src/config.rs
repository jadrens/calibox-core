use crate::{
    Guards, Outbound, OutboundMode, RealityOutbound, RealityServer, Server, ServerMode,
    StandardOutbound, StandardServer, TargetTemplateCache,
    encryption::{ClientInstance, ServerInstance},
    fallback::{FallbackRule, RateLimit, TargetAddr},
    splice::{Identity, key},
    tls,
    vision::Seed,
    ws,
    xudp::{DEFAULT_MULTI_SESSION_MAX, Pool as XudpPool, XudpReuseMode},
};
use anyhow::{Context, Result, ensure};
use calibox_reality::{RealityClientConfig, RealityServerConfig, fingerprint::Fingerprint};
use calibox_transport::net::{BbrOverrides, TcpCongestion};
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use x25519_dalek::{PublicKey, StaticSecret};

pub type Id = [u8; 16];
pub fn user_id(input: &str) -> Result<Id> {
    uuid::Uuid::parse_str(input)
        .map(|id| id.into_bytes())
        .map_err(|_| anyhow::anyhow!("invalid VLESS identity"))
}

fn short_id(value: &str) -> Result<[u8; 8]> {
    ensure!(
        value.len() <= 16
            && value.len().is_multiple_of(2)
            && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid REALITY short ID"
    );
    let mut id = [0; 8];
    for (i, b) in id.iter_mut().take(value.len() / 2).enumerate() {
        *b = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(id)
}

fn client_version(input: &str) -> Result<[u8; 3]> {
    ensure!(!input.is_empty(), "invalid client version");
    let mut version = [0u8; 3];
    for (count, part) in input.split('.').enumerate() {
        ensure!(
            count < 3 && !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            "invalid client version"
        );
        version[count] = part.parse::<u8>().context("invalid client version")?;
    }
    Ok(version)
}

fn mldsa65_verify(input: &str) -> Result<Arc<[u8; calibox_reality::MLDSA65_PUBLIC_KEY_LEN]>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let bytes = URL_SAFE_NO_PAD
        .decode(input)
        .context("invalid mldsa65-verify")?;
    let key: [u8; calibox_reality::MLDSA65_PUBLIC_KEY_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid mldsa65-verify length"))?;
    calibox_reality::validate_mldsa65_verify(&key)?;
    Ok(Arc::new(key))
}

fn mldsa65_seed(
    input: &str,
    private_key: &[u8; 32],
) -> Result<[u8; calibox_reality::MLDSA65_SEED_LEN]> {
    let seed = key(input).context("invalid mldsa65-seed")?;
    ensure!(
        seed != *private_key,
        "mldsa65-seed must differ from private-key"
    );
    calibox_reality::mldsa65_public_key(&seed)?;
    Ok(seed)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VerLimit {
    #[serde(default = "enabled", rename = "enable")]
    pub enabled: bool,
    pub min: Option<String>,
    pub max: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyConfig {}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct OutboundRealityConfig {
    tcp_congestion: Option<TcpCongestionConfig>,
    public_key: Option<String>,
    server_name: Option<String>,
    splice_secret: Option<String>,
    short_id: Option<String>,
    /// Base64URL-encoded 1952-byte ML-DSA-65 public key for server certificate verification.
    mldsa65_verify: Option<String>,
    /// Offer X25519MLKEM768 ahead of X25519 in the REALITY ClientHello.
    #[serde(rename = "enable-x25519mlkem768")]
    hybrid: Option<bool>,
    /// Browser whose ClientHello the REALITY connection imitates: only `chrome`
    /// is supported, and omitting it defaults to `chrome`.
    client_fingerprint: Option<String>,
    /// Client version advertised in encrypted REALITY SessionId metadata (1-3 decimal parts, 0-255).
    client_ver: Option<String>,
    flow: Option<String>,
    vision_seed: Option<Seed>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct OutboundWssConfig {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    max_early_data: Option<usize>,
    #[serde(default)]
    early_data_header_name: Option<String>,
    #[serde(default)]
    tls: tls::ClientTls,
}

impl OutboundWssConfig {
    fn ws_config(&self) -> ws::WsConfig {
        ws::WsConfig {
            path: self.path.clone(),
            headers: self.headers.clone(),
            max_early_data: self.max_early_data,
            early_data_header_name: self.early_data_header_name.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum OutboundTransport {
    #[serde(rename = "dirtls-reality-vision")]
    DirtlsRealityVision {
        #[serde(default)]
        config: Box<OutboundRealityConfig>,
    },
    #[serde(rename = "reality-vision")]
    RealityVision {
        #[serde(default)]
        config: Box<OutboundRealityConfig>,
    },
    Tls {
        #[serde(default)]
        config: Box<tls::ClientTls>,
    },
    Ws {
        #[serde(default)]
        config: ws::WsConfig,
    },
    Wss {
        #[serde(default)]
        config: Box<OutboundWssConfig>,
    },
    Xhttp {
        #[serde(default)]
        config: Box<crate::xhttp::XhttpConfig<tls::ClientTls>>,
    },
    Tcp {
        #[serde(default)]
        config: EmptyConfig,
    },
    AdtpUdp {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpFtcpMimic {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpFtcpTun {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
}

fn xhttp_alpn() -> Vec<String> {
    vec!["h2".to_owned(), "http/1.1".to_owned()]
}

fn xhttp_target(
    server: &str,
    port: u16,
    settings: crate::xhttp::Settings,
    client_tls: Option<tls::ClientTls>,
) -> Result<crate::xhttp::ClientTarget> {
    let http = crate::xhttp::HttpVersion::decide(
        client_tls.is_some(),
        client_tls.as_ref().and_then(|t| t.alpn.as_deref()),
    )?;
    let mut tls_server_name = None;
    let tls = match client_tls {
        Some(mut client_tls) => {
            client_tls.alpn.get_or_insert_with(xhttp_alpn);
            let connector = tls::build_connector(&client_tls, server)?;
            tls_server_name = Some(connector.server_name().into_owned());
            let wrap: crate::xhttp::TlsWrap = Arc::new(move |stream| {
                let connector = connector.clone();
                Box::pin(async move {
                    let stream = connector.connect(stream).await?;
                    http.check_alpn(stream.get_ref().1.alpn_protocol())?;
                    Ok(Box::new(stream) as calibox_transport::Stream)
                })
            });
            Some(wrap)
        }
        None => None,
    };
    Ok(crate::xhttp::ClientTarget {
        server: server.to_owned(),
        port,
        settings,
        tls,
        tls_server_name,
        http,
    })
}

impl Default for OutboundTransport {
    fn default() -> Self {
        Self::Tcp {
            config: EmptyConfig {},
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct InboundRealityConfig {
    tcp_congestion: Option<TcpCongestionConfig>,
    private_key: Option<String>,
    server_name: Option<String>,
    server_names: Option<Vec<String>>,
    mldsa65_seed: Option<String>,
    ver_limit: Option<VerLimit>,
    splice_secret: Option<String>,
    target: Option<String>,
    #[serde(default)]
    xver: u8,
    #[serde(default)]
    fallbacks: Vec<Fallback>,
    short_id: Option<String>,
    short_ids: Option<Vec<String>>,
    max_time_diff: Option<u64>,
    flow: Option<String>,
    vision_seed: Option<Seed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct InboundWssConfig {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    max_early_data: Option<usize>,
    #[serde(default)]
    early_data_header_name: Option<String>,
    tls: tls::ServerTls,
}

impl InboundWssConfig {
    fn ws_config(&self) -> ws::WsConfig {
        ws::WsConfig {
            path: self.path.clone(),
            headers: self.headers.clone(),
            max_early_data: self.max_early_data,
            early_data_header_name: self.early_data_header_name.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum InboundTransport {
    #[serde(rename = "dirtls-reality-vision")]
    DirtlsRealityVision {
        #[serde(default)]
        config: Box<InboundRealityConfig>,
    },
    #[serde(rename = "reality-vision")]
    RealityVision {
        #[serde(default)]
        config: Box<InboundRealityConfig>,
    },
    Tls {
        #[serde(default)]
        config: Option<Box<tls::ServerTls>>,
    },
    Ws {
        #[serde(default)]
        config: ws::WsConfig,
    },
    Wss {
        #[serde(default)]
        config: Option<Box<InboundWssConfig>>,
    },
    Xhttp {
        #[serde(default)]
        config: Box<crate::xhttp::XhttpConfig<tls::ServerTls>>,
    },
    Tcp {
        #[serde(default)]
        config: EmptyConfig,
    },
    AdtpUdp {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpFtcpMimic {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpFtcpTun {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
}

impl Default for InboundTransport {
    fn default() -> Self {
        Self::Tcp {
            config: EmptyConfig {},
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct UserTransconfOverride {
    flow: Option<String>,
    vision_seed: Option<Seed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct User {
    uuid: String,
    transconf_override: Option<UserTransconfOverride>,
}
fn enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Proxy {
    server: String,
    port: u16,
    #[serde(default, rename = "enable-tfo")]
    tfo: bool,
    uuid: String,
    #[serde(default)]
    transport: OutboundTransport,
    #[serde(default = "enabled", rename = "enable-udp")]
    udp: bool,
    encryption: Option<String>,
    /// XUDP tunnel reuse strategy: `source` (default) or `multi-session`.
    #[serde(default)]
    xudp_reuse_mode: XudpReuseMode,
    /// Fixed maximum concurrent sessions per underlying VLESS Mux connection
    /// when `xudp-reuse-mode: multi-session` is enabled (1..=65535, default 16).
    xudp_max_sessions: Option<usize>,
}

impl Outbound {
    pub fn new(c: Proxy) -> Result<Self> {
        Self::new_with_perf(c, None)
    }

    pub fn new_with_perf(c: Proxy, adtp_perf: Option<calibox_adtp::AdtpPerf>) -> Result<Self> {
        ensure!(
            !c.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "tfo requires Linux or Android"
        );
        ensure!(
            !c.server.is_empty() && c.port > 0,
            "invalid dirtls endpoint"
        );
        let encryption = ClientInstance::parse(c.encryption.as_deref().unwrap_or("none"))?;
        let id = user_id(&c.uuid)?;
        let max_sessions = match (c.xudp_reuse_mode, c.xudp_max_sessions) {
            (XudpReuseMode::Source, Some(_)) => {
                anyhow::bail!("xudp-max-sessions requires xudp-reuse-mode: multi-session")
            }
            (XudpReuseMode::Source, None) => DEFAULT_MULTI_SESSION_MAX,
            (XudpReuseMode::MultiSession, None) => DEFAULT_MULTI_SESSION_MAX,
            (XudpReuseMode::MultiSession, Some(n)) => {
                ensure!(
                    (1..=u16::MAX as usize).contains(&n),
                    "xudp-max-sessions must be between 1 and 65535"
                );
                n
            }
        };

        let with_splice = matches!(c.transport, OutboundTransport::DirtlsRealityVision { .. });
        let (udp443, mode) = match c.transport {
            OutboundTransport::DirtlsRealityVision { config: sec }
            | OutboundTransport::RealityVision { config: sec } => {
                let label = if with_splice {
                    "dirtls-reality-vision"
                } else {
                    "reality-vision"
                };
                if !with_splice {
                    ensure!(
                        sec.splice_secret.is_none(),
                        "reality-vision does not accept splice-secret; use dirtls-reality-vision"
                    );
                }
                let udp443 = match sec.flow.as_deref() {
                    Some("xtls-rprx-vision") => false,
                    None | Some("xtls-rprx-vision-udp443") => true,
                    _ => anyhow::bail!("invalid VLESS flow"),
                };
                let public_key_raw = sec
                    .public_key
                    .as_deref()
                    .with_context(|| format!("{label} requires transport.config.public-key"))?;
                let server_name = sec
                    .server_name
                    .with_context(|| format!("{label} requires transport.config.server-name"))?;
                let cover = crate::splice::normalize_cover(&server_name)?;
                let public_key = key(public_key_raw)?;
                let public = PublicKey::from(public_key);
                ensure!(
                    StaticSecret::from([1; 32])
                        .diffie_hellman(&public)
                        .was_contributory(),
                    "invalid public key"
                );
                let mldsa65_verify = sec
                    .mldsa65_verify
                    .as_deref()
                    .map(mldsa65_verify)
                    .transpose()?;
                let identity = if with_splice {
                    sec.splice_secret
                        .map(|secret| Identity::new(cover.clone(), secret, c.uuid))
                        .transpose()?
                        .map(Arc::new)
                } else {
                    None
                };
                let client_version = match sec.client_ver.as_deref() {
                    Some(raw) => client_version(raw)?,
                    None => calibox_reality::DEFAULT_CLIENT_VERSION,
                };
                let reality = RealityClientConfig {
                    public_key,
                    short_id: short_id(sec.short_id.as_deref().unwrap_or(""))?,
                    server_name: cover,
                    cipher_suites: vec![],
                    mldsa65_verify,
                    client_version,
                };
                let mode = OutboundMode::Reality(Box::new(RealityOutbound {
                    tcp_cc: tcp_congestion(sec.tcp_congestion, with_splice)?,
                    cc_scope: rand::random(),
                    public,
                    identity,
                    reality,
                    seed: sec
                        .vision_seed
                        .unwrap_or_else(Seed::standard)
                        .checked()?,
                    hybrid: sec.hybrid.unwrap_or(true),
                    fingerprint: match sec.client_fingerprint.as_deref() {
                        Some(name) => Fingerprint::parse(name)?,
                        None => Fingerprint::default(),
                    },
                    guards: Arc::new(Guards::default()),
                }));
                (udp443, mode)
            }
            OutboundTransport::Tls { config } => {
                let tls = Some(tls::build_connector(&config, &c.server)?);
                (
                    true,
                    OutboundMode::Standard(Box::new(StandardOutbound {
                        tls,
                        ws: None,
                        adtp: None,
                        xhttp: None,
                    })),
                )
            }
            OutboundTransport::Ws { config } => {
                let ws = Some(config.validate(false)?);
                (
                    true,
                    OutboundMode::Standard(Box::new(StandardOutbound {
                        tls: None,
                        ws,
                        adtp: None,
                        xhttp: None,
                    })),
                )
            }
            OutboundTransport::Wss { config } => {
                let ws = Some(config.ws_config().validate(false)?);
                let tls = Some(tls::build_connector(&config.tls, &c.server)?);
                (
                    true,
                    OutboundMode::Standard(Box::new(StandardOutbound {
                        tls,
                        ws,
                        adtp: None,
                        xhttp: None,
                    })),
                )
            }
            OutboundTransport::Xhttp { config } => {
                let v = config.validate()?;
                let up = xhttp_target(&c.server, c.port, v.settings, v.tls)?;
                let down = v
                    .download
                    .map(|(server, port, settings, tls)| xhttp_target(&server, port, settings, tls))
                    .transpose()?;
                (
                    true,
                    OutboundMode::Standard(Box::new(StandardOutbound {
                        tls: None,
                        ws: None,
                        adtp: None,
                        xhttp: Some(Arc::new(crate::xhttp::Client::new(up, down))),
                    })),
                )
            }
            OutboundTransport::Tcp { config: EmptyConfig {} } => (
                true,
                OutboundMode::Standard(Box::new(StandardOutbound {
                    tls: None,
                    ws: None,
                    adtp: None,
                    xhttp: None,
                })),
            ),
            transport @ (OutboundTransport::AdtpUdp { .. }
            | OutboundTransport::AdtpFtcpMimic { .. }
            | OutboundTransport::AdtpFtcpTun { .. }) => {
                let (carrier, mut config) = match transport {
                    OutboundTransport::AdtpUdp { config } => {
                        (calibox_adtp::CarrierKind::Udp, config)
                    }
                    OutboundTransport::AdtpFtcpMimic { config } => {
                        (calibox_adtp::CarrierKind::FtcpMimic, config)
                    }
                    OutboundTransport::AdtpFtcpTun { config } => {
                        (calibox_adtp::CarrierKind::FtcpTun, config)
                    }
                    _ => unreachable!(),
                };
                config.carrier = carrier;
                if let Some(perf) = adtp_perf {
                    config.perf.inherit_defaults_from(perf);
                }
                let default_addr = calibox_adtp::ClientConfig::default().server_addr;
                let adtp_out = if config.server_addr != default_addr {
                    let raw_cfg = (*config).clone();
                    let pool = Arc::new(calibox_adtp::ClientPool::new(*config)?);
                    crate::VlessAdtpOutbound::Static { pool, cfg: raw_cfg }
                } else if let Ok(ip) = c.server.parse::<std::net::IpAddr>() {
                    config.server_addr = std::net::SocketAddr::new(ip, c.port);
                    let raw_cfg = (*config).clone();
                    let pool = Arc::new(calibox_adtp::ClientPool::new(*config)?);
                    crate::VlessAdtpOutbound::Static { pool, cfg: raw_cfg }
                } else {
                    config.validate()?;
                    crate::VlessAdtpOutbound::Dynamic {
                        base_cfg: *config,
                        cached: Arc::new(tokio::sync::Mutex::new(None)),
                    }
                };
                (
                    true,
                    OutboundMode::Standard(Box::new(StandardOutbound {
                        tls: None,
                        ws: None,
                        adtp: Some(adtp_out),
                        xhttp: None,
                    })),
                )
            }
        };

        Ok(Self {
            server: c.server,
            resolver: None,
            dialer: None,
            bind: calibox_transport::net::BindOptions::default(),
            port: c.port,
            id,
            udp: c.udp,
            tfo: c.tfo,
            udp443,
            encryption,
            tunnels: Arc::new(XudpPool::new(c.xudp_reuse_mode, max_sessions)),
            mode,
        })
    }
}

/// `transport.config.tcp-congestion`: congestion control for this TCP leg only.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct TcpCongestionConfig {
    #[serde(default)]
    algorithm: CcAlgorithm,
    #[serde(default)]
    prefer: CcPrefer,
    bbr_profile: Option<CcProfile>,
    bbr_overrides: Option<CcOverrides>,
    warm_start: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_byte_rate")]
    brutal_rate: Option<u64>,
    brutal_cwnd_gain: Option<f64>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcAlgorithm {
    #[default]
    Bbr,
    Brutal,
    System,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcPrefer {
    #[default]
    Ebpf,
    Kernel,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcProfile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
    Insane,
}

#[derive(Clone)]
struct CcOverrides(BbrOverrides);

impl<'de> Deserialize<'de> for CcOverrides {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OverridesVisitor;
        impl<'de> serde::de::Visitor<'de> for OverridesVisitor {
            type Value = CcOverrides;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of eBPF BBR profile overrides")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                enum Kind {
                    Gain,
                    OptionalGain,
                    Integer(std::ops::RangeInclusive<u32>),
                }
                use Kind::*;
                let mut out = BbrOverrides::default();
                while let Some(key) = map.next_key::<String>()? {
                    // Word indices in tools/tcp-cc/cbcc.h. Word 14 is controlled by warm-start.
                    let (i, kind) = match key.as_str() {
                        "startup-pacing-gain" => (0, Gain),
                        "startup-cwnd-gain" => (1, Gain),
                        "drain-gain" => (2, Gain),
                        "cwnd-gain" => (3, Gain),
                        "probe-up-gain" => (4, Gain),
                        "probe-down-gain" => (5, Gain),
                        "full-bw-thresh" => (6, Gain),
                        "full-bw-cnt" => (7, Integer(1..=255)),
                        "startup-loss-pct" => (8, Integer(0..=100)),
                        "min-rtt-win-ms" => (9, Integer(1..=3_600_000)),
                        "probe-rtt-ms" => (10, Integer(0..=60_000)),
                        "extra-acked-gain" => (11, OptionalGain),
                        "loss-thresh-pct" => (12, Integer(0..=100)),
                        "cwnd-min-target" => (13, Integer(1..=65_535)),
                        "warm-cwnd-cap" => (15, Integer(0..=u32::MAX)),
                        "warm-rx-cwnd-cap" => (16, Integer(0..=u32::MAX)),
                        "warm-pacing-pct" => (17, Integer(0..=1000)),
                        "warm-bdp-pct" => (18, Integer(0..=1000)),
                        "warm-rounds" => (19, Integer(0..=255)),
                        "downgrade-pct" => (20, Integer(0..=100)),
                        _ => {
                            return Err(M::Error::custom(format!(
                                "unknown bbr-overrides key {key}"
                            )));
                        }
                    };
                    if out.mask & (1 << i) != 0 {
                        return Err(M::Error::custom(format!(
                            "duplicate bbr-overrides key {key}"
                        )));
                    }
                    out.values[i] = match kind {
                        Gain | OptionalGain => {
                            let gain = map.next_value::<f64>()?;
                            let scaled = (gain * 256.0).round();
                            if !(0.0..=16.0).contains(&gain)
                                || (scaled == 0.0 && matches!(kind, Gain))
                            {
                                return Err(M::Error::custom(format!(
                                    "invalid bbr-overrides.{key} gain"
                                )));
                            }
                            scaled as u32
                        }
                        Integer(range) => {
                            let value = map.next_value::<u32>()?;
                            if !range.contains(&value) {
                                return Err(M::Error::custom(format!(
                                    "bbr-overrides.{key} must be in {range:?}"
                                )));
                            }
                            value
                        }
                    };
                    out.mask |= 1 << i;
                }
                Ok(CcOverrides(out))
            }
        }
        deserializer.deserialize_map(OverridesVisitor)
    }
}

/// DirTLS defaults to BBR (eBPF first, warm start on). Plain reality-vision
/// keeps the system default unless configured.
fn tcp_congestion(
    cfg: Option<TcpCongestionConfig>,
    with_splice: bool,
) -> Result<Option<TcpCongestion>> {
    use calibox_transport::net::{BRUTAL_GAIN_RANGE, BRUTAL_RATE_RANGE, BbrProfile, CcImpl};
    let Some(cfg) = cfg.or_else(|| with_splice.then(TcpCongestionConfig::default)) else {
        return Ok(None);
    };
    let prefer = match cfg.prefer {
        CcPrefer::Ebpf => CcImpl::Ebpf,
        CcPrefer::Kernel => CcImpl::Kernel,
    };
    match cfg.algorithm {
        CcAlgorithm::System => {
            ensure!(
                cfg.bbr_profile.is_none()
                    && cfg.bbr_overrides.is_none()
                    && cfg.warm_start.is_none()
                    && cfg.brutal_rate.is_none()
                    && cfg.brutal_cwnd_gain.is_none(),
                "tcp-congestion: algorithm system takes no other options"
            );
            Ok(None)
        }
        CcAlgorithm::Bbr => {
            ensure!(
                cfg.brutal_rate.is_none() && cfg.brutal_cwnd_gain.is_none(),
                "tcp-congestion: brutal-rate and brutal-cwnd-gain need algorithm brutal"
            );
            Ok(Some(TcpCongestion::Bbr {
                profile: match cfg.bbr_profile.unwrap_or_default() {
                    CcProfile::Standard => BbrProfile::Standard,
                    CcProfile::Conservative => BbrProfile::Conservative,
                    CcProfile::Aggressive => BbrProfile::Aggressive,
                    CcProfile::Insane => BbrProfile::Insane,
                },
                overrides: cfg.bbr_overrides.map(|o| o.0).unwrap_or_default(),
                warm_start: cfg.warm_start.unwrap_or(true),
                prefer,
            }))
        }
        CcAlgorithm::Brutal => {
            ensure!(
                cfg.bbr_profile.is_none()
                    && cfg.bbr_overrides.is_none()
                    && cfg.warm_start.is_none(),
                "tcp-congestion: bbr-profile, bbr-overrides and warm-start need algorithm bbr"
            );
            let rate = cfg
                .brutal_rate
                .context("tcp-congestion: algorithm brutal requires brutal-rate")?;
            ensure!(
                BRUTAL_RATE_RANGE.contains(&rate),
                "tcp-congestion: brutal-rate must be between 500 Kbps and 1 Tbps"
            );
            let gain = cfg.brutal_cwnd_gain.unwrap_or(2.0);
            let tenths = (gain * 10.0).round();
            ensure!(
                gain.is_finite() && BRUTAL_GAIN_RANGE.contains(&(tenths as u32)) && tenths >= 0.0,
                "tcp-congestion: brutal-cwnd-gain must be between 0.5 and 8.0"
            );
            Ok(Some(TcpCongestion::Brutal {
                rate,
                cwnd_gain: tenths as u32,
                prefer,
            }))
        }
    }
}

fn deserialize_opt_byte_rate<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_byte_rate(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Fallback {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    pub dest: String,
    #[serde(default)]
    pub xver: u8,
    #[serde(default)]
    pub rxcap: Option<LimitFallback>,
    #[serde(default)]
    pub txcap: Option<LimitFallback>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(u64),
    Str(String),
}

fn split_num_unit(input: &str) -> Result<(&str, String)> {
    let text = input.trim();
    ensure!(!text.is_empty(), "empty byte size or rate value");
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let num_str = &text[..split];
    ensure!(
        !num_str.is_empty() && num_str.bytes().any(|b| b.is_ascii_digit()),
        "invalid numeric value in '{input}'"
    );
    let unit = text[split..].trim().to_ascii_lowercase();
    Ok((num_str, unit))
}

fn byte_unit_scale(unit: &str) -> Option<u128> {
    match unit {
        "" | "b" | "byte" | "bytes" => Some(1),
        "kb" => Some(1_000),
        "mb" => Some(1_000_000),
        "gb" => Some(1_000_000_000),
        "tb" => Some(1_000_000_000_000),
        "k" | "kib" => Some(1024),
        "m" | "mib" => Some(1024 * 1024),
        "g" | "gib" => Some(1024 * 1024 * 1024),
        "t" | "tib" => Some(1024_u128.pow(4)),
        _ => None,
    }
}

fn bit_rate_unit_scale(unit: &str) -> Option<u128> {
    match unit {
        "bps" => Some(1),
        "kbps" => Some(1_000),
        "mbps" => Some(1_000_000),
        "gbps" => Some(1_000_000_000),
        "tbps" => Some(1_000_000_000_000),
        "kibps" => Some(1024),
        "mibps" => Some(1024 * 1024),
        "gibps" => Some(1024 * 1024 * 1024),
        "tibps" => Some(1024_u128.pow(4)),
        _ => None,
    }
}

fn scale_to_bytes(num_str: &str, scale: u128, bits_to_bytes: bool) -> Result<u64> {
    if !num_str.contains('.') {
        let n: u128 = num_str.parse().context("invalid integer value")?;
        let scaled = n.checked_mul(scale).context("value overflows u64")?;
        let bytes = if bits_to_bytes {
            ensure!(n == 0 || scaled >= 8, "non-zero rate must be at least 1 B/s");
            scaled / 8
        } else {
            scaled
        };
        return u64::try_from(bytes).context("value overflows u64");
    }
    let value: f64 = num_str.parse().context("invalid decimal value")?;
    ensure!(
        value.is_finite() && value >= 0.0,
        "invalid non-finite or negative value"
    );
    let mut bytes = value * (scale as f64);
    if bits_to_bytes {
        bytes /= 8.0;
    }
    ensure!(bytes.is_finite(), "value overflows u64");
    ensure!(
        value == 0.0 || bytes >= 1.0,
        "non-zero value must be at least 1 byte"
    );
    ensure!(bytes < 18446744073709551616.0_f64, "value overflows u64");
    Ok(bytes as u64)
}

fn parse_byte_size(input: &str) -> Result<u64> {
    let (num_str, unit) = split_num_unit(input)?;
    let scale = byte_unit_scale(&unit)
        .ok_or_else(|| anyhow::anyhow!("unsupported byte size unit '{unit}'"))?;
    scale_to_bytes(num_str, scale, false)
}

fn parse_byte_rate(input: &str) -> Result<u64> {
    let (num_str, unit) = split_num_unit(input)?;
    if let Some(scale) = bit_rate_unit_scale(&unit) {
        return scale_to_bytes(num_str, scale, true);
    }
    let byte_unit = unit
        .strip_suffix("/sec")
        .or_else(|| unit.strip_suffix("/s"))
        .map(str::trim_end)
        .unwrap_or(&unit);
    let scale = byte_unit_scale(byte_unit)
        .ok_or_else(|| anyhow::anyhow!("unsupported byte rate unit '{unit}'"))?;
    scale_to_bytes(num_str, scale, false)
}

fn deserialize_byte_size<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => parse_byte_size(&s).map_err(D::Error::custom),
    }
}

fn deserialize_byte_rate<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => parse_byte_rate(&s).map_err(D::Error::custom),
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LimitFallback {
    #[serde(default, deserialize_with = "deserialize_byte_size")]
    pub after: u64,
    #[serde(default, deserialize_with = "deserialize_byte_rate")]
    pub rate: u64,
    #[serde(default, deserialize_with = "deserialize_byte_rate")]
    pub burst_rate: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Inbound {
    #[serde(default, rename = "enable-tfo")]
    tfo: bool,
    users: Vec<User>,
    #[serde(default)]
    transport: InboundTransport,
    decryption: Option<String>,
    #[serde(default = "enabled", rename = "enable-udp")]
    udp: bool,
}
impl Server {
    pub fn new(c: Inbound) -> Result<Self> {
        Self::new_with_perf(c, None)
    }

    pub fn new_with_perf(c: Inbound, adtp_perf: Option<calibox_adtp::AdtpPerf>) -> Result<Self> {
        ensure!(
            !c.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "tfo requires Linux or Android"
        );
        let decryption = ServerInstance::parse(c.decryption.as_deref().unwrap_or("none"))?;
        ensure!(!c.users.is_empty(), "expected nonempty users");

        let with_splice = matches!(c.transport, InboundTransport::DirtlsRealityVision { .. });
        match c.transport {
            InboundTransport::DirtlsRealityVision { config: sec }
            | InboundTransport::RealityVision { config: sec } => {
                let label = if with_splice {
                    "dirtls-reality-vision"
                } else {
                    "reality-vision"
                };
                ensure!(
                    sec.flow.as_deref().is_none_or(|f| f == "xtls-rprx-vision"),
                    "invalid inbound flow"
                );
                ensure!(
                    sec.xver <= 2,
                    "invalid PROXY protocol xver (expected 0, 1, or 2)"
                );
                let target = TargetAddr::parse(
                    sec.target
                        .as_deref()
                        .with_context(|| format!("{label} requires transport.config.target"))?,
                )?;
                let private_key_raw = sec
                    .private_key
                    .as_deref()
                    .with_context(|| format!("{label} requires transport.config.private-key"))?;
                let splice_secret = if with_splice {
                    Some(
                        sec.splice_secret
                            .context("dirtls-reality-vision requires transport.config.splice-secret")?,
                    )
                } else {
                    ensure!(
                        sec.splice_secret.is_none(),
                        "reality-vision does not accept splice-secret; use dirtls-reality-vision"
                    );
                    None
                };
                let server_names = match (sec.server_name, sec.server_names) {
                    (Some(name), None) => vec![name],
                    (None, Some(names)) if !names.is_empty() => names,
                    _ => anyhow::bail!("expected server-name or nonempty server-names"),
                };
                let (min_client_version, max_client_version) = if let Some(limit) = sec.ver_limit {
                    let min = limit.min.as_deref().map(client_version).transpose()?;
                    let max = limit.max.as_deref().map(client_version).transpose()?;
                    if let (Some(lo), Some(hi)) = (min, max) {
                        ensure!(lo <= hi, "ver-limit.min exceeds ver-limit.max");
                    }
                    if limit.enabled {
                        (min, max)
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                let mut fallbacks = Vec::with_capacity(sec.fallbacks.len());
                for fb in sec.fallbacks {
                    ensure!(
                        fb.xver <= 2,
                        "invalid fallback PROXY protocol xver (expected 0, 1, or 2)"
                    );
                    let name = fb
                        .name
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let alpn = fb
                        .alpn
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let path = match fb.path {
                        Some(p) if !p.is_empty() => {
                            ensure!(p.starts_with('/'), "fallback path must start with '/'");
                            Some(p)
                        }
                        _ => None,
                    };
                    let to_rate = |l: LimitFallback| {
                        RateLimit {
                            after_bytes: l.after,
                            bytes_per_sec: l.rate,
                            burst_bytes_per_sec: l.burst_rate,
                        }
                        .effective()
                    };
                    fallbacks.push(FallbackRule {
                        name,
                        alpn,
                        path,
                        dest: TargetAddr::parse(&fb.dest)?,
                        xver: fb.xver,
                        rxcap: fb.rxcap.and_then(to_rate),
                        txcap: fb.txcap.and_then(to_rate),
                    });
                }
                let ids = match (sec.short_id, sec.short_ids) {
                    (None, Some(ids)) if !ids.is_empty() => ids,
                    (one, None) => vec![one.unwrap_or_default()],
                    _ => anyhow::bail!("invalid REALITY short IDs"),
                };
                let short_ids: Vec<[u8; 8]> =
                    ids.iter().map(|s| short_id(s)).collect::<Result<_>>()?;
                let private_key = key(private_key_raw)?;
                let mldsa65_seed = sec
                    .mldsa65_seed
                    .as_deref()
                    .map(|seed| mldsa65_seed(seed, &private_key))
                    .transpose()?;
                let accounts = c.users;
                let default_seed = sec
                    .vision_seed
                    .unwrap_or_else(Seed::standard)
                    .checked()?;
                let mut users = HashMap::new();
                let mut tags = HashMap::new();
                let mut identity = None;
                for (index, user) in accounts.into_iter().enumerate() {
                    ensure!(
                        user.transconf_override
                            .as_ref()
                            .and_then(|s| s.flow.as_deref())
                            .is_none_or(|f| f == "xtls-rprx-vision"),
                        "invalid user flow"
                    );
                    let seed = match user.transconf_override.and_then(|s| s.vision_seed) {
                        Some(seed) => seed.checked()?,
                        None => default_seed.clone(),
                    };
                    ensure!(
                        users.insert(user_id(&user.uuid)?, (index, seed)).is_none(),
                        "duplicate VLESS identity"
                    );
                    if let Some(secret) = &splice_secret {
                        let account = Identity::with_covers(
                            server_names.clone(),
                            secret.clone(),
                            user.uuid,
                        )?;
                        ensure!(
                            tags.insert(account.user, index).is_none(),
                            "ambiguous dirtls user tag"
                        );
                        identity.get_or_insert(account);
                    }
                }
                let covers = crate::splice::normalize_covers(server_names)?;
                // `dest` is the primary cover; a handshake overrides it with the matched name.
                let reality = RealityServerConfig {
                    private_key,
                    short_ids,
                    dest: covers[0].clone(),
                    max_time_diff: match sec.max_time_diff {
                        Some(0) => None,
                        Some(ms) => Some(ms),
                        None => Some(60_000),
                    },
                    min_client_version,
                    max_client_version,
                    cipher_suites: vec![],
                    mldsa65_seed,
                };
                Ok(Self {
                    users,
                    decryption,
                    udp: c.udp,
                    tfo: c.tfo,
                    mode: ServerMode::Reality(Box::new(RealityServer {
                        tcp_cc: tcp_congestion(sec.tcp_congestion, with_splice)?,
                        cc_scope: rand::random(),
                        covers,
                        identity,
                        private: StaticSecret::from(private_key),
                        tags,
                        reality,
                        target,
                        xver: sec.xver,
                        fallbacks,
                        recent: Mutex::default(),
                        target_templates: TargetTemplateCache::default(),
                    })),
                })
            }
            standard => {
                let mut users = HashMap::new();
                for (index, user) in c.users.into_iter().enumerate() {
                    ensure!(
                        user.transconf_override.is_none(),
                        "user transconf-override is only supported with reality-vision or dirtls-reality-vision"
                    );
                    ensure!(
                        users
                            .insert(user_id(&user.uuid)?, (index, Seed::standard()))
                            .is_none(),
                        "duplicate VLESS identity"
                    );
                }

                let mut xhttp = None;
                let (tls, ws, adtp) = match standard {
                    InboundTransport::Xhttp { config } => {
                        let v = config.validate()?;
                        ensure!(
                            v.download.is_none(),
                            "xhttp download-settings is only supported on outbounds"
                        );
                        let tls = match v.tls {
                            Some(mut server_tls) => {
                                ensure!(
                                    server_tls.alpn.as_deref() != Some(&["h3".to_owned()]),
                                    "xhttp over HTTP/3 is not supported yet"
                                );
                                server_tls.alpn.get_or_insert_with(xhttp_alpn);
                                Some(tls::build_acceptor(&server_tls)?)
                            }
                            None => None,
                        };
                        xhttp = Some(crate::xhttp::Server::new(v.settings));
                        (tls, None, None)
                    }
                    InboundTransport::Tls { config } => {
                        let server_tls = config
                            .context("transport.type: tls requires transport.config")?;
                        (Some(tls::build_acceptor(&server_tls)?), None, None)
                    }
                    InboundTransport::Ws { config } => (None, Some(config.validate(true)?), None),
                    InboundTransport::Wss { config } => {
                        let wss = config
                            .context("transport.type: wss requires transport.config")?;
                        let ws = Some(wss.ws_config().validate(true)?);
                        let tls = Some(tls::build_acceptor(&wss.tls)?);
                        (tls, ws, None)
                    }
                    InboundTransport::Tcp { config: EmptyConfig {} } => (None, None, None),
                    transport @ (InboundTransport::AdtpUdp { .. }
                    | InboundTransport::AdtpFtcpMimic { .. }
                    | InboundTransport::AdtpFtcpTun { .. }) => {
                        let (carrier, mut config) = match transport {
                            InboundTransport::AdtpUdp { config } => {
                                (calibox_adtp::CarrierKind::Udp, config)
                            }
                            InboundTransport::AdtpFtcpMimic { config } => {
                                (calibox_adtp::CarrierKind::FtcpMimic, config)
                            }
                            InboundTransport::AdtpFtcpTun { config } => {
                                (calibox_adtp::CarrierKind::FtcpTun, config)
                            }
                            _ => unreachable!(),
                        };
                        config.carrier = carrier;
                        if let Some(perf) = adtp_perf {
                            config.perf.inherit_defaults_from(perf);
                        }
                        config.validate()?;
                        (None, None, Some(*config))
                    }
                    InboundTransport::DirtlsRealityVision { .. }
                    | InboundTransport::RealityVision { .. } => unreachable!(),
                };
                Ok(Self {
                    users,
                    decryption,
                    udp: c.udp,
                    tfo: c.tfo,
                    mode: ServerMode::Standard(Box::new(StandardServer {
                        tls,
                        ws,
                        adtp,
                        xhttp,
                    })),
                })
            }
        }
    }
}

#[cfg(test)]
pub(crate) struct SampleOptions {
    pub outbound_server_name: String,
    pub inbound_server_name: Option<String>,
    pub inbound_server_names: Option<Vec<String>>,
    pub fingerprint: Option<String>,
    pub mldsa65_seed: Option<String>,
    pub mldsa65_verify: Option<String>,
    pub ver_limit: Option<VerLimit>,
    pub client_ver: Option<String>,
}

#[cfg(test)]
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
        }
    }
}

/// A matching outbound and inbound for loopback tests.
#[cfg(test)]
pub(crate) fn sample(
    port: u16,
    target: &str,
    fingerprint: Option<&str>,
) -> Result<(Outbound, Server)> {
    let (outbound, server, _) = sample_with_fallback(port, target, 0, Vec::new(), fingerprint)?;
    Ok((outbound, server))
}

#[cfg(test)]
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

#[cfg(test)]
pub(crate) fn sample_with(
    port: u16,
    target: &str,
    opts: SampleOptions,
) -> Result<(Outbound, Server)> {
    let (outbound, server, _) = sample_full(port, target, 0, Vec::new(), opts)?;
    Ok((outbound, server))
}

#[cfg(test)]
fn sample_full(
    port: u16,
    target: &str,
    xver: u8,
    fallbacks: Vec<Fallback>,
    opts: SampleOptions,
) -> Result<(Outbound, Server, [u8; 32])> {
    use base64::Engine;
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::DirtlsRealityVision {
            config: Box::new(OutboundRealityConfig {
                public_key: Some(encode(public)),
                server_name: Some(opts.outbound_server_name),
                splice_secret: Some(secret.clone()),
                short_id: Some("01".into()),
                mldsa65_verify: opts.mldsa65_verify,
                hybrid: None,
                client_fingerprint: opts.fingerprint,
                client_ver: opts.client_ver,
                flow: None,
                vision_seed: None,
                tcp_congestion: None,
            }),
        },
        udp: true,
        tfo: false,
        encryption: None,
        xudp_reuse_mode: XudpReuseMode::Source,
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::DirtlsRealityVision {
            config: Box::new(InboundRealityConfig {
                private_key: Some(encode(private.to_bytes())),
                server_name: opts.inbound_server_name,
                server_names: opts.inbound_server_names,
                mldsa65_seed: opts.mldsa65_seed,
                ver_limit: opts.ver_limit,
                splice_secret: Some(secret),
                target: Some(target.into()),
                xver,
                fallbacks,
                short_id: Some("01".into()),
                short_ids: None,
                max_time_diff: None,
                flow: None,
                vision_seed: None,
                tcp_congestion: None,
            }),
        },
        decryption: None,
        udp: true,
        tfo: false,
    })?;
    Ok((outbound, server, public))
}

#[cfg(test)]
pub(crate) fn sample_with_encryption(
    port: u16,
    target: &str,
    encryption: Option<String>,
    decryption: Option<String>,
) -> Result<(Outbound, Server)> {
    use base64::Engine;
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::DirtlsRealityVision {
            config: Box::new(OutboundRealityConfig {
                public_key: Some(encode(public)),
                server_name: Some("cover.example".into()),
                splice_secret: Some(secret.clone()),
                short_id: Some("01".into()),
                ..Default::default()
            }),
        },
        udp: true,
        tfo: false,
        encryption,
        xudp_reuse_mode: XudpReuseMode::default(),
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::DirtlsRealityVision {
            config: Box::new(InboundRealityConfig {
                private_key: Some(encode(private.to_bytes())),
                server_name: Some("cover.example".into()),
                splice_secret: Some(secret),
                target: Some(target.into()),
                short_id: Some("01".into()),
                ..Default::default()
            }),
        },
        decryption,
        udp: true,
        tfo: false,
    })?;
    Ok((outbound, server))
}

#[cfg(test)]
pub(crate) fn sample_with_xudp(
    port: u16,
    target: &str,
    mode: XudpReuseMode,
    max_sessions: Option<usize>,
) -> Result<(Outbound, Server)> {
    sample_with_xudp_encryption(port, target, mode, max_sessions, None, None)
}

#[cfg(test)]
pub(crate) fn sample_with_xudp_encryption(
    port: u16,
    target: &str,
    mode: XudpReuseMode,
    max_sessions: Option<usize>,
    encryption: Option<String>,
    decryption: Option<String>,
) -> Result<(Outbound, Server)> {
    use base64::Engine;
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        uuid: uuid.clone(),
        transport: OutboundTransport::DirtlsRealityVision {
            config: Box::new(OutboundRealityConfig {
                public_key: Some(encode(public)),
                server_name: Some("cover.example".into()),
                splice_secret: Some(secret.clone()),
                short_id: Some("01".into()),
                ..Default::default()
            }),
        },
        udp: true,
        tfo: false,
        encryption,
        xudp_reuse_mode: mode,
        xudp_max_sessions: max_sessions,
    })?;
    let server = Server::new(Inbound {
        users: vec![User {
            uuid,
            transconf_override: None,
        }],
        transport: InboundTransport::DirtlsRealityVision {
            config: Box::new(InboundRealityConfig {
                private_key: Some(encode(private.to_bytes())),
                server_name: Some("cover.example".into()),
                splice_secret: Some(secret),
                target: Some(target.into()),
                short_id: Some("01".into()),
                ..Default::default()
            }),
        },
        decryption,
        udp: true,
        tfo: false,
    })?;
    Ok((outbound, server))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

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
            match &mut self.transport {
                InboundTransport::DirtlsRealityVision { config } => config,
                _ => unreachable!(),
            }
        }
    }

    impl Proxy {
        fn reality_cfg(&mut self) -> &mut OutboundRealityConfig {
            match &mut self.transport {
                OutboundTransport::DirtlsRealityVision { config } => config,
                _ => unreachable!(),
            }
        }
    }

    fn base_inbound(priv_b64: &str) -> Inbound {
        Inbound {
            tfo: false,
            users: vec![User {
                uuid: uuid::Uuid::from_bytes([1; 16]).to_string(),
                transconf_override: None,
            }],
            transport: InboundTransport::DirtlsRealityVision {
                config: Box::new(InboundRealityConfig {
                    private_key: Some(priv_b64.into()),
                    server_name: Some("cover.example".into()),
                    splice_secret: Some("shared-secret-value".into()),
                    target: Some("127.0.0.1:443".into()),
                    short_id: Some("01".into()),
                    ..Default::default()
                }),
            },
            decryption: None,
            udp: true,
        }
    }

    fn base_proxy(pub_b64: &str) -> Proxy {
        Proxy {
            server: "127.0.0.1".into(),
            port: 443,
            tfo: false,
            uuid: uuid::Uuid::from_bytes([1; 16]).to_string(),
            transport: OutboundTransport::DirtlsRealityVision {
                config: Box::new(OutboundRealityConfig {
                    public_key: Some(pub_b64.into()),
                    server_name: Some("cover.example".into()),
                    splice_secret: Some("shared-secret-value".into()),
                    short_id: Some("01".into()),
                    ..Default::default()
                }),
            },
            udp: true,
            encryption: None,
            xudp_reuse_mode: XudpReuseMode::default(),
            xudp_max_sessions: None,
        }
    }

    #[test]
    fn tcp_congestion_is_local_and_defaults_to_bbr_for_dirtls() {
        use calibox_transport::net::{BbrProfile, CcImpl};
        let (private, public, _, _) = test_keys();
        let default_bbr = Some(TcpCongestion::Bbr {
            profile: BbrProfile::Standard,
            overrides: BbrOverrides::default(),
            warm_start: true,
            prefer: CcImpl::Ebpf,
        });
        let ServerMode::Reality(server) = Server::new(base_inbound(&private)).unwrap().mode else {
            panic!()
        };
        assert_eq!(server.tcp_cc, default_bbr);
        let OutboundMode::Reality(out) = Outbound::new(base_proxy(&public)).unwrap().mode else {
            panic!()
        };
        assert_eq!(out.tcp_cc, default_bbr);
        assert_ne!(out.cc_scope, server.cc_scope);

        let parse = |json: &str| -> Result<Option<TcpCongestion>> {
            let cfg: OutboundRealityConfig = serde_json::from_str(json)?;
            tcp_congestion(cfg.tcp_congestion, true)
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
            Some(TcpCongestion::Brutal { rate: 12_500_000, cwnd_gain: 15, prefer: CcImpl::Ebpf })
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
        // Plain reality-vision keeps the system default unless configured.
        assert_eq!(tcp_congestion(None, false).unwrap(), None);
    }

    #[test]
    fn bbr_overrides_use_cbcc_profile_order_and_preserve_explicit_zeros() {
        let parse = |json: &str| -> Result<BbrOverrides> {
            let cfg = serde_json::from_str(json)?;
            let Some(TcpCongestion::Bbr { overrides, .. }) = tcp_congestion(Some(cfg), true)?
            else {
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
        let all = parse(
            r#"{"bbr-overrides":{
            "startup-pacing-gain":1,"startup-cwnd-gain":2,"drain-gain":0.5,
            "cwnd-gain":1.25,"probe-up-gain":1.5,"probe-down-gain":0.75,
            "full-bw-thresh":16,"full-bw-cnt":255,"startup-loss-pct":100,
            "min-rtt-win-ms":3600000,"probe-rtt-ms":60000,"extra-acked-gain":0,
            "loss-thresh-pct":3,"cwnd-min-target":65535,"warm-cwnd-cap":4294967295,
            "warm-rx-cwnd-cap":100,"warm-pacing-pct":1000,"warm-bdp-pct":120,
            "warm-rounds":255,"downgrade-pct":55
        }}"#,
        )
        .unwrap();
        assert_eq!(all.mask, 0x1f_bfff);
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
                0,
                0,
                0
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
        let limit_default: VerLimit =
            serde_json::from_str(r#"{"min":"1.8","max":"26.3.27"}"#).unwrap();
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
            serde_json::json!({"users": [{"uuid": uuid}], "private-key": priv_b64, "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "short-id": "01", "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "short-ids": ["01"], "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "min-client-ver": "1.8.0", "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "max-client-ver": "26.3.27", "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "security": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"users": [{"uuid": uuid}], "transport": {"type": "tls"}, "tls": {"certs": []}}),
        ] {
            assert!(serde_json::from_value::<Inbound>(legacy).is_err());
        }
        for legacy in [
            serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "public-key": pub_b64, "transport": {"type": "dirtls-reality-vision"}}),
            serde_json::json!({"server": "127.0.0.1", "port": 443, "uuid": uuid, "short-id": "01", "transport": {"type": "dirtls-reality-vision"}}),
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
                    "vision-seed": { "packets": 1 }
                }
            }],
            "transport": {
                "type": "dirtls-reality-vision",
                "config": {
                    "flow": "xtls-rprx-vision",
                    "private-key": priv_b64,
                    "server-name": "cover.example",
                    "splice-secret": "shared-secret-value",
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
                "type": "dirtls-reality-vision",
                "config": {
                    "flow": "xtls-rprx-vision",
                    "public-key": pub_b64,
                    "server-name": "cover.example",
                    "splice-secret": "shared-secret-value",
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
                        "type": "dirtls-reality-vision",
                        "config": { "vision-seed": { "packets": 1 } }
                    }
                }],
                "transport": { "type": "dirtls-reality-vision" }
            }),
            serde_json::json!({
                "users": [{
                    "uuid": uuid,
                    "security-override": { "vision-seed": { "packets": 1 } }
                }],
                "transport": { "type": "dirtls-reality-vision" }
            }),
            serde_json::json!({
                "users": [{ "uuid": uuid, "flow": "xtls-rprx-vision" }],
                "transport": { "type": "dirtls-reality-vision" }
            }),
            serde_json::json!({
                "users": [{ "uuid": uuid }],
                "flow": "xtls-rprx-vision",
                "transport": { "type": "dirtls-reality-vision" }
            }),
            serde_json::json!({
                "users": [{ "uuid": uuid }],
                "transport": {
                    "type": "dirtls-reality-vision",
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
                "transport": { "type": "dirtls-reality-vision" }
            }))
            .is_err()
        );

        for std_type in ["tls", "ws", "wss", "tcp"] {
            let std_with_override: Inbound = serde_json::from_value(serde_json::json!({
                "users": [{
                    "uuid": uuid,
                    "transconf-override": { "vision-seed": { "packets": 1 } }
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
    fn outbound_reality_allows_omitted_splice_secret_and_rejects_short() {
        let (_, pub_b64, _, _) = test_keys();

        let mut without_splice = base_proxy(&pub_b64);
        without_splice.reality_cfg().splice_secret = None;
        let outbound = Outbound::new(without_splice).unwrap();
        assert_eq!(outbound.reality().server_name, "cover.example");

        let mut short_splice = base_proxy(&pub_b64);
        short_splice.reality_cfg().splice_secret = Some("short".into());
        assert!(Outbound::new(short_splice).is_err());
    }

    #[test]
    fn standalone_reality_vision_parses_and_rejects_splice_secret() {
        let (priv_b64, pub_b64, _, _) = test_keys();
        let uuid = uuid::Uuid::from_bytes([7; 16]).to_string();

        let out_cfg: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "uuid": uuid,
            "transport": {
                "type": "reality-vision",
                "config": {
                    "public-key": pub_b64,
                    "server-name": "cover.example",
                    "short-id": "01",
                    "flow": "xtls-rprx-vision"
                }
            }
        }))
        .unwrap();
        let outbound = Outbound::new(out_cfg).unwrap();
        assert_eq!(outbound.reality().server_name, "cover.example");
        assert!(!outbound.udp443);

        let out_with_splice: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "uuid": uuid,
            "transport": {
                "type": "reality-vision",
                "config": {
                    "public-key": pub_b64,
                    "server-name": "cover.example",
                    "splice-secret": "0123456789abcdef0123456789abcdef"
                }
            }
        }))
        .unwrap();
        assert!(Outbound::new(out_with_splice).is_err());

        let inb_cfg: Inbound = serde_json::from_value(serde_json::json!({
            "users": [{
                "uuid": uuid,
                "transconf-override": {
                    "flow": "xtls-rprx-vision",
                    "vision-seed": { "packets": 1 }
                }
            }],
            "transport": {
                "type": "reality-vision",
                "config": {
                    "private-key": priv_b64,
                    "server-names": ["cover.example", "alt.example"],
                    "target": "127.0.0.1:8443",
                    "short-ids": ["01", ""]
                }
            }
        }))
        .unwrap();
        let server = Server::new(inb_cfg).unwrap();
        assert_eq!(server.reality().dest, "cover.example");

        let inb_with_splice: Inbound = serde_json::from_value(serde_json::json!({
            "users": [{ "uuid": uuid }],
            "transport": {
                "type": "reality-vision",
                "config": {
                    "private-key": priv_b64,
                    "server-name": "cover.example",
                    "target": "127.0.0.1:8443",
                    "splice-secret": "0123456789abcdef0123456789abcdef"
                }
            }
        }))
        .unwrap();
        assert!(Server::new(inb_with_splice).is_err());
    }
}
