use super::{
    parsers::{
        EmptyConfig, client_version, enabled, mldsa65_verify, short_id, user_id, xhttp_alpn,
    },
    tcp_cc::tcp_congestion,
};
use crate::{
    Guards, Outbound, OutboundMode, RealityOutbound, StandardOutbound,
    encryption::ClientInstance,
    splice::{Identity, key},
    tls,
    vision::Seed,
    ws,
    xudp::{DEFAULT_MULTI_SESSION_MAX, Pool as XudpPool, XudpReuseMode},
};
use anyhow::{Context, Result, ensure};
use calibox_reality::{RealityClientConfig, fingerprint::Fingerprint};
use calibox_transport::ConnectOptions;
use calibox_transport::net::{TcpCongestionConfig, WithTfo};
use serde::Deserialize;
use std::sync::Arc;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct OutboundRealityConfig {
    pub(super) tcp_congestion: Option<TcpCongestionConfig>,
    pub(super) public_key: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) splice_secret: Option<String>,
    pub(super) short_id: Option<String>,
    /// Base64URL-encoded 1952-byte ML-DSA-65 public key for server certificate verification.
    pub(super) mldsa65_verify: Option<String>,
    /// Offer X25519MLKEM768 ahead of X25519 in the REALITY ClientHello.
    #[serde(rename = "enable-x25519mlkem768")]
    pub(super) hybrid: Option<bool>,
    /// Browser whose ClientHello the REALITY connection imitates: only `chrome`
    /// is supported, and omitting it defaults to `chrome`.
    pub(super) client_fingerprint: Option<String>,
    /// Client version advertised in encrypted REALITY SessionId metadata (1-3 decimal parts, 0-255).
    pub(super) client_ver: Option<String>,
    pub(super) flow: Option<String>,
    pub(super) vision_seed: Option<Seed>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct OutboundWssConfig {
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
pub(super) enum OutboundTransport {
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
    AdtpUdpQuic {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpUdpObfs {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpFtcpDriver {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpFtcpTun {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
    AdtpFtcpRaw {
        #[serde(default)]
        config: Box<calibox_adtp::ClientConfig>,
    },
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

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Proxy {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) uuid: String,
    #[serde(default)]
    pub(super) transport: WithTfo<OutboundTransport>,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub(super) udp: bool,
    pub(super) encryption: Option<String>,
    /// XUDP tunnel reuse strategy: `source` (default) or `multi-session`.
    #[serde(default)]
    pub(super) xudp_reuse_mode: XudpReuseMode,
    /// Fixed maximum concurrent sessions per underlying VLESS Mux connection
    /// when `xudp-reuse-mode: multi-session` is enabled (1..=65535, default 16).
    pub(super) xudp_max_sessions: Option<usize>,
}

impl Outbound {
    pub fn new(c: Proxy) -> Result<Self> {
        Self::new_with_perf(c, None)
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        let congestion = self.options.congestion.take();
        self.options.congestion = congestion.map(|c| c.with_name("outbound", name));
        self
    }

    pub fn new_with_perf(c: Proxy, adtp_perf: Option<calibox_adtp::AdtpPerf>) -> Result<Self> {
        ensure!(
            !c.transport.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "transport.config.enable-tfo requires Linux or Android"
        );
        let mut options = ConnectOptions {
            tfo: c.transport.tfo,
            ..Default::default()
        };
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

        let with_splice = matches!(
            c.transport.kind,
            OutboundTransport::DirtlsRealityVision { .. }
        );
        let (udp443, mode) = match c.transport.kind {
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
                options.congestion = tcp_congestion(sec.tcp_congestion, with_splice)?;
                let mode = OutboundMode::Reality(Box::new(RealityOutbound {
                    public,
                    identity,
                    reality,
                    seed: sec.vision_seed.unwrap_or_else(Seed::standard).checked()?,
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
            OutboundTransport::Tcp {
                config: EmptyConfig {},
            } => (
                true,
                OutboundMode::Standard(Box::new(StandardOutbound {
                    tls: None,
                    ws: None,
                    adtp: None,
                    xhttp: None,
                })),
            ),
            transport @ (OutboundTransport::AdtpUdp { .. }
            | OutboundTransport::AdtpUdpQuic { .. }
            | OutboundTransport::AdtpUdpObfs { .. }
            | OutboundTransport::AdtpFtcpDriver { .. }
            | OutboundTransport::AdtpFtcpTun { .. }
            | OutboundTransport::AdtpFtcpRaw { .. }) => {
                let (carrier, mut config) = match transport {
                    OutboundTransport::AdtpUdp { config } => {
                        (calibox_adtp::CarrierKind::Udp, config)
                    }
                    OutboundTransport::AdtpUdpQuic { config } => {
                        (calibox_adtp::CarrierKind::UdpQuic, config)
                    }
                    OutboundTransport::AdtpUdpObfs { config } => {
                        (calibox_adtp::CarrierKind::UdpObfs, config)
                    }
                    OutboundTransport::AdtpFtcpDriver { config } => {
                        (calibox_adtp::CarrierKind::FtcpDriver, config)
                    }
                    OutboundTransport::AdtpFtcpTun { config } => {
                        (calibox_adtp::CarrierKind::FtcpTun, config)
                    }
                    OutboundTransport::AdtpFtcpRaw { config } => {
                        (calibox_adtp::CarrierKind::FtcpRaw, config)
                    }
                    _ => unreachable!(),
                };
                config.carrier = carrier;
                if let Some(perf) = adtp_perf {
                    config.perf.inherit_defaults_from(perf);
                    config.perf.validate()?;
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
                    let mut check_cfg = (*config).clone();
                    check_cfg.server_addr =
                        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, c.port));
                    check_cfg.validate()?;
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
            upstream: Default::default(),
            port: c.port,
            id,
            udp: c.udp,
            options,
            udp443,
            encryption,
            tunnels: Arc::new(XudpPool::new(c.xudp_reuse_mode, max_sessions)),
            adtp_udp: Arc::default(),
            mode,
        })
    }
}
