use super::{
    limit::LimitFallback,
    parsers::{
        EmptyConfig, VerLimit, client_version, enabled, mldsa65_seed, short_id, user_id, xhttp_alpn,
    },
    tcp_cc::tcp_congestion,
};
use crate::{
    RealityServer, Server, ServerMode, StandardServer, TargetTemplateCache,
    encryption::ServerInstance,
    fallback::{FallbackRule, RateLimit, TargetAddr},
    splice::{Identity, key},
    tls,
    vision::Seed,
    ws,
};
use anyhow::{Context, Result, ensure};
use calibox_reality::RealityServerConfig;
use calibox_transport::net::{TcpCongestionConfig, WithTfo};
use serde::Deserialize;
use std::{collections::HashMap, sync::Mutex};
use x25519_dalek::StaticSecret;

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct InboundRealityConfig {
    pub(super) tcp_congestion: Option<TcpCongestionConfig>,
    pub(super) private_key: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) server_names: Option<Vec<String>>,
    pub(super) mldsa65_seed: Option<String>,
    pub(super) ver_limit: Option<VerLimit>,
    pub(super) splice_secret: Option<String>,
    pub(super) target: Option<String>,
    #[serde(default)]
    pub(super) xver: u8,
    #[serde(default)]
    pub(super) fallbacks: Vec<Fallback>,
    pub(super) short_id: Option<String>,
    pub(super) short_ids: Option<Vec<String>>,
    pub(super) max_time_diff: Option<u64>,
    pub(super) flow: Option<String>,
    pub(super) vision_seed: Option<Seed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct InboundWssConfig {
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
pub(super) enum InboundTransport {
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
    AdtpUdpQuic {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpUdpObfs {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpFtcpDriver {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpFtcpTun {
        #[serde(default)]
        config: Box<calibox_adtp::ServerConfig>,
    },
    AdtpFtcpRaw {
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
pub(super) struct UserTransconfOverride {
    flow: Option<String>,
    vision_seed: Option<Seed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct User {
    pub(super) uuid: String,
    pub(super) transconf_override: Option<UserTransconfOverride>,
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
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Inbound {
    pub(super) users: Vec<User>,
    #[serde(default)]
    pub(super) transport: WithTfo<InboundTransport>,
    pub(super) decryption: Option<String>,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub(super) udp: bool,
}

impl Server {
    pub fn new(c: Inbound) -> Result<Self> {
        Self::new_with_perf(c, None)
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        if let ServerMode::Reality(r) = &mut self.mode {
            r.cc_scope = calibox_transport::net::congestion_scope("inbound", name);
        }
        self
    }

    pub fn new_with_perf(c: Inbound, adtp_perf: Option<calibox_adtp::AdtpPerf>) -> Result<Self> {
        ensure!(
            !c.transport.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "transport.config.enable-tfo requires Linux or Android"
        );
        let decryption = ServerInstance::parse(c.decryption.as_deref().unwrap_or("none"))?;
        ensure!(!c.users.is_empty(), "expected nonempty users");

        let with_splice = matches!(
            c.transport.kind,
            InboundTransport::DirtlsRealityVision { .. }
        );
        match c.transport.kind {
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
                        sec.splice_secret.context(
                            "dirtls-reality-vision requires transport.config.splice-secret",
                        )?,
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
                let default_seed = sec.vision_seed.unwrap_or_else(Seed::standard).checked()?;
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
                        let account =
                            Identity::with_covers(server_names.clone(), secret.clone(), user.uuid)?;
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
                    tfo: c.transport.tfo,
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
                        let server_tls =
                            config.context("transport.type: tls requires transport.config")?;
                        (Some(tls::build_acceptor(&server_tls)?), None, None)
                    }
                    InboundTransport::Ws { config } => (None, Some(config.validate(true)?), None),
                    InboundTransport::Wss { config } => {
                        let wss =
                            config.context("transport.type: wss requires transport.config")?;
                        let ws = Some(wss.ws_config().validate(true)?);
                        let tls = Some(tls::build_acceptor(&wss.tls)?);
                        (tls, ws, None)
                    }
                    InboundTransport::Tcp {
                        config: EmptyConfig {},
                    } => (None, None, None),
                    transport @ (InboundTransport::AdtpUdp { .. }
                    | InboundTransport::AdtpUdpQuic { .. }
                    | InboundTransport::AdtpUdpObfs { .. }
                    | InboundTransport::AdtpFtcpDriver { .. }
                    | InboundTransport::AdtpFtcpTun { .. }
                    | InboundTransport::AdtpFtcpRaw { .. }) => {
                        let (carrier, mut config) = match transport {
                            InboundTransport::AdtpUdp { config } => {
                                (calibox_adtp::CarrierKind::Udp, config)
                            }
                            InboundTransport::AdtpUdpQuic { config } => {
                                (calibox_adtp::CarrierKind::UdpQuic, config)
                            }
                            InboundTransport::AdtpUdpObfs { config } => {
                                (calibox_adtp::CarrierKind::UdpObfs, config)
                            }
                            InboundTransport::AdtpFtcpDriver { config } => {
                                (calibox_adtp::CarrierKind::FtcpDriver, config)
                            }
                            InboundTransport::AdtpFtcpTun { config } => {
                                (calibox_adtp::CarrierKind::FtcpTun, config)
                            }
                            InboundTransport::AdtpFtcpRaw { config } => {
                                (calibox_adtp::CarrierKind::FtcpRaw, config)
                            }
                            _ => unreachable!(),
                        };
                        config.carrier = carrier;
                        if let Some(perf) = adtp_perf {
                            config.perf.inherit_defaults_from(perf);
                            config.perf.validate()?;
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
                    tfo: c.transport.tfo,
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
