use super::{
    limit::LimitFallback,
    parsers::{VerLimit, client_version, enabled, mldsa65_seed, short_id, user_id},
    tcp_cc::tcp_congestion,
    transport::{RealityExt, Transport, vision},
};
use crate::{
    Cover, RealityServer, Server, ServerMode, TargetTemplateCache, User as Account,
    encryption::ServerInstance,
    fallback::{FallbackRule, RateLimit, TargetAddr},
    splice::{Identity, key},
    vision::Seed,
};
use anyhow::{Context, Result, ensure};
use calibox_link::{Server as Link, ServerTransport};
use calibox_reality::RealityServerConfig;
use calibox_transport::net::Tfo;
use calibox_transport::net::{TcpCongestionConfig, WithTfo};
use serde::Deserialize;
use std::{collections::HashMap, sync::Mutex};
use x25519_dalek::StaticSecret;

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct InboundRealityConfig {
    pub(crate) tcp_congestion: Option<TcpCongestionConfig>,
    pub(super) private_key: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) server_names: Option<Vec<String>>,
    pub(super) mldsa65_seed: Option<String>,
    pub(super) ver_limit: Option<VerLimit>,
    pub(super) target: Option<String>,
    #[serde(default)]
    pub(super) xver: u8,
    #[serde(default)]
    pub(super) fallbacks: Vec<Fallback>,
    pub(super) short_id: Option<String>,
    pub(super) short_ids: Option<Vec<String>>,
    pub(super) max_time_diff: Option<u64>,
    pub(crate) flow: Option<String>,
    #[serde(default)]
    pub(crate) ext: RealityExt,
}

impl InboundRealityConfig {
    /// REALITY itself, without what VLESS adds to it.
    pub(crate) fn server(&mut self) -> Result<RealityServer> {
        ensure!(
            self.xver <= 2,
            "invalid PROXY protocol xver (expected 0, 1, or 2)"
        );
        let cover = match (self.target.as_deref(), self.ext.http_target.take()) {
            (Some(target), None) => Cover::Tls(TargetAddr::parse(target)?),
            (None, Some(http)) => Cover::Http(std::sync::Arc::new(http.build(self.xver)?)),
            (Some(_), Some(_)) => {
                anyhow::bail!("transport.config.target and ext.http-target are mutually exclusive")
            }
            (None, None) => anyhow::bail!(
                "reality requires transport.config.target or transport.config.ext.http-target"
            ),
        };
        let private_key_raw = self
            .private_key
            .as_deref()
            .context("reality requires transport.config.private-key")?;
        let server_names = match (self.server_name.take(), self.server_names.take()) {
            (Some(name), None) => vec![name],
            (None, Some(names)) if !names.is_empty() => names,
            _ => anyhow::bail!("expected server-name or nonempty server-names"),
        };
        let (min_client_version, max_client_version) = if let Some(limit) = self.ver_limit.take() {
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
        let mut fallbacks = Vec::with_capacity(self.fallbacks.len());
        for fb in std::mem::take(&mut self.fallbacks) {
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
        let ids = match (self.short_id.take(), self.short_ids.take()) {
            (None, Some(ids)) if !ids.is_empty() => ids,
            (one, None) => vec![one.unwrap_or_default()],
            _ => anyhow::bail!("invalid REALITY short IDs"),
        };
        let short_ids: Vec<[u8; 8]> = ids.iter().map(|s| short_id(s)).collect::<Result<_>>()?;
        let private_key = key(private_key_raw)?;
        let mldsa65_seed = self
            .mldsa65_seed
            .as_deref()
            .map(|seed| mldsa65_seed(seed, &private_key))
            .transpose()?;
        let covers = crate::splice::normalize_covers(server_names)?;
        // `dest` is the primary cover; a handshake overrides it with the matched name.
        let reality = RealityServerConfig {
            private_key,
            short_ids,
            dest: covers[0].clone(),
            max_time_diff: match self.max_time_diff {
                Some(0) => None,
                Some(ms) => Some(ms),
                None => Some(60_000),
            },
            min_client_version,
            max_client_version,
            cipher_suites: vec![],
            mldsa65_seed,
        };
        Ok(RealityServer {
            congestion: None,
            covers,
            identity: None,
            private: StaticSecret::from(private_key),
            tags: HashMap::new(),
            reality,
            cover,
            xver: self.xver,
            fallbacks,
            recent: Mutex::default(),
            parts: Default::default(),
            target_templates: TargetTemplateCache::default(),
        })
    }
}

pub(crate) type InboundTransport = Transport<InboundRealityConfig, ServerTransport>;

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct UserTransconfOverride {
    flow: Option<String>,
    #[serde(default)]
    ext: UserExt,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct UserExt {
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
    #[serde(default = "enabled", rename = "allow-udp")]
    pub(super) udp: bool,
}

pub(super) fn resolve_tfo_for_platform(
    requested: bool,
    supported: bool,
    warned: &std::sync::atomic::AtomicBool,
) -> bool {
    if !requested {
        return false;
    }
    if supported {
        return true;
    }
    if !warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!("transport.config.tfo requires Linux or Android; falling back to plain TCP");
    }
    false
}

/// `auto` finds out by itself, so it is no reason for a warning.
pub(crate) fn resolve_tfo(requested: Tfo) -> Tfo {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if requested == Tfo::Auto {
        return requested;
    }
    let supported = cfg!(any(target_os = "linux", target_os = "android"));
    resolve_tfo_for_platform(requested.enabled(), supported, &WARNED).into()
}

impl Server {
    pub fn new(c: Inbound) -> Result<Self> {
        Self::new_with_perf(c, None)
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        if let ServerMode::Reality(r) = &mut self.mode {
            r.congestion = r.congestion.take().map(|c| c.with_name("inbound", name));
        }
        self
    }

    pub fn new_with_perf(c: Inbound, adtp_perf: Option<calibox_adtp::AdtpPerf>) -> Result<Self> {
        let tfo = resolve_tfo(c.transport.tfo).for_listener();
        let decryption = ServerInstance::parse(c.decryption.as_deref().unwrap_or("none"))?;
        ensure!(!c.users.is_empty(), "expected nonempty users");

        match c.transport.kind {
            InboundTransport::Reality(mut sec) => {
                let default_vision = vision(sec.flow.as_deref())?;
                let mut server = sec.server()?;
                ensure!(
                    sec.ext.ech_limit()?.is_none(),
                    "dirtls max-ech and ech-overflow are options of the client"
                );
                let splice_secret = sec.ext.dirtls_secret()?;
                let accounts = c.users;
                let with_seed = sec.ext.vision_seed.is_some();
                let default_seed = sec
                    .ext
                    .vision_seed
                    .unwrap_or_else(Seed::standard)
                    .checked()?;
                let mut any_vision = false;
                let mut users = HashMap::new();
                let mut tags = HashMap::new();
                let mut identity = None;
                for (index, user) in accounts.into_iter().enumerate() {
                    let changes = user.transconf_override.unwrap_or_default();
                    let vision = match changes.flow.as_deref() {
                        Some(flow) => vision(Some(flow))?,
                        None => default_vision,
                    };
                    any_vision |= vision;
                    let seed = match changes.ext.vision_seed {
                        Some(seed) => {
                            ensure!(vision, "a user's vision-seed requires a Vision flow");
                            Some(seed.checked()?)
                        }
                        None => vision.then(|| default_seed.clone()),
                    };
                    let account = Account { index, seed };
                    ensure!(
                        users.insert(user_id(&user.uuid)?, account).is_none(),
                        "duplicate VLESS identity"
                    );
                    if let Some(secret) = &splice_secret
                        && vision
                    {
                        let account = Identity::with_covers(
                            server.covers.clone(),
                            secret.clone(),
                            user.uuid,
                        )?;
                        ensure!(
                            tags.insert(account.user, account.member(index)).is_none(),
                            "ambiguous dirtls user tag"
                        );
                        identity.get_or_insert(account);
                    }
                }
                let with_splice = splice_secret.is_some();
                ensure!(
                    any_vision || !with_splice,
                    "transport.config.ext.dirtls requires a Vision flow"
                );
                ensure!(
                    any_vision || !with_seed,
                    "transport.config.ext.vision-seed requires a Vision flow"
                );
                server.congestion = tcp_congestion(sec.tcp_congestion, with_splice)?;
                server.identity = identity;
                server.tags = tags;
                Ok(Self {
                    users,
                    decryption,
                    udp: c.udp,
                    tfo,
                    mode: ServerMode::Reality(Box::new(server)),
                })
            }
            InboundTransport::Link(transport) => {
                let mut users = HashMap::new();
                for (index, user) in c.users.into_iter().enumerate() {
                    ensure!(
                        user.transconf_override.is_none(),
                        "user transconf-override is only supported with reality"
                    );
                    ensure!(
                        users
                            .insert(user_id(&user.uuid)?, Account { index, seed: None })
                            .is_none(),
                        "duplicate VLESS identity"
                    );
                }

                Ok(Self {
                    users,
                    decryption,
                    udp: c.udp,
                    tfo,
                    mode: ServerMode::Standard(Box::new(Link::new(transport, adtp_perf)?)),
                })
            }
        }
    }
}
