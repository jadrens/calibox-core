use crate::{
    Outbound, Server,
    encryption::{ClientInstance, ServerInstance},
    fallback::{FallbackRule, RateLimit, TargetAddr},
    splice::{Identity, key},
    vision::Seed,
    xudp::{DEFAULT_MULTI_SESSION_MAX, Pool as XudpPool, XudpReuseMode},
};
use anyhow::{Context, Result, ensure};
use calibox_reality::{RealityClientConfig, RealityServerConfig, fingerprint::Fingerprint};
use serde::Deserialize;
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

#[derive(Deserialize)]
enum SecurityType {
    #[serde(rename = "dirtls-reality-vision")]
    Vision,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    vision_seed: Option<Seed>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Security {
    #[serde(rename = "type")]
    _kind: SecurityType,
    #[serde(default)]
    config: Options,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserSecurity {
    #[serde(rename = "type")]
    _kind: Option<SecurityType>,
    config: Options,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    uuid: String,
    security: Option<UserSecurity>,
    flow: Option<String>,
}
fn enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Proxy {
    server: String,
    port: u16,
    public_key: String,
    server_name: String,
    splice_secret: String,
    #[serde(default)]
    tfo: bool,
    uuid: String,
    security: Security,
    #[serde(default)]
    short_id: String,
    #[serde(default = "enabled")]
    udp: bool,
    flow: Option<String>,
    encryption: Option<String>,
    /// Offer X25519MLKEM768 ahead of X25519 in the REALITY ClientHello.
    #[serde(default = "enabled", rename = "support-x25519mlkem768")]
    hybrid: bool,
    /// Browser whose ClientHello the REALITY connection imitates: only `chrome`
    /// is supported, and omitting it defaults to `chrome`.
    client_fingerprint: Option<String>,
    /// XUDP tunnel reuse strategy: `source` (default) or `multi-session`.
    #[serde(default)]
    xudp_reuse_mode: XudpReuseMode,
    /// Fixed maximum concurrent sessions per underlying VLESS Mux connection
    /// when `xudp-reuse-mode: multi-session` is enabled (1..=65535, default 16).
    xudp_max_sessions: Option<usize>,
}

impl Outbound {
    pub fn new(c: Proxy) -> Result<Self> {
        ensure!(
            !c.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "tfo requires Linux or Android"
        );
        ensure!(
            !c.server.is_empty() && c.port > 0,
            "invalid dirtls endpoint"
        );
        let encryption = ClientInstance::parse(c.encryption.as_deref().unwrap_or("none"))?;
        let udp443 = match c.flow.as_deref() {
            Some("xtls-rprx-vision") => false,
            None | Some("xtls-rprx-vision-udp443") => true,
            _ => anyhow::bail!("invalid VLESS flow"),
        };
        let id = user_id(&c.uuid)?;
        let public_key = key(&c.public_key)?;
        let public = PublicKey::from(public_key);
        ensure!(
            StaticSecret::from([1; 32])
                .diffie_hellman(&public)
                .was_contributory(),
            "invalid public key"
        );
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
        let identity = Identity::new(c.server_name.clone(), c.splice_secret, c.uuid)?;
        let reality = RealityClientConfig {
            public_key,
            short_id: short_id(&c.short_id)?,
            server_name: c.server_name,
            cipher_suites: vec![],
        };
        Ok(Self {
            server: c.server,
            dialer: None,
            port: c.port,
            identity: Arc::new(identity),
            public,
            id,
            reality,
            seed: c
                .security
                .config
                .vision_seed
                .unwrap_or_else(Seed::standard)
                .checked()?,
            udp: c.udp,
            tfo: c.tfo,
            udp443,
            hybrid: c.hybrid,
            fingerprint: match c.client_fingerprint.as_deref() {
                Some(name) => Fingerprint::parse(name)?,
                None => Fingerprint::default(),
            },
            encryption,
            guards: Arc::default(),
            tunnels: Arc::new(XudpPool::new(c.xudp_reuse_mode, max_sessions)),
        })
    }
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
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LimitFallback {
    #[serde(default)]
    pub after_bytes: u64,
    #[serde(default)]
    pub bytes_per_sec: u64,
    #[serde(default)]
    pub burst_bytes_per_sec: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Inbound {
    private_key: String,
    server_name: Option<String>,
    server_names: Option<Vec<String>>,
    splice_secret: String,
    #[serde(default)]
    tfo: bool,
    target: String,
    #[serde(default)]
    xver: u8,
    #[serde(default)]
    fallbacks: Vec<Fallback>,
    #[serde(default)]
    limit_fallback_upload: Option<LimitFallback>,
    #[serde(default)]
    limit_fallback_download: Option<LimitFallback>,
    uuid: Option<String>,
    users: Option<Vec<User>>,
    security: Security,
    short_id: Option<String>,
    short_ids: Option<Vec<String>>,
    max_time_diff: Option<u64>,
    decryption: Option<String>,
    flow: Option<String>,
    #[serde(default = "enabled")]
    udp: bool,
}
impl Server {
    pub fn new(c: Inbound) -> Result<Self> {
        ensure!(
            !c.tfo || cfg!(any(target_os = "linux", target_os = "android")),
            "tfo requires Linux or Android"
        );
        let decryption = ServerInstance::parse(c.decryption.as_deref().unwrap_or("none"))?;
        ensure!(
            c.flow.as_deref().is_none_or(|f| f == "xtls-rprx-vision"),
            "invalid inbound flow"
        );
        ensure!(
            c.xver <= 2,
            "invalid PROXY protocol xver (expected 0, 1, or 2)"
        );
        let target = TargetAddr::parse(&c.target)?;
        let server_names = match (c.server_name, c.server_names) {
            (Some(name), None) => vec![name],
            (None, Some(names)) if !names.is_empty() => names,
            _ => anyhow::bail!("expected server-name or nonempty server-names"),
        };
        for name in &server_names {
            ensure!(!name.trim().is_empty(), "empty REALITY server name");
        }
        let mut fallbacks = Vec::with_capacity(c.fallbacks.len());
        for fb in c.fallbacks {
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
            fallbacks.push(FallbackRule {
                name,
                alpn,
                path,
                dest: TargetAddr::parse(&fb.dest)?,
                xver: fb.xver,
            });
        }
        let limit_fallback_upload = c.limit_fallback_upload.and_then(|l| {
            RateLimit {
                after_bytes: l.after_bytes,
                bytes_per_sec: l.bytes_per_sec,
                burst_bytes_per_sec: l.burst_bytes_per_sec,
            }
            .effective()
        });
        let limit_fallback_download = c.limit_fallback_download.and_then(|l| {
            RateLimit {
                after_bytes: l.after_bytes,
                bytes_per_sec: l.bytes_per_sec,
                burst_bytes_per_sec: l.burst_bytes_per_sec,
            }
            .effective()
        });
        let ids = match (c.short_id, c.short_ids) {
            (None, Some(ids)) if !ids.is_empty() => ids,
            (one, None) => vec![one.unwrap_or_default()],
            _ => anyhow::bail!("invalid REALITY short IDs"),
        };
        let private_key = key(&c.private_key)?;
        let primary_cover = server_names[0].clone();
        let reality = RealityServerConfig {
            private_key,
            short_ids: ids.iter().map(|s| short_id(s)).collect::<Result<_>>()?,
            dest: primary_cover.clone(),
            max_time_diff: Some(c.max_time_diff.unwrap_or(60_000)),
            min_client_version: None,
            max_client_version: None,
            cipher_suites: vec![],
        };
        let accounts = match (c.uuid, c.users) {
            (Some(uuid), None) => vec![User {
                uuid,
                security: None,
                flow: None,
            }],
            (None, Some(users)) if !users.is_empty() => users,
            _ => anyhow::bail!("expected uuid or nonempty users"),
        };
        let default_seed = c
            .security
            .config
            .vision_seed
            .unwrap_or_else(Seed::standard)
            .checked()?;
        let mut users = HashMap::new();
        let mut tags = HashMap::new();
        let mut identity = None;
        for (index, user) in accounts.into_iter().enumerate() {
            ensure!(
                user.flow.as_deref().is_none_or(|f| f == "xtls-rprx-vision"),
                "invalid user flow"
            );
            let seed = match user.security.and_then(|s| s.config.vision_seed) {
                Some(seed) => seed.checked()?,
                None => default_seed.clone(),
            };
            ensure!(
                users.insert(user_id(&user.uuid)?, (index, seed)).is_none(),
                "duplicate VLESS identity"
            );
            let account = Identity::new(primary_cover.clone(), c.splice_secret.clone(), user.uuid)?;
            ensure!(
                tags.insert(account.user, index).is_none(),
                "ambiguous dirtls user tag"
            );
            identity.get_or_insert(account);
        }
        Ok(Self {
            identity: identity.context("missing user")?,
            private: StaticSecret::from(private_key),
            users,
            tags,
            reality,
            server_names,
            target,
            xver: c.xver,
            fallbacks,
            limit_fallback_upload,
            limit_fallback_download,
            decryption,
            udp: c.udp,
            tfo: c.tfo,
            recent: Mutex::default(),
        })
    }
}

/// A matching outbound and inbound for loopback tests.
#[cfg(test)]
pub(crate) fn sample(
    port: u16,
    target: &str,
    fingerprint: Option<&str>,
) -> Result<(Outbound, Server)> {
    let (outbound, server, _) =
        sample_with_fallback(port, target, 0, Vec::new(), None, None, fingerprint)?;
    Ok((outbound, server))
}

#[cfg(test)]
pub(crate) fn sample_with_fallback(
    port: u16,
    target: &str,
    xver: u8,
    fallbacks: Vec<Fallback>,
    limit_fallback_upload: Option<LimitFallback>,
    limit_fallback_download: Option<LimitFallback>,
    fingerprint: Option<&str>,
) -> Result<(Outbound, Server, [u8; 32])> {
    use base64::Engine;
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |key: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let secret = uuid::Uuid::from_bytes(rand::random()).to_string();
    let security = || Security {
        _kind: SecurityType::Vision,
        config: Options::default(),
    };
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        public_key: encode(public),
        server_name: "cover.example".into(),
        splice_secret: secret.clone(),
        uuid: uuid.clone(),
        security: security(),
        short_id: "01".into(),
        udp: true,
        tfo: false,
        flow: None,
        encryption: None,
        hybrid: true,
        client_fingerprint: fingerprint.map(Into::into),
        xudp_reuse_mode: XudpReuseMode::Source,
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        private_key: encode(private.to_bytes()),
        server_name: None,
        server_names: Some(vec!["cover.example".into(), "panel.example.com".into()]),
        splice_secret: secret,
        target: target.into(),
        xver,
        fallbacks,
        limit_fallback_upload,
        limit_fallback_download,
        uuid: Some(uuid),
        users: None,
        security: security(),
        short_id: Some("01".into()),
        short_ids: None,
        max_time_diff: None,
        decryption: None,
        flow: None,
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
    let security = || Security {
        _kind: SecurityType::Vision,
        config: Options::default(),
    };
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        public_key: encode(public),
        server_name: "cover.example".into(),
        splice_secret: secret.clone(),
        uuid: uuid.clone(),
        security: security(),
        short_id: "01".into(),
        udp: true,
        tfo: false,
        flow: None,
        encryption,
        hybrid: true,
        client_fingerprint: None,
        xudp_reuse_mode: XudpReuseMode::default(),
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        private_key: encode(private.to_bytes()),
        server_name: Some("cover.example".into()),
        server_names: None,
        splice_secret: secret,
        target: target.into(),
        xver: 0,
        fallbacks: Vec::new(),
        limit_fallback_upload: None,
        limit_fallback_download: None,
        uuid: Some(uuid),
        users: None,
        security: security(),
        short_id: Some("01".into()),
        short_ids: None,
        max_time_diff: None,
        decryption,
        flow: None,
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
    let security = || Security {
        _kind: SecurityType::Vision,
        config: Options::default(),
    };
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port,
        public_key: encode(public),
        server_name: "cover.example".into(),
        splice_secret: secret.clone(),
        uuid: uuid.clone(),
        security: security(),
        short_id: "01".into(),
        udp: true,
        tfo: false,
        flow: None,
        encryption,
        hybrid: true,
        client_fingerprint: None,
        xudp_reuse_mode: mode,
        xudp_max_sessions: max_sessions,
    })?;
    let server = Server::new(Inbound {
        private_key: encode(private.to_bytes()),
        server_name: Some("cover.example".into()),
        server_names: None,
        splice_secret: secret,
        target: target.into(),
        xver: 0,
        fallbacks: Vec::new(),
        limit_fallback_upload: None,
        limit_fallback_download: None,
        uuid: Some(uuid),
        users: None,
        security: security(),
        short_id: Some("01".into()),
        short_ids: None,
        max_time_diff: None,
        decryption,
        flow: None,
        udp: true,
        tfo: false,
    })?;
    Ok((outbound, server))
}
