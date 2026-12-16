use crate::{
    Outbound, Server, TargetTemplateCache,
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
    /// Base64URL-encoded 1952-byte ML-DSA-65 public key for server certificate verification.
    mldsa65_verify: Option<String>,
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
        let mldsa65_verify = c
            .mldsa65_verify
            .as_deref()
            .map(mldsa65_verify)
            .transpose()?;
        let identity = Identity::new(c.server_name, c.splice_secret, c.uuid)?;
        let reality = RealityClientConfig {
            public_key,
            short_id: short_id(&c.short_id)?,
            server_name: identity.cover.clone(),
            cipher_suites: vec![],
            mldsa65_verify,
        };
        Ok(Self {
            server: c.server,
            resolver: None,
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
    mldsa65_seed: Option<String>,
    min_client_ver: Option<String>,
    max_client_ver: Option<String>,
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
        let min_client_version = c
            .min_client_ver
            .as_deref()
            .map(client_version)
            .transpose()?;
        let max_client_version = c
            .max_client_ver
            .as_deref()
            .map(client_version)
            .transpose()?;
        if let (Some(min), Some(max)) = (min_client_version, max_client_version) {
            ensure!(min <= max, "min-client-ver exceeds max-client-ver");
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
        let short_ids: Vec<[u8; 8]> = ids.iter().map(|s| short_id(s)).collect::<Result<_>>()?;
        let private_key = key(&c.private_key)?;
        let mldsa65_seed = c
            .mldsa65_seed
            .as_deref()
            .map(|seed| mldsa65_seed(seed, &private_key))
            .transpose()?;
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
            let account =
                Identity::with_covers(server_names.clone(), c.splice_secret.clone(), user.uuid)?;
            ensure!(
                tags.insert(account.user, index).is_none(),
                "ambiguous dirtls user tag"
            );
            identity.get_or_insert(account);
        }
        let identity = identity.context("missing user")?;
        // `dest` is the primary cover; a handshake overrides it with the matched name.
        let reality = RealityServerConfig {
            private_key,
            short_ids,
            dest: identity.cover.clone(),
            max_time_diff: Some(c.max_time_diff.unwrap_or(60_000)),
            min_client_version,
            max_client_version,
            cipher_suites: vec![],
            mldsa65_seed,
        };
        Ok(Self {
            identity,
            private: StaticSecret::from(private_key),
            users,
            tags,
            reality,
            target,
            xver: c.xver,
            fallbacks,
            limit_fallback_upload,
            limit_fallback_download,
            decryption,
            udp: c.udp,
            tfo: c.tfo,
            recent: Mutex::default(),
            target_templates: TargetTemplateCache::default(),
        })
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
    pub min_client_ver: Option<String>,
    pub max_client_ver: Option<String>,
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
            min_client_ver: None,
            max_client_ver: None,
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
    sample_full(
        port,
        target,
        xver,
        fallbacks,
        limit_fallback_upload,
        limit_fallback_download,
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
    let (outbound, server, _) = sample_full(port, target, 0, Vec::new(), None, None, opts)?;
    Ok((outbound, server))
}

#[cfg(test)]
fn sample_full(
    port: u16,
    target: &str,
    xver: u8,
    fallbacks: Vec<Fallback>,
    limit_fallback_upload: Option<LimitFallback>,
    limit_fallback_download: Option<LimitFallback>,
    opts: SampleOptions,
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
        server_name: opts.outbound_server_name,
        splice_secret: secret.clone(),
        uuid: uuid.clone(),
        security: security(),
        short_id: "01".into(),
        mldsa65_verify: opts.mldsa65_verify,
        udp: true,
        tfo: false,
        flow: None,
        encryption: None,
        hybrid: true,
        client_fingerprint: opts.fingerprint,
        xudp_reuse_mode: XudpReuseMode::Source,
        xudp_max_sessions: None,
    })?;
    let server = Server::new(Inbound {
        private_key: encode(private.to_bytes()),
        server_name: opts.inbound_server_name,
        server_names: opts.inbound_server_names,
        mldsa65_seed: opts.mldsa65_seed,
        min_client_ver: opts.min_client_ver,
        max_client_ver: opts.max_client_ver,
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
        mldsa65_verify: None,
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
        mldsa65_seed: None,
        min_client_ver: None,
        max_client_ver: None,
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
        mldsa65_verify: None,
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
        mldsa65_seed: None,
        min_client_ver: None,
        max_client_ver: None,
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

    fn base_inbound(priv_b64: &str) -> Inbound {
        Inbound {
            private_key: priv_b64.into(),
            server_name: Some("cover.example".into()),
            server_names: None,
            mldsa65_seed: None,
            min_client_ver: None,
            max_client_ver: None,
            splice_secret: "shared-secret-value".into(),
            tfo: false,
            target: "127.0.0.1:443".into(),
            xver: 0,
            fallbacks: Vec::new(),
            limit_fallback_upload: None,
            limit_fallback_download: None,
            uuid: Some(uuid::Uuid::from_bytes([1; 16]).to_string()),
            users: None,
            security: Security {
                _kind: SecurityType::Vision,
                config: Options::default(),
            },
            short_id: Some("01".into()),
            short_ids: None,
            max_time_diff: None,
            decryption: None,
            flow: None,
            udp: true,
        }
    }

    fn base_proxy(pub_b64: &str) -> Proxy {
        Proxy {
            server: "127.0.0.1".into(),
            port: 443,
            public_key: pub_b64.into(),
            server_name: "cover.example".into(),
            splice_secret: "shared-secret-value".into(),
            tfo: false,
            uuid: uuid::Uuid::from_bytes([1; 16]).to_string(),
            security: Security {
                _kind: SecurityType::Vision,
                config: Options::default(),
            },
            short_id: "01".into(),
            mldsa65_verify: None,
            udp: true,
            flow: None,
            encryption: None,
            hybrid: true,
            client_fingerprint: None,
            xudp_reuse_mode: XudpReuseMode::default(),
            xudp_max_sessions: None,
        }
    }

    #[test]
    fn server_names_validation_and_sni_matching() {
        let (priv_b64, _, _, _) = test_keys();

        let mut both = base_inbound(&priv_b64);
        both.server_names = Some(vec!["alt.example".into()]);
        assert!(Server::new(both).is_err());

        let mut neither = base_inbound(&priv_b64);
        neither.server_name = None;
        assert!(Server::new(neither).is_err());

        let mut empty_list = base_inbound(&priv_b64);
        empty_list.server_name = None;
        empty_list.server_names = Some(vec![]);
        assert!(Server::new(empty_list).is_err());

        for bad in ["127.0.0.1", "127.0.0.1.", ".", "v1.mux.cool", "bad host"] {
            let mut invalid = base_inbound(&priv_b64);
            invalid.server_name = None;
            invalid.server_names = Some(vec!["cover.example".into(), bad.into()]);
            assert!(Server::new(invalid).is_err(), "{bad}");
        }

        let mut multi = base_inbound(&priv_b64);
        multi.server_name = None;
        multi.server_names = Some(vec!["Cover.Example.".into(), "alt.example".into()]);
        let server = Server::new(multi).unwrap();
        assert_eq!(server.identity.cover, "cover.example");
        assert!(
            server
                .identity
                .matches_sni(&crate::hello::sni("cover.example"))
        );
        assert!(
            server
                .identity
                .matches_sni(&crate::hello::sni("COVER.EXAMPLE."))
        );
        assert!(
            server
                .identity
                .matches_sni(&crate::hello::sni("ALT.EXAMPLE"))
        );
        assert!(
            !server
                .identity
                .matches_sni(&crate::hello::sni("other.example"))
        );
        assert!(!server.identity.matches_sni(&[]));
        assert!(!server.identity.matches_sni(&[0, 3, 0, 0, 0]));

        let mut dup_sni = Vec::new();
        let mut entries = Vec::new();
        for _ in 0..2 {
            entries.push(0);
            crate::hello::append(&mut entries, b"cover.example");
        }
        crate::hello::append(&mut dup_sni, &entries);
        assert!(!server.identity.matches_sni(&dup_sni));
    }

    #[test]
    fn mldsa65_config_validation() {
        let (priv_b64, pub_b64, seed_b64, verify_b64) = test_keys();

        let mut valid_in = base_inbound(&priv_b64);
        valid_in.mldsa65_seed = Some(seed_b64.clone());
        let server = Server::new(valid_in).unwrap();
        assert_eq!(server.reality.mldsa65_seed, Some([9u8; 32]));

        let mut same_key = base_inbound(&priv_b64);
        same_key.mldsa65_seed = Some(priv_b64.clone());
        assert!(Server::new(same_key).is_err());

        for bad_seed in [
            "",
            "short",
            &URL_SAFE_NO_PAD.encode([1u8; 31]),
            &URL_SAFE_NO_PAD.encode([1u8; 33]),
            &base64::engine::general_purpose::URL_SAFE.encode([1u8; 32]),
        ] {
            let mut bad = base_inbound(&priv_b64);
            bad.mldsa65_seed = Some(bad_seed.into());
            assert!(Server::new(bad).is_err(), "{bad_seed}");
        }

        let mut valid_out = base_proxy(&pub_b64);
        valid_out.mldsa65_verify = Some(verify_b64);
        let outbound = Outbound::new(valid_out).unwrap();
        assert!(outbound.reality.mldsa65_verify.is_some());

        for bad_verify in [
            "",
            "short",
            &URL_SAFE_NO_PAD.encode([2u8; 1951]),
            &URL_SAFE_NO_PAD.encode([2u8; 1953]),
            &base64::engine::general_purpose::URL_SAFE.encode([2u8; 1952]),
        ] {
            let mut bad = base_proxy(&pub_b64);
            bad.mldsa65_verify = Some(bad_verify.into());
            assert!(Outbound::new(bad).is_err(), "{bad_verify}");
        }
    }

    #[test]
    fn client_version_config_validation() {
        let (priv_b64, _, _, _) = test_keys();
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

        let mut ok = base_inbound(&priv_b64);
        ok.min_client_ver = Some("1.8".into());
        ok.max_client_ver = Some("26.3.27".into());
        let server = Server::new(ok).unwrap();
        assert_eq!(server.reality.min_client_version, Some([1, 8, 0]));
        assert_eq!(server.reality.max_client_version, Some([26, 3, 27]));

        let mut inverted = base_inbound(&priv_b64);
        inverted.min_client_ver = Some("2.0.0".into());
        inverted.max_client_ver = Some("1.9.9".into());
        assert!(Server::new(inverted).is_err());
    }
}
