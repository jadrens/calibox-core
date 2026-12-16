use crate::{
    Outbound, Server,
    splice::{Identity, key},
    vision::Seed,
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
        ensure!(
            c.encryption.as_deref().unwrap_or("none") == "none",
            "unsupported VLESS encryption"
        );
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
            guards: Arc::default(),
            tunnels: Arc::default(),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Inbound {
    private_key: String,
    server_name: String,
    splice_secret: String,
    #[serde(default)]
    tfo: bool,
    target: String,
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
        ensure!(
            c.decryption.as_deref().unwrap_or("none") == "none",
            "unsupported VLESS decryption"
        );
        ensure!(
            c.flow.as_deref().is_none_or(|f| f == "xtls-rprx-vision"),
            "invalid inbound flow"
        );
        let (host, port) = c
            .target
            .rsplit_once(':')
            .context("expected REALITY target host:port")?;
        ensure!(
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0),
            "invalid REALITY target"
        );
        let ids = match (c.short_id, c.short_ids) {
            (None, Some(ids)) if !ids.is_empty() => ids,
            (one, None) => vec![one.unwrap_or_default()],
            _ => anyhow::bail!("invalid REALITY short IDs"),
        };
        let private_key = key(&c.private_key)?;
        let reality = RealityServerConfig {
            private_key,
            short_ids: ids.iter().map(|s| short_id(s)).collect::<Result<_>>()?,
            dest: c.server_name.clone(),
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
            let account = Identity::new(c.server_name.clone(), c.splice_secret.clone(), user.uuid)?;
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
            target: c.target,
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
    use base64::Engine;
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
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
        public_key: encode(PublicKey::from(&private).to_bytes()),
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
    })?;
    let server = Server::new(Inbound {
        private_key: encode(private.to_bytes()),
        server_name: "cover.example".into(),
        splice_secret: secret,
        target: target.into(),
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
    Ok((outbound, server))
}
