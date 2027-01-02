use super::{
    parsers::{client_version, enabled, mldsa65_verify, short_id, user_id},
    tcp_cc::tcp_congestion,
    transport::{RealityExt, Transport, vision},
};
use crate::{
    Guards, Outbound, OutboundMode, RealityClient, RealityOutbound,
    encryption::ClientInstance,
    side::SideChannel,
    splice::{EchOverflow, Identity, key},
    vision::Seed,
    xudp::{DEFAULT_MULTI_SESSION_MAX, Pool as XudpPool, XudpReuseMode},
};
use anyhow::{Context, Result, ensure};
use calibox_link::{Client as Link, ClientTransport};
use calibox_reality::{RealityClientConfig, fingerprint::Fingerprint};
use calibox_transport::ConnectOptions;
use calibox_transport::net::{TcpCongestionConfig, WithTfo};
use serde::Deserialize;
use std::sync::Arc;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct OutboundRealityConfig {
    pub(crate) tcp_congestion: Option<TcpCongestionConfig>,
    pub(super) public_key: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) short_id: Option<String>,
    /// Base64URL-encoded 1952-byte ML-DSA-65 public key for server certificate verification.
    pub(super) mldsa65_verify: Option<String>,
    /// Offer X25519MLKEM768 ahead of X25519 in the REALITY ClientHello.
    #[serde(rename = "x25519mlkem768")]
    pub(super) hybrid: Option<bool>,
    /// Browser whose ClientHello the REALITY connection imitates: only `chrome`
    /// is supported, and omitting it defaults to `chrome`.
    pub(super) client_fingerprint: Option<String>,
    /// Client version advertised in encrypted REALITY SessionId metadata (1-3 decimal parts, 0-255).
    pub(super) client_ver: Option<String>,
    pub(crate) flow: Option<String>,
    #[serde(default)]
    pub(crate) ext: RealityExt,
}

impl OutboundRealityConfig {
    /// REALITY itself, without what VLESS adds to it.
    pub(crate) fn client(&self) -> Result<RealityClient> {
        ensure!(
            self.ext.http_target.is_none(),
            "transport.config.ext.http-target is an option of the server"
        );
        let public_key = self
            .public_key
            .as_deref()
            .context("reality requires transport.config.public-key")?;
        let server_name = self
            .server_name
            .as_deref()
            .context("reality requires transport.config.server-name")?;
        let server_name = crate::splice::normalize_cover(server_name)?;
        let public_key = key(public_key)?;
        let public = PublicKey::from(public_key);
        ensure!(
            StaticSecret::from([1; 32])
                .diffie_hellman(&public)
                .was_contributory(),
            "invalid public key"
        );
        let verify = self.mldsa65_verify.as_deref().map(mldsa65_verify);
        Ok(RealityClient {
            public,
            config: RealityClientConfig {
                public_key,
                short_id: short_id(self.short_id.as_deref().unwrap_or(""))?,
                server_name,
                cipher_suites: vec![],
                mldsa65_verify: verify.transpose()?,
                client_version: match self.client_ver.as_deref() {
                    Some(raw) => client_version(raw)?,
                    None => calibox_reality::DEFAULT_CLIENT_VERSION,
                },
            },
            hybrid: self.hybrid.unwrap_or(true),
            fingerprint: match self.client_fingerprint.as_deref() {
                Some(name) => Fingerprint::parse(name)?,
                None => Fingerprint::default(),
            },
        })
    }
}

pub(crate) type OutboundTransport = Transport<OutboundRealityConfig, ClientTransport>;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Proxy {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) uuid: String,
    #[serde(default)]
    pub(super) transport: WithTfo<OutboundTransport>,
    #[serde(default = "enabled", rename = "allow-udp")]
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
        let mut options = ConnectOptions {
            tfo: super::inbound::resolve_tfo(c.transport.tfo),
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

        let (udp443, mode) = match c.transport.kind {
            OutboundTransport::Reality(mut sec) => {
                let (vision, udp443) = match sec.flow.as_deref() {
                    Some("xtls-rprx-vision-udp443") => (true, true),
                    flow => vision(flow).map(|on| (on, !on))?,
                };
                let ech = sec.ext.ech_limit()?.unwrap_or_default();
                let splice_secret = sec.ext.dirtls_secret()?;
                let with_splice = splice_secret.is_some();
                ensure!(
                    vision || !with_splice,
                    "transport.config.ext.dirtls requires a Vision flow"
                );
                ensure!(
                    vision || sec.ext.vision_seed.is_none(),
                    "transport.config.ext.vision-seed requires a Vision flow"
                );
                let client = sec.client()?;
                let cover = client.config.server_name.clone();
                let identity = splice_secret
                    .map(|secret| Identity::new(cover, secret, c.uuid))
                    .transpose()?
                    .map(Arc::new);
                options.congestion = tcp_congestion(sec.tcp_congestion, with_splice)?;
                let side = (ech.overflow == EchOverflow::SideChannel
                    && identity.is_some()
                    && encryption.is_none())
                .then(|| Arc::new(SideChannel::new()));
                let mode = OutboundMode::Reality(Box::new(RealityOutbound {
                    client,
                    identity,
                    ech,
                    side,
                    vision,
                    seed: sec
                        .ext
                        .vision_seed
                        .unwrap_or_else(Seed::standard)
                        .checked()?,
                    guards: Arc::new(Guards::default()),
                }));
                (udp443, mode)
            }
            OutboundTransport::Link(transport) => {
                let link = Link::new(&c.server, c.port, transport, options.clone(), adtp_perf)?;
                (true, OutboundMode::Standard(Box::new(link)))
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
