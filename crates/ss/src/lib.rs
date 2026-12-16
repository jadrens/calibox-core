//! Calibox SS (SIP004) and SS2022 (SIP022) handlers.

mod plugin;
mod tcp;
mod tfo;
mod udp;
mod uot;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use serde::Deserialize;
use shadowsocks::{
    ServerAddr, ServerConfig,
    config::{ReplayAttackPolicy, ServerType},
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::Address,
};
use tokio::time::timeout;

pub use crate::plugin::PluginOpts;

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

fn default_udp() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
pub enum UdpOverTcp {
    #[default]
    Disabled,
    Bool(bool),
    Version(u8),
    Config(UdpOverTcpConfig),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpOverTcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub version: Option<u8>,
}

impl UdpOverTcp {
    fn resolve(&self, override_version: Option<u8>) -> Result<Option<u8>> {
        if let Some(ver) = override_version {
            ensure!(matches!(ver, 1 | 2), "invalid udp-over-tcp version");
        }
        match self {
            Self::Disabled | Self::Bool(false) => Ok(None),
            Self::Bool(true) => Ok(Some(override_version.unwrap_or(2))),
            Self::Version(v) => {
                ensure!(matches!(v, 1 | 2), "invalid udp-over-tcp version");
                Ok(Some(override_version.unwrap_or(*v)))
            }
            Self::Config(cfg) => {
                if let Some(v) = cfg.version {
                    ensure!(matches!(v, 1 | 2), "invalid udp-over-tcp version");
                }
                if !cfg.enabled {
                    return Ok(None);
                }
                Ok(Some(override_version.or(cfg.version).unwrap_or(2)))
            }
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp")]
    pub udp: bool,
    #[serde(default)]
    pub tfo: bool,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<PluginOpts>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp")]
    pub udp: bool,
    #[serde(default)]
    pub tfo: bool,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<PluginOpts>,
    #[serde(default)]
    pub udp_over_tcp: UdpOverTcp,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
}

fn server_config(
    kind: &str,
    addr: ServerAddr,
    cipher: &str,
    password: &str,
) -> Result<ServerConfig> {
    use CipherKind::*;
    let method = match (kind, cipher) {
        ("ss", "aes-128-gcm") => AES_128_GCM,
        ("ss", "aes-256-gcm") => AES_256_GCM,
        ("ss", "chacha20-ietf-poly1305") => CHACHA20_POLY1305,
        ("ss2022", "2022-blake3-aes-128-gcm") => AEAD2022_BLAKE3_AES_128_GCM,
        ("ss2022", "2022-blake3-aes-256-gcm") => AEAD2022_BLAKE3_AES_256_GCM,
        ("ss2022", "2022-blake3-chacha20-poly1305") => AEAD2022_BLAKE3_CHACHA20_POLY1305,
        _ => bail!("invalid Shadowsocks type or cipher"),
    };
    ensure!(!password.is_empty(), "missing Shadowsocks password");
    if method.is_aead_2022() {
        ensure!(
            !password.contains(':'),
            "SS2022 requires a single base64 key"
        );
    }
    ServerConfig::new(addr, password, method)
        .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))
}

pub fn validate(kind: &str, config: &Inbound) -> Result<()> {
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
    server_config(kind, placeholder.into(), &config.cipher, &config.password)?;
    plugin::build_server(config.plugin.as_deref(), config.plugin_opts.as_ref())?;
    Ok(())
}

fn check_target(host: &str, port: u16) -> Result<()> {
    ensure!(port != 0, "invalid Shadowsocks port");
    ensure!(
        (1..=255).contains(&host.len())
            && !host.contains(|c: char| c.is_control() || c.is_whitespace()),
        "invalid Shadowsocks host"
    );
    Ok(())
}

fn destination(flow: Flow) -> Result<Address> {
    check_target(&flow.host, flow.port)?;
    Ok(match flow.host.parse::<IpAddr>() {
        Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, flow.port)),
        Err(_) => Address::DomainNameAddress(flow.host, flow.port),
    })
}

fn inbound_flow(name: &str, source: SocketAddr, target: &Address) -> Result<Flow> {
    let host = target.host();
    let port = target.port();
    check_target(&host, port)?;
    Ok(Flow {
        user: Some(0),
        inbound: name.to_owned(),
        host,
        port,
        source,
    })
}

struct Endpoint {
    context: SharedContext,
    config: ServerConfig,
    tfo: bool,
    client_plugin: plugin::ClientPlugin,
    dialer: Option<calibox_transport::Dialer>,
}

impl Endpoint {
    fn new(
        role: ServerType,
        config: ServerConfig,
        tfo: bool,
        client_plugin: plugin::ClientPlugin,
        dialer: Option<calibox_transport::Dialer>,
    ) -> Arc<Self> {
        let mut context = Context::new(role);
        context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        Arc::new(Self {
            context: Arc::new(context),
            config,
            tfo,
            client_plugin,
            dialer,
        })
    }
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, kind, config, handler).await?.await
}

pub async fn prepare(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    let server = server_config(kind, listen.into(), &config.cipher, &config.password)?;
    let server_plugin =
        plugin::build_server(config.plugin.as_deref(), config.plugin_opts.as_ref())?;
    let endpoint = Endpoint::new(
        ServerType::Server,
        server,
        config.tfo,
        plugin::ClientPlugin::None,
        None,
    );

    let (listener, udp_bind_addr, external_guard) = if server_plugin.is_external() {
        let internal_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listener = tfo::bind_listener(internal_listen, config.tfo).await?;
        let internal_addr = listener.local_addr()?;
        let guard = server_plugin.spawn_external(listen, internal_addr)?;
        (listener, listen, guard)
    } else {
        let listener = tfo::bind_listener(listen, config.tfo).await?;
        let addr = listener.local_addr()?;
        (listener, addr, None)
    };

    let udp = if config.udp {
        Some(tokio::net::UdpSocket::bind(udp_bind_addr).await?)
    } else {
        None
    };

    Ok(async move {
        let _plugin_guard = external_guard;
        let tcp = tcp::serve(
            listener,
            &name,
            endpoint.clone(),
            server_plugin,
            config.udp,
            handler.clone(),
        );
        let Some(socket) = udp else {
            return tcp.await;
        };
        tokio::try_join!(tcp, udp::serve(socket, &name, endpoint, handler))?;
        Ok(())
    })
}

struct Client {
    endpoint: Arc<Endpoint>,
    udp: bool,
    uot_version: Option<u8>,
}

pub fn outbound(kind: &str, config: Proxy) -> Result<Arc<dyn Handler>> {
    outbound_with_dialer(kind, config, None)
}

pub fn outbound_with_dialer(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
) -> Result<Arc<dyn Handler>> {
    check_target(&config.server, config.port)?;
    let uot_version = config.udp_over_tcp.resolve(config.udp_over_tcp_version)?;
    let client_plugin = plugin::build_client(
        config.plugin.as_deref(),
        config.plugin_opts.as_ref(),
        &config.server,
        config.port,
        dialer.is_some(),
    )?;
    let addr = ServerAddr::from((config.server, config.port));
    let server = server_config(kind, addr, &config.cipher, &config.password)?;
    Ok(Arc::new(Client {
        endpoint: Endpoint::new(ServerType::Local, server, config.tfo, client_plugin, dialer),
        udp: config.udp,
        uot_version,
    }))
}

#[async_trait]
impl Handler for Client {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = destination(flow)?;
        timeout(SETUP_TIMEOUT, tcp::connect(&self.endpoint, addr)).await?
    }

    async fn exchange(&self, flow: Flow, data: Vec<u8>) -> Result<Vec<u8>> {
        let session = self
            .associate(flow)
            .await?
            .ok_or_else(|| anyhow!("Shadowsocks UDP disabled"))?;
        timeout(
            SETUP_TIMEOUT,
            calibox_transport::udp::exchange(session, data),
        )
        .await?
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        ensure!(self.udp, "Shadowsocks UDP disabled");
        let addr = destination(flow)?;
        let session = if let Some(version) = self.uot_version {
            timeout(SETUP_TIMEOUT, uot::connect(&self.endpoint, addr, version)).await??
        } else {
            timeout(SETUP_TIMEOUT, udp::connect(self.endpoint.clone(), addr)).await??
        };
        Ok(Some(session))
    }
}
