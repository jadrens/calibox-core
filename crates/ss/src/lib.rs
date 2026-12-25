//! Calibox SS (SIP004) and SS2022 (SIP022) handlers.

mod custom_cipher;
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
use calibox_transport::net::WithTfo;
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

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyTransportConfig {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Sip003TransportConfig {
    pub plugin: String,
    #[serde(default)]
    pub opts: Option<PluginOpts>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SsTransport<T> {
    Tcp {
        #[serde(default)]
        config: EmptyTransportConfig,
    },
    TcpPlugObfs {
        #[serde(default)]
        config: Option<PluginOpts>,
    },
    WsPlugV2ray {
        #[serde(default)]
        config: Option<PluginOpts>,
    },
    TcpPlugSip003 {
        config: Sip003TransportConfig,
    },
    AdtpUdp {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpUdpQuic {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpUdpObfs {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpFtcpDriver {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpFtcpTun {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpFtcpRaw {
        #[serde(default)]
        config: Box<T>,
    },
}

impl<T> Default for SsTransport<T> {
    fn default() -> Self {
        Self::Tcp {
            config: EmptyTransportConfig {},
        }
    }
}

impl<T> SsTransport<T> {
    pub fn adtp_carrier(&self) -> Option<calibox_adtp::CarrierKind> {
        match self {
            Self::AdtpUdp { .. } => Some(calibox_adtp::CarrierKind::Udp),
            Self::AdtpUdpQuic { .. } => Some(calibox_adtp::CarrierKind::UdpQuic),
            Self::AdtpUdpObfs { .. } => Some(calibox_adtp::CarrierKind::UdpObfs),
            Self::AdtpFtcpDriver { .. } => Some(calibox_adtp::CarrierKind::FtcpDriver),
            Self::AdtpFtcpTun { .. } => Some(calibox_adtp::CarrierKind::FtcpTun),
            Self::AdtpFtcpRaw { .. } => Some(calibox_adtp::CarrierKind::FtcpRaw),
            _ => None,
        }
    }

    pub fn is_adtp(&self) -> bool {
        self.adtp_carrier().is_some()
    }

    pub fn is_external_sip003(&self) -> bool {
        matches!(self, Self::TcpPlugSip003 { .. })
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp", rename = "enable-udp")]
    pub udp: bool,
    #[serde(default)]
    pub transport: WithTfo<SsTransport<calibox_adtp::ServerConfig>>,
}

impl Inbound {
    pub fn uses_external_sip003(&self) -> bool {
        self.transport.kind.is_external_sip003()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp", rename = "enable-udp")]
    pub udp: bool,
    #[serde(default)]
    pub transport: WithTfo<SsTransport<calibox_adtp::ClientConfig>>,
    #[serde(default)]
    pub udp_over_tcp: UdpOverTcp,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
}

type ResolvedServerConfig = (
    ServerConfig,
    Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
);

fn server_config(
    kind: &str,
    addr: ServerAddr,
    cipher: &str,
    password: &str,
    allow_identity_keys: bool,
) -> Result<ResolvedServerConfig> {
    if let Some(custom_kind) = custom_cipher::CustomCipherKind::parse(kind, cipher) {
        let master_key = custom_kind.derive_master_key(password, allow_identity_keys)?;
        let placeholder_method = if custom_kind.is_aead_2022() {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        } else {
            CipherKind::CHACHA20_POLY1305
        };
        let placeholder_pw = if custom_kind.is_aead_2022() {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master_key)
        } else if password.is_empty() {
            "none".to_owned()
        } else {
            password.to_owned()
        };
        let cfg = ServerConfig::new(addr, placeholder_pw, placeholder_method)
            .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))?;
        return Ok((cfg, Some((custom_kind, master_key))));
    }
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
    if method.is_aead_2022() && !allow_identity_keys {
        ensure!(
            !password.contains(':'),
            "SS2022 requires a single base64 key"
        );
    }
    let cfg = ServerConfig::new(addr, password, method)
        .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))?;
    Ok((cfg, None))
}

pub fn validate(kind: &str, config: &Inbound) -> Result<()> {
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
    server_config(
        kind,
        placeholder.into(),
        &config.cipher,
        &config.password,
        false,
    )?;
    match &config.transport.kind {
        SsTransport::Tcp {
            config: EmptyTransportConfig {},
        } => {}
        SsTransport::TcpPlugObfs { config: opts } => {
            plugin::build_server_obfs(opts.as_ref())?;
        }
        SsTransport::WsPlugV2ray { config: opts } => {
            plugin::build_server_v2ray(opts.as_ref())?;
        }
        SsTransport::TcpPlugSip003 { config: sip } => {
            plugin::build_server_sip003(&sip.plugin, sip.opts.as_ref())?;
        }
        SsTransport::AdtpUdp { config: adtp_cfg }
        | SsTransport::AdtpUdpQuic { config: adtp_cfg }
        | SsTransport::AdtpUdpObfs { config: adtp_cfg }
        | SsTransport::AdtpFtcpDriver { config: adtp_cfg }
        | SsTransport::AdtpFtcpTun { config: adtp_cfg }
        | SsTransport::AdtpFtcpRaw { config: adtp_cfg } => {
            let mut cfg = (**adtp_cfg).clone();
            cfg.carrier = config.transport.kind.adtp_carrier().unwrap();
            cfg.validate()?;
        }
    }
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
        ingress: Default::default(),
    })
}

const ADTP_DNS_TTL: Duration = Duration::from_secs(30);

struct CachedAdtpPool {
    addr: SocketAddr,
    resolved_at: std::time::Instant,
    pool: Arc<calibox_adtp::ClientPool>,
}

pub(crate) enum AdtpOutbound {
    Static(Arc<calibox_adtp::ClientPool>),
    Dynamic {
        host: String,
        port: u16,
        base_cfg: Box<calibox_adtp::ClientConfig>,
        cached: tokio::sync::Mutex<Option<CachedAdtpPool>>,
    },
}

fn prepare_adtp_client_config(
    mut adtp_cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<calibox_adtp::ClientConfig> {
    adtp_cfg.server_addr = server_addr;
    adtp_cfg.bind = bind.clone();
    if !bind.is_empty() {
        let is_v4 = adtp_cfg.server_addr.is_ipv4();
        let local_addr = bind.local_udp_addr(is_v4)?;
        if adtp_cfg.bind_addr.is_none() {
            adtp_cfg.bind_addr = Some(local_addr);
        }
        if bind.interface.is_some() {
            ensure!(
                adtp_cfg.carrier.supports_interface_name(),
                "Shadowsocks ADTP eBPF and TUN Fake-TCP transports use driver-iface or tun-name instead of interface-name"
            );
        }
    }
    Ok(adtp_cfg)
}

fn prepare_adtp_server_config_with_mark(
    mut adtp_cfg: calibox_adtp::ServerConfig,
    listen: SocketAddr,
    interface: Option<&str>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
    fallback_mark: u32,
) -> Result<calibox_adtp::ServerConfig> {
    adtp_cfg.listen_addr = listen;
    if let Some(perf) = adtp_perf {
        adtp_cfg.perf.inherit_defaults_from(perf);
        adtp_cfg.perf.validate()?;
    }
    if let Some(iface) = interface {
        ensure!(
            adtp_cfg.carrier.supports_interface_name(),
            "Shadowsocks ADTP eBPF and TUN Fake-TCP transports use driver-iface or tun-name instead of interface-name"
        );
        adtp_cfg.bind = adtp_cfg.bind.with_interface(Some(iface));
    }
    if adtp_cfg.bind.routing_mark.is_none_or(|m| m == 0) {
        adtp_cfg.bind.routing_mark = (fallback_mark != 0).then_some(fallback_mark);
    }
    adtp_cfg.validate()?;
    Ok(adtp_cfg)
}

fn prepare_adtp_server_config(
    adtp_cfg: calibox_adtp::ServerConfig,
    listen: SocketAddr,
    interface: Option<&str>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<calibox_adtp::ServerConfig> {
    prepare_adtp_server_config_with_mark(
        adtp_cfg,
        listen,
        interface,
        adtp_perf,
        calibox_transport::net::routing_mark(),
    )
}

fn build_adtp_pool_for_addr(
    adtp_cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Arc<calibox_adtp::ClientPool>> {
    let adtp_cfg = prepare_adtp_client_config(adtp_cfg, server_addr, bind)?;
    let pool = if !bind.is_empty() && adtp_cfg.carrier == calibox_adtp::CarrierKind::Udp {
        let raw =
            calibox_transport::net::udp_socket_with_bind(adtp_cfg.server_addr.is_ipv4(), bind)?;
        if adtp_cfg.sockets <= 1
            && adtp_cfg.hop_interval_sec == 0
            && adtp_cfg.max_pool_connections <= 1
        {
            calibox_transport::net::tune_udp_socket(&raw, 2 * 1024 * 1024);
            let socket = tokio::net::UdpSocket::from_std(raw)?;
            let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(socket));
            calibox_adtp::ClientPool::with_carrier(adtp_cfg, carrier)?
        } else {
            drop(raw);
            calibox_adtp::ClientPool::new(adtp_cfg)?
        }
    } else {
        calibox_adtp::ClientPool::new(adtp_cfg)?
    };
    Ok(Arc::new(pool))
}

struct Endpoint {
    context: SharedContext,
    config: ServerConfig,
    custom_cipher: Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
    tfo: bool,
    client_plugin: plugin::ClientPlugin,
    adtp: Option<AdtpOutbound>,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    bind: calibox_transport::net::BindOptions,
}

impl Endpoint {
    #[allow(clippy::too_many_arguments)]
    fn new(
        role: ServerType,
        config: ServerConfig,
        custom_cipher: Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
        tfo: bool,
        client_plugin: plugin::ClientPlugin,
        adtp: Option<AdtpOutbound>,
        dialer: Option<calibox_transport::Dialer>,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Arc<Self> {
        Self::new_with_bind(
            role,
            config,
            custom_cipher,
            tfo,
            client_plugin,
            adtp,
            dialer,
            resolver,
            calibox_transport::net::BindOptions::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_bind(
        role: ServerType,
        config: ServerConfig,
        custom_cipher: Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
        tfo: bool,
        client_plugin: plugin::ClientPlugin,
        adtp: Option<AdtpOutbound>,
        dialer: Option<calibox_transport::Dialer>,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
        bind: calibox_transport::net::BindOptions,
    ) -> Arc<Self> {
        let mut context = Context::new(role);
        context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        Arc::new(Self {
            context: Arc::new(context),
            config,
            custom_cipher,
            tfo,
            client_plugin,
            adtp,
            dialer,
            resolver,
            bind,
        })
    }

    async fn resolve_adtp_pool(
        &self,
        host: &str,
        port: u16,
        base_cfg: &calibox_adtp::ClientConfig,
        cached: &tokio::sync::Mutex<Option<CachedAdtpPool>>,
        force_refresh: bool,
    ) -> Result<Arc<calibox_adtp::ClientPool>> {
        if !force_refresh {
            let guard = cached.lock().await;
            if let Some(entry) = guard.as_ref()
                && entry.resolved_at.elapsed() < ADTP_DNS_TTL
            {
                return Ok(entry.pool.clone());
            }
        }
        let addresses =
            calibox_transport::net::resolve_host(host, port, self.resolver.as_deref()).await?;
        let filtered = if self.bind.is_empty() {
            addresses
        } else {
            self.bind.filter_addresses(&addresses)?
        };
        let target = *filtered
            .first()
            .ok_or_else(|| anyhow!("failed to resolve ADTP host {host}:{port}"))?;

        let mut guard = cached.lock().await;
        if let Some(entry) = guard.as_mut()
            && entry.addr == target
        {
            entry.resolved_at = std::time::Instant::now();
            return Ok(entry.pool.clone());
        }
        let pool = build_adtp_pool_for_addr(base_cfg.clone(), target, &self.bind)?;
        *guard = Some(CachedAdtpPool {
            addr: target,
            resolved_at: std::time::Instant::now(),
            pool: pool.clone(),
        });
        Ok(pool)
    }

    pub(crate) async fn open_adtp_stream(&self) -> Result<Option<calibox_adtp::AdtpStream>> {
        let Some(adtp) = &self.adtp else {
            return Ok(None);
        };
        match adtp {
            AdtpOutbound::Static(pool) => Ok(Some(pool.open_stream().await?)),
            AdtpOutbound::Dynamic {
                host,
                port,
                base_cfg,
                cached,
            } => {
                let pool = self
                    .resolve_adtp_pool(host, *port, base_cfg, cached, false)
                    .await?;
                match pool.open_stream().await {
                    Ok(s) => Ok(Some(s)),
                    Err(first_err) => {
                        let refreshed = self
                            .resolve_adtp_pool(host, *port, base_cfg, cached, true)
                            .await?;
                        if Arc::ptr_eq(&pool, &refreshed) {
                            Err(first_err.into())
                        } else {
                            Ok(Some(refreshed.open_stream().await?))
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn get_adtp_connection(&self) -> Result<Option<calibox_adtp::AdtpConnection>> {
        let Some(adtp) = &self.adtp else {
            return Ok(None);
        };
        match adtp {
            AdtpOutbound::Static(pool) => Ok(Some(pool.get_connection().await?)),
            AdtpOutbound::Dynamic {
                host,
                port,
                base_cfg,
                cached,
            } => {
                let pool = self
                    .resolve_adtp_pool(host, *port, base_cfg, cached, false)
                    .await?;
                match pool.get_connection().await {
                    Ok(c) => Ok(Some(c)),
                    Err(first_err) => {
                        let refreshed = self
                            .resolve_adtp_pool(host, *port, base_cfg, cached, true)
                            .await?;
                        if Arc::ptr_eq(&pool, &refreshed) {
                            Err(first_err.into())
                        } else {
                            Ok(Some(refreshed.get_connection().await?))
                        }
                    }
                }
            }
        }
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
    prepare_with_perf(listen, name, kind, config, handler, None).await
}

pub async fn prepare_with_perf(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    prepare_with_options(listen, name, kind, config, None, handler, adtp_perf).await
}

pub async fn prepare_with_options(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    let (server, custom_cipher) =
        server_config(kind, listen.into(), &config.cipher, &config.password, false)?;
    let (server_plugin, adtp_inbound_cfg) = match config.transport.kind {
        SsTransport::Tcp {
            config: EmptyTransportConfig {},
        } => (plugin::ServerPlugin::None, None),
        SsTransport::TcpPlugObfs { config: opts } => {
            (plugin::build_server_obfs(opts.as_ref())?, None)
        }
        SsTransport::WsPlugV2ray { config: opts } => {
            (plugin::build_server_v2ray(opts.as_ref())?, None)
        }
        SsTransport::TcpPlugSip003 { config: sip } => (
            plugin::build_server_sip003(&sip.plugin, sip.opts.as_ref())?,
            None,
        ),
        SsTransport::AdtpUdp { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::Udp;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpUdpQuic { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::UdpQuic;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpUdpObfs { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::UdpObfs;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpDriver { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpDriver;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpTun { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpTun;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpRaw { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpRaw;
            (plugin::ServerPlugin::None, Some(cfg))
        }
    };
    ensure!(
        !server_plugin.is_external() || interface.is_none(),
        "external SIP003 plugin does not support interface-name"
    );
    let endpoint = Endpoint::new(
        ServerType::Server,
        server,
        custom_cipher,
        config.transport.tfo,
        plugin::ClientPlugin::None,
        None,
        None,
        None,
    );

    let (listener, udp, external_guard) = match adtp_inbound_cfg {
        Some(adtp_cfg) => {
            let adtp_cfg = prepare_adtp_server_config(*adtp_cfg, listen, interface, adtp_perf)?;
            let adtp_listener = if let Some(iface) = interface {
                let std_udp = calibox_transport::net::std_udp_listener_with_interface(
                    listen,
                    false,
                    Some(iface),
                )?;
                calibox_transport::net::tune_udp_socket(&std_udp, 2 * 1024 * 1024);
                let udp = tokio::net::UdpSocket::from_std(std_udp)?;
                let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(udp));
                calibox_adtp::Listener::with_carrier(adtp_cfg, carrier)?
            } else {
                calibox_adtp::Listener::bind(adtp_cfg).await?
            };
            // ADTP owns the outer carrier port; UDP traffic is served via UoT over ADTP streams.
            (tcp::SsListener::Adtp(adtp_listener), None, None)
        }
        None => {
            let (listener, udp_bind_addr, external_guard) = if server_plugin.is_external() {
                let internal_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                let listener =
                    tfo::bind_listener(internal_listen, config.transport.tfo, None).await?;
                let internal_addr = listener.local_addr()?;
                let guard = server_plugin.spawn_external(listen, internal_addr)?;
                (listener, listen, guard)
            } else {
                let listener = tfo::bind_listener(listen, config.transport.tfo, interface).await?;
                let addr = listener.local_addr()?;
                (listener, addr, None)
            };
            let udp = if config.udp {
                Some(calibox_transport::net::bind_udp_with_interface(
                    udp_bind_addr,
                    interface,
                )?)
            } else {
                None
            };
            (tcp::SsListener::Tcp(listener), udp, external_guard)
        }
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
    udp_pool: Arc<udp::Pool>,
}

pub fn outbound(kind: &str, config: Proxy) -> Result<Arc<dyn Handler>> {
    outbound_with_dialer(kind, config, None)
}

pub fn outbound_with_dialer(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
) -> Result<Arc<dyn Handler>> {
    outbound_with_resolver(kind, config, dialer, None)
}

pub fn outbound_with_resolver(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
) -> Result<Arc<dyn Handler>> {
    outbound_with_perf(kind, config, dialer, resolver, None)
}

pub fn outbound_with_perf(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<Arc<dyn Handler>> {
    outbound_with_options(
        kind,
        config,
        dialer,
        resolver,
        adtp_perf,
        calibox_transport::net::BindOptions::default(),
    )
}

pub fn outbound_with_options(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
    bind: calibox_transport::net::BindOptions,
) -> Result<Arc<dyn Handler>> {
    Ok(Arc::new(build_client(
        kind, config, dialer, resolver, adtp_perf, bind,
    )?))
}

fn build_client(
    kind: &str,
    config: Proxy,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
    bind: calibox_transport::net::BindOptions,
) -> Result<Client> {
    check_target(&config.server, config.port)?;
    let uses_adtp = config.transport.kind.is_adtp();
    if uses_adtp {
        ensure!(
            dialer.is_none(),
            "Shadowsocks over ADTP does not support dialer-proxy"
        );
    }
    let uot_version = if uses_adtp && config.udp {
        match &config.udp_over_tcp {
            UdpOverTcp::Disabled => {
                if let Some(ver) = config.udp_over_tcp_version {
                    ensure!(matches!(ver, 1 | 2), "invalid udp-over-tcp version");
                    Some(ver)
                } else {
                    None
                }
            }
            UdpOverTcp::Bool(false) => None,
            UdpOverTcp::Config(cfg) if !cfg.enabled => None,
            _ => config.udp_over_tcp.resolve(config.udp_over_tcp_version)?,
        }
    } else {
        config.udp_over_tcp.resolve(config.udp_over_tcp_version)?
    };
    let (client_plugin, adtp_outbound_cfg) = match config.transport.kind {
        SsTransport::Tcp {
            config: EmptyTransportConfig {},
        } => (plugin::ClientPlugin::None, None),
        SsTransport::TcpPlugObfs { config: opts } => (
            plugin::build_client_obfs(opts.as_ref(), &config.server, config.port)?,
            None,
        ),
        SsTransport::WsPlugV2ray { config: opts } => (
            plugin::build_client_v2ray(opts.as_ref(), &config.server)?,
            None,
        ),
        SsTransport::TcpPlugSip003 { config: sip } => (
            plugin::build_client_sip003(
                &sip.plugin,
                sip.opts.as_ref(),
                &config.server,
                config.port,
                dialer.is_some(),
            )?,
            None,
        ),
        SsTransport::AdtpUdp { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::Udp;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpUdpQuic { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::UdpQuic;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpUdpObfs { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::UdpObfs;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpDriver { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpDriver;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpTun { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpTun;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpRaw { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpRaw;
            (plugin::ClientPlugin::None, Some(cfg))
        }
    };
    ensure!(
        !client_plugin.is_external() || bind.is_empty(),
        "external SIP003 plugin does not support interface-name or bind-address"
    );
    let adtp = match adtp_outbound_cfg {
        Some(mut adtp_cfg) => {
            if let Some(perf) = adtp_perf {
                adtp_cfg.perf.inherit_defaults_from(perf);
                adtp_cfg.perf.validate()?;
            }
            adtp_cfg.bind = bind.clone();
            let default_addr = calibox_adtp::ClientConfig::default().server_addr;
            if adtp_cfg.server_addr != default_addr {
                let explicit_addr = adtp_cfg.server_addr;
                Some(AdtpOutbound::Static(build_adtp_pool_for_addr(
                    *adtp_cfg,
                    explicit_addr,
                    &bind,
                )?))
            } else if let Ok(ip) = config.server.parse::<IpAddr>() {
                Some(AdtpOutbound::Static(build_adtp_pool_for_addr(
                    *adtp_cfg,
                    SocketAddr::new(ip, config.port),
                    &bind,
                )?))
            } else {
                if bind.interface.is_some() {
                    ensure!(
                        adtp_cfg.carrier.supports_interface_name(),
                        "Shadowsocks ADTP eBPF and TUN Fake-TCP transports use driver-iface or tun-name instead of interface-name"
                    );
                }
                let mut check_cfg = (*adtp_cfg).clone();
                check_cfg.server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.port));
                check_cfg.validate()?;
                Some(AdtpOutbound::Dynamic {
                    host: config.server.clone(),
                    port: config.port,
                    base_cfg: adtp_cfg,
                    cached: tokio::sync::Mutex::new(None),
                })
            }
        }
        None => None,
    };
    let addr = ServerAddr::from((config.server, config.port));
    let (server, custom_cipher) =
        server_config(kind, addr, &config.cipher, &config.password, true)?;
    Ok(Client {
        endpoint: Endpoint::new_with_bind(
            ServerType::Local,
            server,
            custom_cipher,
            config.transport.tfo,
            client_plugin,
            adtp,
            dialer,
            resolver,
            bind,
        ),
        udp: config.udp,
        uot_version,
        udp_pool: Arc::new(udp::Pool::default()),
    })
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
        let source = (flow.inbound.clone(), flow.user, flow.source);
        let addr = destination(flow)?;
        let session = if let Some(version) = self.uot_version {
            timeout(SETUP_TIMEOUT, uot::connect(&self.endpoint, addr, version)).await??
        } else {
            timeout(
                SETUP_TIMEOUT,
                self.udp_pool.associate(self.endpoint.clone(), source, addr),
            )
            .await??
        };
        Ok(Some(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    struct NoopHandler;

    #[async_trait]
    impl Handler for NoopHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            bail!("noop")
        }

        async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn h11_ss_adtp_perf_inherit_rejects_inverted_windows_on_inbound_and_outbound() {
        use calibox_adtp::{AdtpPerf, PerfProfile};

        let ss_key = base64::engine::general_purpose::STANDARD.encode([0x33u8; 16]);
        let psk = "44".repeat(32);
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // Case 1: global max-throughput (stream_window=4 MiB) + small node conn-window (2 MiB)
        let global_max = AdtpPerf::from_profile(PerfProfile::MaxThroughput);
        let inb_small_conn: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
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
            prepare_with_perf(
                listen,
                "ss-in".into(),
                "ss2022",
                inb_small_conn,
                Arc::new(NoopHandler),
                Some(global_max),
            )
            .await
            .is_err(),
            "SS inbound must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
        );

        for server in ["127.0.0.1", "adtp.example.test"] {
            let out_small_conn: Proxy = serde_json::from_value(serde_json::json!({
                "server": server,
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": ss_key,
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
                outbound_with_perf("ss2022", out_small_conn, None, None, Some(global_max)).is_err(),
                "SS outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
            );
        }

        // Case 2: global low-memory (conn_window=1 MiB) + large node stream-window (2 MiB)
        let global_low = AdtpPerf::from_profile(PerfProfile::LowMemory);
        let inb_large_stream: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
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
            prepare_with_perf(
                listen,
                "ss-in".into(),
                "ss2022",
                inb_large_stream,
                Arc::new(NoopHandler),
                Some(global_low),
            )
            .await
            .is_err(),
            "SS inbound must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
        );

        for server in ["127.0.0.1", "adtp.example.test"] {
            let out_large_stream: Proxy = serde_json::from_value(serde_json::json!({
                "server": server,
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": ss_key,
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
                outbound_with_perf("ss2022", out_large_stream, None, None, Some(global_low))
                    .is_err(),
                "SS outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
            );
        }
    }

    #[tokio::test]
    async fn m4_ss_tfo_bind_listener_works_cleanly_with_tfo_false() -> Result<()> {
        let listener =
            tfo::bind_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), false, None).await?;
        let addr = listener.local_addr()?;
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(addr.port(), 0);

        let connect_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, (server, _)) = tokio::try_join!(connect_fut, accept_fut)?;
        assert_eq!(client.peer_addr()?, addr);
        assert_eq!(server.local_addr()?, addr);
        Ok(())
    }

    #[test]
    fn l2_ss_adtp_preserves_bind_options_across_static_dynamic_and_inbound() -> Result<()> {
        use calibox_transport::net::BindOptions;

        let ss_key = base64::engine::general_purpose::STANDARD.encode([0x33u8; 16]);
        let psk = "55".repeat(32);

        // 1. Static sync outbound config helper preserves interface + routing_mark
        let udp_bind = BindOptions::default()
            .with_interface(Some("eth0"))
            .with_routing_mark(Some(0x2468));
        let mut udp_cfg = calibox_adtp::ClientConfig::default();
        udp_cfg.carrier = calibox_adtp::CarrierKind::Udp;
        let prepared_static = prepare_adtp_client_config(
            udp_cfg,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            &udp_bind,
        )?;
        assert_eq!(prepared_static.carrier_options().bind, udp_bind);

        // 2. Static sync outbound (UDP with ONLY routing_mark, interface = None) must invoke udp_socket_with_bind
        let static_udp_proxy: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "transport": {
                "type": "adtp-udp",
                "config": { "psk": psk }
            }
        }))?;
        let mark_only = BindOptions::default().with_routing_mark(Some(0x1234));
        match build_client(
            "ss2022",
            static_udp_proxy,
            None,
            None,
            None,
            mark_only.clone(),
        ) {
            Ok(_) => {}
            Err(err) => {
                // Unprivileged Linux returns EPERM from SO_MARK inside udp_socket_with_bind,
                // confirming udp_socket_with_bind was invoked even with interface = None.
                let io_err = err.downcast_ref::<std::io::Error>();
                assert_eq!(
                    io_err.map(std::io::Error::kind),
                    Some(std::io::ErrorKind::PermissionDenied),
                    "unexpected error when binding SS ADTP UDP with routing_mark only: {err:#}"
                );
            }
        }

        // 3. Static sync outbound (Fake-TCP mimic with routing_mark + ipv4) succeeds and preserves bind
        let static_mimic_proxy: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "transport": {
                "type": "adtp-ftcp-driver",
                "config": { "psk": psk }
            }
        }))?;
        let mimic_bind = BindOptions::default()
            .with_ips(Some(Ipv4Addr::LOCALHOST), None)
            .with_routing_mark(Some(0x1357));
        let client_static = build_client(
            "ss2022",
            static_mimic_proxy,
            None,
            None,
            None,
            mimic_bind.clone(),
        )?;
        assert!(matches!(
            client_static.endpoint.adtp,
            Some(AdtpOutbound::Static(_))
        ));
        assert_eq!(client_static.endpoint.bind, mimic_bind);

        // 4. Dynamic async outbound (hostname + interface + routing_mark) preserves bind in base_cfg
        let dyn_udp_proxy: Proxy = serde_json::from_value(serde_json::json!({
            "server": "adtp.example.test",
            "port": 443,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "transport": {
                "type": "adtp-udp",
                "config": { "psk": psk }
            }
        }))?;
        let client_dyn = build_client("ss2022", dyn_udp_proxy, None, None, None, udp_bind.clone())?;
        let Some(AdtpOutbound::Dynamic { base_cfg, .. }) = &client_dyn.endpoint.adtp else {
            panic!("expected dynamic ADTP outbound");
        };
        assert_eq!(base_cfg.carrier_options().bind, udp_bind);
        let prepared_dyn = prepare_adtp_client_config(
            (**base_cfg).clone(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            &client_dyn.endpoint.bind,
        )?;
        assert_eq!(prepared_dyn.carrier_options().bind, udp_bind);

        // 5. Inbound ServerConfig (interface + non-zero routing_mark fallback)
        let mut srv_base = calibox_adtp::ServerConfig::default();
        srv_base.carrier = calibox_adtp::CarrierKind::Udp;
        let listen: SocketAddr = "127.0.0.1:8443".parse()?;
        let prepared_srv = prepare_adtp_server_config_with_mark(
            srv_base.clone(),
            listen,
            Some("eth0"),
            None,
            0x4242,
        )?;
        assert_eq!(prepared_srv.listen_addr, listen);
        assert_eq!(
            prepared_srv.carrier_options().bind.interface.as_deref(),
            Some("eth0")
        );
        assert_eq!(
            prepared_srv.carrier_options().bind.routing_mark,
            Some(0x4242)
        );

        let prepared_srv_zero =
            prepare_adtp_server_config_with_mark(srv_base, listen, None, None, 0)?;
        assert_eq!(prepared_srv_zero.carrier_options().bind.interface, None);
        assert_eq!(prepared_srv_zero.carrier_options().bind.routing_mark, None);

        // Fake-TCP inbound rejects interface-name and preserves fallback routing_mark
        let mut mimic_srv = calibox_adtp::ServerConfig::default();
        mimic_srv.carrier = calibox_adtp::CarrierKind::FtcpDriver;
        assert!(
            prepare_adtp_server_config_with_mark(mimic_srv.clone(), listen, Some("eth0"), None, 0)
                .is_err()
        );
        let prepared_mimic_srv =
            prepare_adtp_server_config_with_mark(mimic_srv, listen, None, None, 0x7777)?;
        assert_eq!(
            prepared_mimic_srv.carrier_options().bind.routing_mark,
            Some(0x7777)
        );

        // The raw-socket carrier has no device option of its own and takes interface-name
        let transport: SsTransport<calibox_adtp::ClientConfig> =
            serde_json::from_value(serde_json::json!({ "type": "adtp-ftcp-raw" }))?;
        assert_eq!(
            transport.adtp_carrier(),
            Some(calibox_adtp::CarrierKind::FtcpRaw)
        );
        let mut raw_srv = calibox_adtp::ServerConfig::default();
        raw_srv.carrier = calibox_adtp::CarrierKind::FtcpRaw;
        let prepared_raw_srv =
            prepare_adtp_server_config_with_mark(raw_srv, listen, Some("eth0"), None, 0)?;
        assert_eq!(
            prepared_raw_srv.carrier_options().bind.interface.as_deref(),
            Some("eth0")
        );
        Ok(())
    }
}
