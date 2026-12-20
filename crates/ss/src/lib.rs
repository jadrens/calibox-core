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
    AdtpFtcpMimic {
        #[serde(default)]
        config: Box<T>,
    },
    AdtpFtcpTun {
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
            Self::AdtpFtcpMimic { .. } => Some(calibox_adtp::CarrierKind::FtcpMimic),
            Self::AdtpFtcpTun { .. } => Some(calibox_adtp::CarrierKind::FtcpTun),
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
    #[serde(default, rename = "enable-tfo")]
    pub tfo: bool,
    #[serde(default)]
    pub transport: SsTransport<calibox_adtp::ServerConfig>,
}

impl Inbound {
    pub fn uses_external_sip003(&self) -> bool {
        self.transport.is_external_sip003()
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
    #[serde(default, rename = "enable-tfo")]
    pub tfo: bool,
    #[serde(default)]
    pub transport: SsTransport<calibox_adtp::ClientConfig>,
    #[serde(default)]
    pub udp_over_tcp: UdpOverTcp,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
}

type ResolvedServerConfig = (ServerConfig, Option<(custom_cipher::CustomCipherKind, [u8; 32])>);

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
    server_config(kind, placeholder.into(), &config.cipher, &config.password, false)?;
    match &config.transport {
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
        | SsTransport::AdtpFtcpMimic { config: adtp_cfg }
        | SsTransport::AdtpFtcpTun { config: adtp_cfg } => {
            let mut cfg = (**adtp_cfg).clone();
            cfg.carrier = config.transport.adtp_carrier().unwrap();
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

fn build_adtp_pool_for_addr(
    mut adtp_cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Arc<calibox_adtp::ClientPool>> {
    adtp_cfg.server_addr = server_addr;
    let pool = if !bind.is_empty() {
        let is_v4 = adtp_cfg.server_addr.is_ipv4();
        let local_addr = bind.local_udp_addr(is_v4)?;
        if adtp_cfg.bind_addr.is_none() {
            adtp_cfg.bind_addr = Some(local_addr);
        }
        if bind.interface.is_some() {
            ensure!(
                adtp_cfg.carrier == calibox_adtp::CarrierKind::Udp,
                "Shadowsocks ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
            );
            let raw = calibox_transport::net::udp_socket_with_bind(is_v4, bind)?;
            calibox_transport::net::tune_udp_socket(&raw, 2 * 1024 * 1024);
            let socket = tokio::net::UdpSocket::from_std(raw)?;
            let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(socket));
            calibox_adtp::ClientPool::with_carrier(adtp_cfg, carrier)?
        } else {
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
    let (server_plugin, adtp_inbound_cfg) = match config.transport {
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
        SsTransport::AdtpFtcpMimic { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpMimic;
            (plugin::ServerPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpTun { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpTun;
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
        config.tfo,
        plugin::ClientPlugin::None,
        None,
        None,
        None,
    );

    let (listener, udp, external_guard) = match adtp_inbound_cfg {
        Some(mut adtp_cfg) => {
            adtp_cfg.listen_addr = listen;
            if let Some(perf) = adtp_perf {
                adtp_cfg.perf.inherit_defaults_from(perf);
            }
            let adtp_listener = if let Some(iface) = interface {
                ensure!(
                    adtp_cfg.carrier == calibox_adtp::CarrierKind::Udp,
                    "Shadowsocks ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
                );
                let std_udp =
                    calibox_transport::net::std_udp_listener_with_interface(listen, false, Some(iface))?;
                calibox_transport::net::tune_udp_socket(&std_udp, 2 * 1024 * 1024);
                let udp = tokio::net::UdpSocket::from_std(std_udp)?;
                let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(udp));
                calibox_adtp::Listener::with_carrier(*adtp_cfg, carrier)?
            } else {
                calibox_adtp::Listener::bind(*adtp_cfg).await?
            };
            // ADTP owns the outer carrier port; UDP traffic is served via UoT over ADTP streams.
            (tcp::SsListener::Adtp(adtp_listener), None, None)
        }
        None => {
            let (listener, udp_bind_addr, external_guard) = if server_plugin.is_external() {
                let internal_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                let listener = tfo::bind_listener(internal_listen, config.tfo, None).await?;
                let internal_addr = listener.local_addr()?;
                let guard = server_plugin.spawn_external(listen, internal_addr)?;
                (listener, listen, guard)
            } else {
                let listener = tfo::bind_listener(listen, config.tfo, interface).await?;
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
    check_target(&config.server, config.port)?;
    let uses_adtp = config.transport.is_adtp();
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
                    Some(2)
                }
            }
            UdpOverTcp::Bool(false) => {
                bail!("Shadowsocks over ADTP requires udp-over-tcp when enable-udp is true")
            }
            UdpOverTcp::Config(cfg) if !cfg.enabled => {
                bail!("Shadowsocks over ADTP requires udp-over-tcp when enable-udp is true")
            }
            _ => config.udp_over_tcp.resolve(config.udp_over_tcp_version)?,
        }
    } else {
        config.udp_over_tcp.resolve(config.udp_over_tcp_version)?
    };
    let (client_plugin, adtp_outbound_cfg) = match config.transport {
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
        SsTransport::AdtpFtcpMimic { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpMimic;
            (plugin::ClientPlugin::None, Some(cfg))
        }
        SsTransport::AdtpFtcpTun { config: mut cfg } => {
            cfg.carrier = calibox_adtp::CarrierKind::FtcpTun;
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
            }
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
                        adtp_cfg.carrier == calibox_adtp::CarrierKind::Udp,
                        "Shadowsocks ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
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
    let (server, custom_cipher) = server_config(kind, addr, &config.cipher, &config.password, true)?;
    Ok(Arc::new(Client {
        endpoint: Endpoint::new_with_bind(
            ServerType::Local,
            server,
            custom_cipher,
            config.tfo,
            client_plugin,
            adtp,
            dialer,
            resolver,
            bind,
        ),
        udp: config.udp,
        uot_version,
        udp_pool: Arc::new(udp::Pool::default()),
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
        let source = (flow.inbound.clone(), flow.user, flow.source);
        let addr = destination(flow)?;
        let session = if let Some(version) = self.uot_version {
            timeout(SETUP_TIMEOUT, uot::connect(&self.endpoint, addr, version)).await??
        } else {
            timeout(
                SETUP_TIMEOUT,
                self.udp_pool
                    .associate(self.endpoint.clone(), source, addr),
            )
            .await??
        };
        Ok(Some(session))
    }
}
