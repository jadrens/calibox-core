//! Cross-platform TUN (Linux, macOS utun, Windows Wintun) and Android VpnService ingress.

use std::sync::Arc;

use anyhow::Result;
use calibox_transport::Handler;
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod inherited;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
mod redirect;
#[cfg(target_os = "linux")]
mod routes;
mod stack;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use inherited::{prepare_fd, serve_fd};

/// Selects how packets delivered by the TUN device become Handler calls.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    #[default]
    Smoltcp,
    System,
    Mixed,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub device: String,
    pub stack: Stack,
    /// Interface MTU (default 1500; minimum 576 for IPv4-only, 1280 when IPv6 is configured).
    pub mtu: u16,
    /// Local interface addresses in CIDR notation, including the host bits.
    pub addresses: Vec<String>,
    pub auto_route: bool,
    /// Linux nftables/iptables TCP transparent redirect to a local listener.
    pub auto_redirect: bool,
    /// Enforce strict TUN routing (blocks unconfigured IP family and disables unmarked resolver bypass).
    pub strict_route: bool,
    pub route_exclude_address: Vec<String>,
    /// Interfaces excluded from auto-route and auto-redirect (e.g. hotspot/tethering interfaces).
    pub exclude_interface: Vec<String>,
    /// UIDs excluded from auto-route and auto-redirect.
    pub exclude_uid: Vec<u32>,
    /// UID ranges (`start:end` or `start-end`) excluded from auto-route and auto-redirect.
    pub exclude_uid_range: Vec<String>,
    pub routing_mark: u32,
    /// Enable Endpoint-Independent NAT (Fullcone) reply peer rewriting on TUN UDP sessions.
    pub endpoint_independent_nat: bool,
    /// Respond to ICMPv4/ICMPv6 Echo Requests in-stack (default true).
    pub icmp: bool,
    /// Maximum concurrent TCP sessions (0 = unlimited; default 8192).
    pub max_tcp_sessions: usize,
    /// Maximum concurrent UDP sessions (0 = unlimited; default 2048).
    pub max_udp_sessions: usize,
}

impl Config {
    pub fn addresses(&self) -> Result<Vec<std::net::IpAddr>> {
        #[cfg(target_os = "linux")]
        {
            Ok(linux::validate(self)?
                .into_iter()
                .map(|a| a.addr())
                .collect())
        }
        #[cfg(target_os = "macos")]
        {
            Ok(macos::validate(self)?
                .into_iter()
                .map(|a| a.addr())
                .collect())
        }
        #[cfg(target_os = "windows")]
        {
            Ok(windows::validate(self)?
                .into_iter()
                .map(|a| a.addr())
                .collect())
        }
        #[cfg(target_os = "android")]
        {
            let addresses = self
                .addresses
                .iter()
                .map(|s| {
                    let ip = s.parse::<ipnet::IpNet>()?.addr();
                    anyhow::ensure!(
                        !ip.is_unspecified() && !ip.is_multicast(),
                        "invalid TUN address"
                    );
                    Ok(ip)
                })
                .collect::<Result<Vec<_>>>()?;
            let minimum = if addresses.iter().any(std::net::IpAddr::is_ipv6) {
                1280
            } else {
                576
            };
            anyhow::ensure!(self.mtu >= minimum, "invalid TUN mtu (minimum {minimum})");
            Ok(addresses)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows",
            target_os = "android"
        )))]
        anyhow::bail!("unsupported TUN platform")
    }
}

impl Default for Config {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        let device = "utun".into();
        #[cfg(not(target_os = "macos"))]
        let device = "calibox0".into();
        Self {
            device,
            stack: Stack::default(),
            mtu: stack::DEFAULT_MTU,
            addresses: vec!["172.19.0.1/32".into()],
            auto_route: false,
            auto_redirect: false,
            strict_route: false,
            route_exclude_address: Vec::new(),
            exclude_interface: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            routing_mark: 2022,
            endpoint_independent_nat: false,
            icmp: true,
            max_tcp_sessions: stack::DEFAULT_MAX_TCP,
            max_udp_sessions: stack::DEFAULT_MAX_UDP,
        }
    }
}

/// Run until the device or stack fails. Dropping this future stops the ingress.
pub async fn serve(config: Config, inbound: String, handler: Arc<dyn Handler>) -> Result<()> {
    prepare(config, inbound, handler).await?.await
}

pub type Service = std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>;

pub async fn prepare(
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<Service> {
    #[cfg(target_os = "linux")]
    {
        let device = linux::open(&config).await?;
        if config.auto_route || config.auto_redirect {
            anyhow::ensure!(
                calibox_transport::net::routing_mark() == config.routing_mark,
                "missing egress routing mark"
            );
        }
        let routes = routes::Routes::install(&config)?;
        let redirect = redirect::Redirect::install(&config)?;
        tracing::info!(
            device = %config.device,
            mtu = config.mtu,
            stack = ?config.stack,
            auto_route = config.auto_route,
            auto_redirect = config.auto_redirect,
            strict_route = config.strict_route,
            endpoint_independent_nat = config.endpoint_independent_nat,
            "TUN started"
        );
        let dispatcher = Arc::new(stack::Dispatcher::new(
            inbound,
            handler,
            config.max_tcp_sessions,
        ));
        Ok(Box::pin(async move {
            let _routes_guard = routes;
            if let Some(redirect) = redirect {
                tokio::select! {
                    r = stack::run_with_dispatcher(&device, config, dispatcher.clone()) => r,
                    r = redirect.serve(dispatcher) => r,
                }
            } else {
                stack::run_with_dispatcher(&device, config, dispatcher).await
            }
        }))
    }
    #[cfg(target_os = "macos")]
    {
        let (device, ifname) = macos::open(&config).await?;
        let routes = macos::Routes::install(&config, &ifname)?;
        tracing::info!(
            device = %ifname,
            mtu = config.mtu,
            stack = ?config.stack,
            auto_route = config.auto_route,
            "macOS utun started"
        );
        Ok(Box::pin(async move {
            let _routes_guard = routes;
            stack::run(&device, config, inbound, handler).await
        }))
    }
    #[cfg(target_os = "windows")]
    {
        let device = windows::open(&config).await?;
        let routes = windows::Routes::install(&config, &device)?;
        tracing::info!(
            device = %config.device,
            mtu = config.mtu,
            stack = ?config.stack,
            auto_route = config.auto_route,
            "Windows Wintun started"
        );
        Ok(Box::pin(async move {
            let _routes_guard = routes;
            stack::run(&device, config, inbound, handler).await
        }))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (config, inbound, handler);
        anyhow::bail!("TUN is supported on Linux, macOS (utun), and Windows (Wintun)")
    }
}
