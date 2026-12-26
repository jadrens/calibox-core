//! Cross-platform TUN (Linux, macOS utun, Windows Wintun) and Android VpnService ingress.

use std::sync::Arc;

use anyhow::Result;
use calibox_transport::Handler;
use serde::{Deserialize, Serialize};

pub mod checksum;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod inherited;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netlink;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod nft;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
mod outbound;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod redirect;
#[cfg(target_os = "linux")]
mod resolved;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod routes;
pub mod segments;
mod stack;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
mod windows_wfp;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use inherited::{prepare_fd, serve_fd};
pub use stack::{PacketDevice, run as run_device};

/// Reusable Linux TUN handle cache allowing zero-teardown link preservation across hot reloads.
#[derive(Default)]
pub struct TunCache {
    #[cfg(target_os = "linux")]
    inner: linux::parking_lot_like::Slot,
}

impl TunCache {
    pub fn clear(&self) {
        #[cfg(target_os = "linux")]
        self.inner.clear();
    }
}

/// Controls how TUN handles inbound ICMPv4/ICMPv6 Echo Requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ForwardIcmp {
    /// Drop ICMP Echo Requests silently (`"blackhole"` or `"none"`).
    #[default]
    Blackhole,
    /// Synthesize Echo Replies in-stack with `ttl = 64` (`"local"`).
    Local,
    /// Send real ICMP Echo directly from local host (bypassing TUN via `routing-mark`, unmapping Fake-IPs).
    Direct,
    /// Send real ICMP Echo directly bound to the named network interface (`SO_BINDTODEVICE`).
    Device(String),
}

pub(crate) fn valid_icmp_interface_name(name: &str) -> bool {
    #[cfg(unix)]
    {
        (1..=15).contains(&name.len())
            && !matches!(name, "." | "..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.@".contains(&b))
            && !name.contains(char::is_whitespace)
    }
    #[cfg(not(unix))]
    {
        !matches!(name, "." | "..")
            && !name.chars().any(char::is_control)
            && calibox_transport::net::validate_interface_name(name).is_ok()
    }
}

impl ForwardIcmp {
    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        if raw.eq_ignore_ascii_case("blackhole") || raw.eq_ignore_ascii_case("none") {
            Ok(Self::Blackhole)
        } else if raw.eq_ignore_ascii_case("local") {
            Ok(Self::Local)
        } else if raw.eq_ignore_ascii_case("direct") {
            Ok(Self::Direct)
        } else if valid_icmp_interface_name(raw) {
            Ok(Self::Device(raw.to_owned()))
        } else {
            Err(format!(
                "invalid forward-icmp {raw:?} (expected blackhole, none, local, direct, or a valid interface name)"
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Blackhole => "blackhole",
            Self::Local => "local",
            Self::Direct => "direct",
            Self::Device(dev) => dev.as_str(),
        }
    }
}

impl Serialize for ForwardIcmp {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ForwardIcmp {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw).map_err(serde::de::Error::custom)
    }
}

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
    #[serde(rename(deserialize = "enable-auto-route"))]
    pub auto_route: bool,
    /// Linux nf_tables TCP transparent redirect to a local listener.
    #[serde(rename(deserialize = "enable-auto-redirect"))]
    pub auto_redirect: bool,
    /// Enforce strict TUN routing (blocks unconfigured IP family so traffic cannot leak).
    #[serde(rename(deserialize = "enable-strict-route"))]
    pub strict_route: bool,
    /// Route LAN / non-default `main` subnets into TUN instead of exempting them (Linux only).
    /// Warning: exclude the gateway (e.g. `192.168.1.1/32`) via `route-exclude-address` or `exclude-interface` first.
    #[serde(rename(deserialize = "enable-auto-route-lan"))]
    pub auto_route_lan: bool,
    pub route_exclude_address: Vec<String>,
    /// Interfaces excluded from auto-route and auto-redirect (e.g. hotspot/tethering interfaces).
    pub exclude_interface: Vec<String>,
    /// UIDs excluded from auto-route and auto-redirect.
    pub exclude_uid: Vec<u32>,
    /// UID ranges (`start:end` or `start-end`) excluded from auto-route and auto-redirect.
    pub exclude_uid_range: Vec<String>,
    pub routing_mark: u32,
    /// Optional pre-opened TUN file descriptor inherited from an Android VpnService host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_descriptor: Option<i32>,
    /// Enable Endpoint-Independent NAT (Fullcone) reply peer rewriting on TUN UDP sessions.
    #[serde(rename(deserialize = "enable-endpoint-independent-nat"))]
    pub endpoint_independent_nat: bool,
    /// How TUN handles ICMPv4/ICMPv6 Echo Requests (`blackhole`/`none`, `local`, `direct`, or `<device>`).
    pub forward_icmp: ForwardIcmp,
    /// Maximum concurrent TCP sessions (0 = unlimited; default 8192).
    pub max_tcp_sessions: usize,
    /// Maximum concurrent UDP sessions (0 = unlimited; default 2048).
    pub max_udp_sessions: usize,
    /// Startup-resolved smoltcp TCP buffer unit in bytes (from `perf.tun-tcp-buffer-kb`; rx/tx allocate 2x each).
    #[serde(skip)]
    pub tcp_buffer_size: Option<u32>,
    /// Startup-resolved relay copy buffer size in bytes (from `perf.relay-buffer-kb`).
    #[serde(skip)]
    pub relay_buffer_size: Option<usize>,
    /// Startup-resolved in-flight TUN ICMP Echo concurrency limit (from `perf.tun-icmp-concurrency`).
    #[serde(skip)]
    pub icmp_concurrency: Option<usize>,
    /// Startup-resolved RFC 1071 checksum function pointer (from `perf.checksum`).
    #[serde(skip)]
    pub checksum_fn: Option<checksum::ChecksumFn>,
    /// Whether the root engine's built-in DNS server (`dns.enable`) is enabled.
    #[serde(skip)]
    pub dns_enabled: bool,
    /// Whether the root engine's built-in DNS port-53 hijack (`dns.enable && dns.enable-dns-hijack`) is enabled.
    #[serde(skip)]
    pub dns_hijack: bool,
    /// Active Fake-IP CIDR ranges from `dns.fake-ip` so `auto-redirect` never excludes Fake-IP routes.
    #[serde(skip)]
    pub fake_ip_ranges: Vec<ipnet::IpNet>,
}

impl Config {
    pub fn with_perf(
        mut self,
        tcp_buffer_size: u32,
        relay_buffer_size: usize,
        checksum_fn: checksum::ChecksumFn,
    ) -> Self {
        self.tcp_buffer_size = Some(tcp_buffer_size);
        self.relay_buffer_size = Some(relay_buffer_size);
        self.checksum_fn = Some(checksum_fn);
        self
    }

    pub fn with_icmp_concurrency(mut self, limit: usize) -> Self {
        self.icmp_concurrency = Some(limit);
        self
    }

    pub fn with_dns_enabled(mut self, enabled: bool) -> Self {
        self.dns_enabled = enabled;
        self
    }

    pub fn with_dns_hijack(mut self, enabled: bool) -> Self {
        self.dns_hijack = enabled;
        self
    }

    pub fn with_fake_ip_ranges(mut self, ranges: Vec<ipnet::IpNet>) -> Self {
        self.fake_ip_ranges = ranges;
        self
    }

    pub(crate) fn validated_nets(&self) -> Result<Vec<ipnet::IpNet>> {
        #[cfg(target_os = "linux")]
        {
            linux::validate(self)
        }
        #[cfg(target_os = "macos")]
        {
            macos::validate(self)
        }
        #[cfg(target_os = "windows")]
        {
            windows::validate(self)
        }
        #[cfg(target_os = "android")]
        {
            if self.file_descriptor.is_none() {
                return linux::validate(self);
            }
            let nets = self
                .addresses
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    use anyhow::Context;
                    let net: ipnet::IpNet = s
                        .parse()
                        .with_context(|| format!("invalid TUN CIDR at addresses[{i}]"))?;
                    anyhow::ensure!(
                        !net.addr().is_unspecified() && !net.addr().is_multicast(),
                        "invalid TUN unicast address {net}"
                    );
                    Ok(net)
                })
                .collect::<Result<Vec<_>>>()?;
            let minimum = if nets.iter().any(|n| n.addr().is_ipv6()) {
                1280
            } else {
                576
            };
            anyhow::ensure!(self.mtu >= minimum, "invalid TUN mtu (minimum {minimum})");
            if self.stack != Stack::Smoltcp {
                anyhow::ensure!(!nets.is_empty(), "system and mixed require a TUN address");
                anyhow::ensure!(
                    nets.iter().all(|n| !n.addr().is_loopback()),
                    "system and mixed require non-loopback TUN addresses"
                );
            }
            Ok(nets)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows",
            target_os = "android"
        )))]
        anyhow::bail!("unsupported TUN platform")
    }

    pub fn addresses(&self) -> Result<Vec<std::net::IpAddr>> {
        Ok(self
            .validated_nets()?
            .into_iter()
            .map(|a| a.addr())
            .collect())
    }

    /// Returns canonical TUN local addresses and non-excluded peer DNS addresses
    /// (matching `tun_dns_peers` registered with `systemd-resolved`) for port-53 interception.
    pub fn dns_intercept_ips(&self) -> std::collections::HashSet<std::net::IpAddr> {
        let nets: Vec<ipnet::IpNet> = self
            .addresses
            .iter()
            .filter_map(|raw| raw.parse::<ipnet::IpNet>().ok())
            .collect();
        let excluded: Vec<ipnet::IpNet> = self
            .route_exclude_address
            .iter()
            .filter_map(|raw| raw.parse::<ipnet::IpNet>().ok())
            .collect();
        let mut out = std::collections::HashSet::new();
        for net in &nets {
            let ip = net.addr().to_canonical();
            out.insert(ip);
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if let Some(next) = u32::from(v4).checked_add(1) {
                        out.insert(std::net::IpAddr::V4(next.into()));
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if let Some(next) = u128::from(v6).checked_add(1) {
                        out.insert(std::net::IpAddr::V6(next.into()));
                    }
                }
            }
        }
        for peer in tun_dns_peers(&nets, &excluded) {
            out.insert(peer.to_canonical());
        }
        out
    }
}

pub fn tun_dns_peers(
    addresses: &[ipnet::IpNet],
    excluded: &[ipnet::IpNet],
) -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut out = Vec::new();
    let mut has_v4 = false;
    let mut has_v6 = false;
    for &net in addresses {
        let candidate = match net {
            ipnet::IpNet::V4(v4) if !has_v4 => {
                has_v4 = true;
                let addr = u32::from(v4.addr());
                let ip = match v4.prefix_len() {
                    32 => addr
                        .checked_add(1)
                        .map(Ipv4Addr::from)
                        .filter(|a| !a.is_broadcast() && !a.is_multicast() && !a.is_unspecified())
                        .or_else(|| addr.checked_sub(1).map(Ipv4Addr::from)),
                    31 => Some(Ipv4Addr::from(addr ^ 1)),
                    _ => {
                        let network = u32::from(v4.network());
                        let broadcast = u32::from(v4.broadcast());
                        let next = if addr.saturating_add(1) < broadcast {
                            addr + 1
                        } else {
                            network + 1
                        };
                        (next != addr).then_some(Ipv4Addr::from(next))
                    }
                };
                ip.map(IpAddr::V4)
            }
            ipnet::IpNet::V6(v6) if !has_v6 => {
                has_v6 = true;
                let addr = u128::from(v6.addr());
                let ip = match v6.prefix_len() {
                    128 => addr
                        .checked_add(1)
                        .map(Ipv6Addr::from)
                        .filter(|a| !a.is_multicast() && !a.is_unspecified())
                        .or_else(|| addr.checked_sub(1).map(Ipv6Addr::from)),
                    127 => Some(Ipv6Addr::from(addr ^ 1)),
                    _ => {
                        let network = u128::from(v6.network());
                        let broadcast = u128::from(v6.broadcast());
                        let next = if addr.saturating_add(1) < broadcast {
                            addr + 1
                        } else {
                            network + 1
                        };
                        (next != addr).then_some(Ipv6Addr::from(next))
                    }
                };
                ip.map(IpAddr::V6)
            }
            _ => None,
        };
        if let Some(ip) = candidate
            && !excluded.iter().any(|ex| ex.contains(&ip))
        {
            out.push(ip);
        }
    }
    out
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
            auto_route_lan: false,
            route_exclude_address: Vec::new(),
            exclude_interface: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            routing_mark: 2026,
            file_descriptor: None,
            endpoint_independent_nat: false,
            forward_icmp: ForwardIcmp::default(),
            max_tcp_sessions: stack::DEFAULT_MAX_TCP,
            max_udp_sessions: stack::DEFAULT_MAX_UDP,
            tcp_buffer_size: None,
            relay_buffer_size: None,
            icmp_concurrency: None,
            checksum_fn: None,
            dns_enabled: false,
            dns_hijack: false,
            fake_ip_ranges: Vec::new(),
        }
    }
}

/// Run until the device or stack fails. Dropping this future stops the ingress.
pub async fn serve(config: Config, inbound: String, handler: Arc<dyn Handler>) -> Result<()> {
    prepare(config, inbound, handler).await?.await
}

pub type Service = std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>;

pub async fn prepare_cached(
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
    cache: Option<&TunCache>,
) -> Result<Service> {
    #[cfg(target_os = "linux")]
    if let Some(cache) = cache {
        let device = linux::open_or_reuse(&config, &cache.inner).await?;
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
            auto_redirect = redirect.is_some(),
            strict_route = config.strict_route,
            auto_route_lan = config.auto_route_lan,
            endpoint_independent_nat = config.endpoint_independent_nat,
            "TUN started"
        );
        let dispatcher = Arc::new(
            stack::Dispatcher::new(inbound, handler, config.max_tcp_sessions)
                .with_relay_buffer_size(config.relay_buffer_size)
                .with_icmp_concurrency(config.icmp_concurrency),
        );
        return Ok(Box::pin(async move {
            let _routes_guard = routes;
            if let Some(redirect) = redirect {
                tokio::select! {
                    r = stack::run_with_dispatcher(device, config, dispatcher.clone()) => r,
                    r = redirect.serve(dispatcher) => r,
                }
            } else {
                stack::run_with_dispatcher(device, config, dispatcher).await
            }
        }));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cache;
    prepare(config, inbound, handler).await
}

pub async fn prepare(
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<Service> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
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
            auto_redirect = redirect.is_some(),
            strict_route = config.strict_route,
            auto_route_lan = config.auto_route_lan,
            endpoint_independent_nat = config.endpoint_independent_nat,
            "TUN started"
        );
        let dispatcher = Arc::new(
            stack::Dispatcher::new(inbound, handler, config.max_tcp_sessions)
                .with_relay_buffer_size(config.relay_buffer_size)
                .with_icmp_concurrency(config.icmp_concurrency),
        );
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
            let routes = routes;
            tokio::select! {
                result = stack::run(&device, config, inbound, handler) => result,
                () = routes.follow_default_route() => unreachable!("follows until cancelled"),
            }
        }))
    }
    #[cfg(target_os = "windows")]
    {
        let device = windows::open(&config).await?;
        let routes = windows::Routes::install(&config, &device)?;
        let if_index = device.if_index();
        tracing::info!(
            device = %config.device,
            mtu = config.mtu,
            stack = ?config.stack,
            auto_route = config.auto_route,
            "Windows Wintun started"
        );
        Ok(Box::pin(async move {
            let routes = routes;
            tokio::select! {
                result = stack::run_windows(&device, config, inbound, handler, if_index) => result,
                () = routes.follow_default_route() => unreachable!("follows until cancelled"),
            }
        }))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let _ = (config, inbound, handler);
        anyhow::bail!("TUN is supported on Linux, Android, macOS (utun), and Windows (Wintun)")
    }
}

#[cfg(test)]
mod forward_icmp_tests {
    use super::ForwardIcmp;

    #[test]
    fn forward_icmp_accepts_platform_interface_names() {
        assert_eq!(ForwardIcmp::parse_str("direct"), Ok(ForwardIcmp::Direct));
        assert_eq!(ForwardIcmp::parse_str("local"), Ok(ForwardIcmp::Local));
        assert_eq!(
            ForwardIcmp::parse_str("blackhole"),
            Ok(ForwardIcmp::Blackhole)
        );
        assert_eq!(
            ForwardIcmp::parse_str("eth0"),
            Ok(ForwardIcmp::Device("eth0".into()))
        );
        for bad in ["", ".", "..", " eth0", "eth/0", "bad\niface"] {
            assert!(ForwardIcmp::parse_str(bad).is_err(), "{bad:?}");
        }
        #[cfg(not(unix))]
        for alias in ["WLAN", "Ethernet 2", "以太网", "蓝牙网络连接"] {
            assert_eq!(
                ForwardIcmp::parse_str(alias),
                Ok(ForwardIcmp::Device(alias.into()))
            );
        }
    }
}
