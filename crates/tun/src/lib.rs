//! Cross-platform TUN (Linux, macOS utun, Windows Wintun) and Android VpnService ingress.

use std::sync::Arc;

use anyhow::Result;
use calibox_transport::Handler;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
mod alltun;
pub mod checksum;
pub mod icmp;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod inherited;
#[cfg(any(target_os = "windows", target_os = "macos", test))]
mod lan;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
pub mod nat;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netlink;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod nft;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
mod outbound;
pub mod passage;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod redirect;
#[cfg(target_os = "linux")]
mod resolved;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod restore;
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

/// What happens to a ping (ICMP Echo Request).
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardIcmp {
    /// It is dropped.
    #[default]
    Blackhole,
    /// The stack answers it, whether the target exists or not.
    Local,
    /// The rules choose an outbound for it.
    Route,
}

/// Linux policy for local packets whose source address is already known.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteMode {
    /// Preserve the host route for physical source addresses.
    #[default]
    Black,
    /// Send everything to TUN except LAN routes and explicit exclusions.
    White,
    /// Keep only tracked replies on the host route.
    ContraTun,
    /// Also pass connections from other hosts through TUN on their way to local services.
    AllTun,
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

/// Default `fwmark` stamped by `auto-redirect` `MarkMode` (`output_udp_icmp` / `prerouting_udp_icmp`)
/// to steer qualifying UDP and ICMP packets into the TUN policy routing table.
pub const DEFAULT_AUTO_REDIRECT_INPUT_MARK: u32 = 0x2023;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn effective_auto_redirect_marks(
    routing_mark: u32,
    input_mark: u32,
    android: bool,
) -> ((u32, Option<u32>), (u32, Option<u32>)) {
    if android {
        let (out_val, mask) = calibox_transport::net::android_fwmark(routing_mark);
        let (mut in_val, _) = calibox_transport::net::android_fwmark(input_mark);
        if in_val == out_val {
            in_val = if out_val == 0x0100_0000 {
                0x0200_0000
            } else {
                0x0100_0000
            };
        }
        ((out_val, Some(mask)), (in_val, Some(mask)))
    } else {
        ((routing_mark, None), (input_mark, None))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct LinuxOptions {
    /// Which packets enter the TUN.
    pub route_mode: RouteMode,
    /// Linux nf_tables TCP transparent redirect to a local listener.
    pub auto_redirect: bool,
    /// Extra interfaces (e.g. `docker0`, `virbr0`) accepted by `auto-redirect` `prerouting` when `allow-lan` is false.
    pub include_interface: Vec<String>,
    /// Interfaces whose traffic stays out of the TUN.
    pub exclude_interface: Vec<String>,
    /// UIDs excluded from auto-route and auto-redirect.
    pub exclude_uid: Vec<u32>,
    /// UID ranges (`start:end` or `start-end`) excluded from auto-route and auto-redirect.
    pub exclude_uid_range: Vec<String>,
    /// `SO_MARK` of the sockets of this program, which keeps them out of the TUN.
    pub routing_mark: u32,
    /// Packet `fwmark` used by `auto-redirect` `nf_tables` `MarkMode` (`output_udp_icmp` / `prerouting_udp_icmp`)
    /// to steer UDP and ICMP traffic into the TUN policy routing table (default `0x2023`).
    pub auto_redirect_input_mark: u32,
}

impl Default for LinuxOptions {
    fn default() -> Self {
        Self {
            route_mode: RouteMode::Black,
            auto_redirect: false,
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            routing_mark: 2026,
            auto_redirect_input_mark: DEFAULT_AUTO_REDIRECT_INPUT_MARK,
        }
    }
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
    #[serde(rename(deserialize = "auto-route"))]
    pub auto_route: bool,
    /// Enforce strict TUN routing (blocks unconfigured IP family so traffic cannot leak).
    #[serde(rename(deserialize = "strict-route"))]
    pub strict_route: bool,
    /// Route LAN / non-default `main` subnets into TUN instead of exempting them (Linux and Windows).
    /// Warning: exclude the gateway (e.g. `192.168.1.1/32`) via `route-exclude-address` or `linux.exclude-interface` first.
    #[serde(rename(deserialize = "auto-route-lan"))]
    pub auto_route_lan: bool,
    pub route_exclude_address: Vec<String>,
    /// Options that only Linux and Android have. Other systems ignore them.
    pub linux: LinuxOptions,
    /// Optional pre-opened TUN file descriptor inherited from an Android VpnService host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_descriptor: Option<i32>,
    /// Enable Endpoint-Independent NAT (Fullcone) reply peer rewriting on TUN UDP sessions.
    #[serde(rename(deserialize = "fullcone"))]
    pub endpoint_independent_nat: bool,
    /// What happens to pings.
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
    /// The user of all connections, by the index in the accounts of the inbound.
    #[serde(skip)]
    pub user: Option<usize>,
    /// Startup-resolved RFC 1071 checksum function pointer (from `perf.checksum`).
    #[serde(skip)]
    pub checksum_fn: Option<checksum::ChecksumFn>,
    /// Whether the root engine's built-in DNS server (`dns.enable`) is enabled.
    #[serde(skip)]
    pub dns_enabled: bool,
    /// Whether the root engine's built-in DNS port-53 hijack (`dns.hijack-dns`) is enabled.
    #[serde(skip)]
    pub dns_hijack: bool,
    /// Active Fake-IP CIDR ranges from `dns.fake-ip` so `auto-redirect` never excludes Fake-IP routes.
    #[serde(skip)]
    pub fake_ip_ranges: Vec<ipnet::IpNet>,
    /// Whether LAN/gateway traffic may be transparently redirected on Linux `prerouting`.
    #[serde(skip)]
    pub allow_lan: bool,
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

    pub fn with_allow_lan(mut self, allow_lan: bool) -> Self {
        self.allow_lan = allow_lan;
        self
    }

    pub fn with_include_interface(mut self, interfaces: Vec<String>) -> Self {
        self.linux.include_interface = interfaces;
        self
    }

    fn validate_route_mode(&self) -> Result<()> {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return Ok(());
        }
        let mode = match self.linux.route_mode {
            RouteMode::Black => return Ok(()),
            RouteMode::White => "white",
            RouteMode::ContraTun => "contra-tun",
            RouteMode::AllTun => "all-tun",
        };
        anyhow::ensure!(
            cfg!(target_os = "linux"),
            "linux.route-mode {mode} requires Linux"
        );
        anyhow::ensure!(
            self.auto_route,
            "linux.route-mode {mode} requires auto-route"
        );
        Ok(())
    }

    pub(crate) fn validated_nets(&self) -> Result<Vec<ipnet::IpNet>> {
        self.validate_route_mode()?;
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

fn default_addresses(ipv6: bool) -> Vec<String> {
    let mut addresses = vec!["172.19.0.1/32".into()];
    if ipv6 {
        addresses.push("fdfe:dcba:9876::1/126".into());
    }
    addresses
}

/// Whether a new interface of this host can have an IPv6 address. It does not matter whether
/// the network has IPv6 now, as that can change while the TUN is up.
pub fn ipv6_available() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(disabled) = std::fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6") {
        return disabled.trim() != "1";
    }
    std::net::UdpSocket::bind("[::1]:0").is_ok()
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
            addresses: default_addresses(ipv6_available()),
            auto_route: false,
            strict_route: false,
            auto_route_lan: false,
            route_exclude_address: Vec::new(),
            linux: LinuxOptions::default(),
            file_descriptor: None,
            endpoint_independent_nat: false,
            forward_icmp: ForwardIcmp::default(),
            max_tcp_sessions: stack::DEFAULT_MAX_TCP,
            max_udp_sessions: stack::DEFAULT_MAX_UDP,
            tcp_buffer_size: None,
            relay_buffer_size: None,
            icmp_concurrency: None,
            user: None,
            checksum_fn: None,
            dns_enabled: false,
            dns_hijack: false,
            fake_ip_ranges: Vec::new(),
            allow_lan: false,
        }
    }
}

/// Run until the device or stack fails. Dropping this future stops the ingress.
pub async fn serve(config: Config, inbound: String, handler: Arc<dyn Handler>) -> Result<()> {
    prepare(config, inbound, handler).await?.await
}

pub type Service = std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>;

#[cfg(target_os = "linux")]
type LinuxDevice = Arc<tun_rs::AsyncDevice>;
#[cfg(target_os = "android")]
type LinuxDevice = inherited::Device;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn prepare_linux_device(
    device: LinuxDevice,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<Service> {
    if config.auto_route || config.linux.auto_redirect {
        anyhow::ensure!(
            calibox_transport::net::routing_mark() == config.linux.routing_mark,
            "missing egress routing mark"
        );
    }
    #[cfg(target_os = "linux")]
    let device = {
        let all = config.linux.route_mode == RouteMode::AllTun;
        alltun::Device {
            inner: device,
            forwarder: all.then(|| alltun::Forwarder::open(&config)).transpose()?,
        }
    };
    let routes = routes::Routes::install(&config)?;
    let redirect = redirect::Redirect::install(&config)?;
    tracing::info!(
        device = %config.device,
        mtu = config.mtu,
        stack = ?config.stack,
        auto_route = config.auto_route,
        auto_redirect = redirect.is_some(),
        route_mode = ?config.linux.route_mode,
        strict_route = config.strict_route,
        auto_route_lan = config.auto_route_lan,
        endpoint_independent_nat = config.endpoint_independent_nat,
        "TUN started"
    );
    let dispatcher = stack::Dispatcher::from_config(inbound, handler, &config, true);
    Ok(Box::pin(async move {
        let _routes_guard = routes;
        #[cfg(target_os = "linux")]
        let forwarder = device.forwarder.clone();
        let run = async {
            if let Some(redirect) = redirect {
                tokio::select! {
                    r = stack::run_tun(device, config, dispatcher.clone(), false, None) => r,
                    r = redirect.serve(dispatcher) => r,
                }
            } else {
                stack::run_tun(device, config, dispatcher, false, None).await
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(forwarder) = forwarder {
            return tokio::select! {
                r = run => r,
                r = forwarder.follow() => r,
            };
        }
        run.await
    }))
}

pub async fn prepare_cached(
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
    cache: Option<&TunCache>,
) -> Result<Service> {
    #[cfg(target_os = "linux")]
    if let Some(cache) = cache {
        config.validate_route_mode()?;
        let device = linux::open_or_reuse(&config, &cache.inner).await?;
        return prepare_linux_device(device, config, inbound, handler);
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
    config.validate_route_mode()?;
    #[cfg(target_os = "linux")]
    {
        let device = Arc::new(linux::open(&config).await?);
        prepare_linux_device(device, config, inbound, handler)
    }
    #[cfg(target_os = "android")]
    {
        let device = linux::open(&config).await?;
        prepare_linux_device(device, config, inbound, handler)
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
        let dispatcher = stack::Dispatcher::from_config(inbound, handler, &config, true);
        Ok(Box::pin(async move {
            let routes = routes;
            tokio::select! {
                result = stack::run_tun(&device, config, dispatcher, false, None) => result,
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
        let dispatcher = stack::Dispatcher::from_config(inbound, handler, &config, true);
        Ok(Box::pin(async move {
            let routes = routes;
            tokio::select! {
                result = stack::run_tun(&device, config, dispatcher, false, Some(if_index)) => result,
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
