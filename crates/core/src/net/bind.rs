use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::net::lookup_host;

/// Optional network interface, source IP, and routing mark binding for an outbound (or interface for an inbound).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindOptions {
    pub interface: Option<Arc<str>>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub routing_mark: Option<u32>,
}

impl BindOptions {
    pub fn is_empty(&self) -> bool {
        self.interface.is_none()
            && self.ipv4.is_none()
            && self.ipv6.is_none()
            && self.routing_mark.is_none()
    }

    pub fn with_interface(mut self, interface: Option<&str>) -> Self {
        self.interface = interface.filter(|s| !s.is_empty()).map(Arc::from);
        self
    }

    pub fn with_ips(mut self, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> Self {
        self.ipv4 = ipv4;
        self.ipv6 = ipv6;
        self
    }

    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    /// True if IPv4 destinations are permitted under the configured `bind-address`.
    pub fn allows_ipv4(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_none()
    }

    /// True if IPv6 destinations are permitted under the configured `bind-address`.
    pub fn allows_ipv6(&self) -> bool {
        self.ipv6.is_some() || self.ipv4.is_none()
    }

    /// Filter resolved target addresses to families compatible with `bind-address`.
    pub fn filter_addresses(&self, addresses: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Ok(addresses.to_vec());
        }
        let filtered: Vec<SocketAddr> = addresses
            .iter()
            .copied()
            .filter(|addr| {
                if addr.is_ipv4() {
                    self.allows_ipv4()
                } else {
                    self.allows_ipv6()
                }
            })
            .collect();
        if filtered.is_empty() && !addresses.is_empty() {
            let need = if self.ipv4.is_some() { "IPv4" } else { "IPv6" };
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no {need} target address matches configured {need} bind-address"),
            ));
        }
        Ok(filtered)
    }

    /// Local `(ip, 0)` bind socket address for an outbound UDP socket targeting the given family.
    pub fn local_udp_addr(&self, is_ipv4: bool) -> io::Result<SocketAddr> {
        if is_ipv4 {
            if !self.allows_ipv4() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "cannot open IPv4 UDP socket with IPv6-only bind-address",
                ));
            }
            Ok(SocketAddr::from((
                self.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED),
                0,
            )))
        } else {
            if !self.allows_ipv6() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "cannot open IPv6 UDP socket with IPv4-only bind-address",
                ));
            }
            Ok(SocketAddr::from((
                self.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED),
                0,
            )))
        }
    }
}

pub fn validate_interface_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.trim() != name || name.contains('\0') || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid network interface name '{name}'"),
        ));
    }
    #[cfg(unix)]
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "network interface name '{name}' exceeds {} bytes",
                libc::IFNAMSIZ - 1
            ),
        ));
    }
    #[cfg(not(unix))]
    if name.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("network interface name '{name}' is too long"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HappyEyeballs {
    pub try_delay: Duration,
    pub prioritize_ipv6: Option<bool>,
    pub interleave: usize,
    pub max_concurrent_try: usize,
}

impl Default for HappyEyeballs {
    fn default() -> Self {
        Self {
            try_delay: Duration::from_millis(250),
            prioritize_ipv6: None,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

/// RFC 8305 Section 4 address sorting / interleaving across IPv4 and IPv6 families.
/// When `prioritize_ipv6` is `None`, the family of the first address goes first.
pub fn interleave_addresses(
    addresses: &[SocketAddr],
    prioritize_ipv6: Option<bool>,
    interleave: usize,
) -> Vec<SocketAddr> {
    if addresses.is_empty() {
        return Vec::new();
    }
    let step = interleave.max(1);
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &addr in addresses {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let v6_first = prioritize_ipv6.unwrap_or_else(|| addresses[0].is_ipv6());
    let (mut primary, mut secondary) = if v6_first {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    let mut ordered = Vec::with_capacity(addresses.len());
    loop {
        let before = ordered.len();
        ordered.extend(primary.by_ref().take(step));
        if let Some(alt) = secondary.next() {
            ordered.push(alt);
        }
        if ordered.len() == before {
            break;
        }
    }
    ordered
}

pub type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
pub type HostResolver = dyn Fn(String, u16) -> LookupFuture + Send + Sync;

/// Use the outbound's resolver when present. IP literals bypass DNS.
pub async fn resolve_host(
    host: &str,
    port: u16,
    resolver: Option<&HostResolver>,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(resolver) = resolver {
        let addresses = resolver(host.to_owned(), port).await?;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no address resolved for {host}:{port}"),
            ));
        }
        return Ok(addresses);
    }
    Ok(lookup_host((host, port)).await?.collect())
}
