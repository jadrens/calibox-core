use crate::{config::OutboundConfig, dns, stack::Stack, tunnel::Tunnel};
use anyhow::{Context, Result, ensure};
use calibox_dns::QueryNode;
use calibox_transport::{
    Dialer, Flow, Handler, Stream,
    net::{BindOptions, HostResolver},
    udp::{Association, Connected},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

/// Long enough for a second handshake message, which follows after 5 seconds.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// The same, if the server has more addresses to try.
const NEXT_ADDRESS: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TARGETS: usize = 4;

pub struct Outbound {
    config: Arc<OutboundConfig>,
    resolver: Option<Arc<HostResolver>>,
    bind: BindOptions,
    dialer: Option<Dialer>,
    tcp_buffer: usize,
    names: dns::Names,
    /// Held while the tunnel is opened, so that all connections share one handshake.
    opening: tokio::sync::Mutex<()>,
    tunnel: parking_lot::Mutex<Option<Arc<Open>>>,
}

impl Outbound {
    pub fn new(config: OutboundConfig, tcp_buffer: usize) -> Result<Self> {
        config.check()?;
        Ok(Self {
            names: dns::Names::new(&config.dns)?,
            config: Arc::new(config),
            resolver: None,
            bind: BindOptions::default(),
            dialer: None,
            tcp_buffer,
            opening: Default::default(),
            tunnel: Default::default(),
        })
    }

    pub fn with_resolver(mut self, resolver: Option<Arc<HostResolver>>) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: BindOptions) -> Self {
        self.bind = bind;
        self
    }

    pub fn with_dialer(mut self, dialer: Option<Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    fn current(&self) -> Option<Arc<Open>> {
        self.tunnel
            .lock()
            .clone()
            .filter(|open| open.tunnel.is_usable())
    }

    async fn tunnel(&self) -> Result<Arc<Open>> {
        if let Some(tunnel) = self.current() {
            return Ok(tunnel);
        }
        let _opening = self.opening.lock().await;
        if let Some(tunnel) = self.current() {
            return Ok(tunnel);
        }
        let tunnel = self.open().await?;
        self.names.tunnel_changed();
        let link = dns::Link {
            stack: tunnel.stack.clone(),
            config: self.config.clone(),
            resolver: self.resolver.clone(),
        };
        let tunnel = Arc::new(Open {
            tunnel,
            dns: link.node(),
        });
        *self.tunnel.lock() = Some(tunnel.clone());
        Ok(tunnel)
    }

    async fn open(&self) -> Result<Tunnel> {
        let (server, port) = (&self.config.server, self.config.port);
        let open = async |link: Association, limit: Duration| {
            timeout(limit, Tunnel::open(link, &self.config, self.tcp_buffer))
                .await
                .context("WireGuard handshake timed out")?
        };
        if let Some(dialer) = &self.dialer {
            return open(dialer.udp(server, port).await?, HANDSHAKE_TIMEOUT).await;
        }
        let addresses =
            calibox_transport::net::resolve_host(server, port, self.resolver.as_deref()).await?;
        let addresses = self.bind.filter_addresses(&addresses)?;
        let mut last = None;
        for (i, address) in addresses.iter().enumerate() {
            let limit = if i + 1 == addresses.len() {
                HANDSHAKE_TIMEOUT
            } else {
                NEXT_ADDRESS
            };
            let attempt = async {
                let socket =
                    calibox_transport::net::udp_socket_with_bind(address.is_ipv4(), &self.bind)?;
                calibox_transport::net::tune_udp_socket(&socket, 4 * 1024 * 1024);
                let socket = tokio::net::UdpSocket::from_std(socket)?;
                socket.connect(address).await?;
                open(Box::new(Connected(socket)), limit).await
            };
            match attempt.await {
                Ok(tunnel) => return Ok(tunnel),
                Err(error) => last = Some(error),
            }
        }
        Err(last.with_context(|| format!("no address for {server}"))?)
    }

    async fn targets(&self, open: &Open, flow: &Flow) -> Result<Vec<Target>> {
        let ips = if self.config.dns.is_empty() || flow.host.parse::<IpAddr>().is_ok() {
            resolve_outside(flow, self.resolver.as_deref()).await?
        } else {
            let ipv6 = self.config.addresses.iter().any(IpAddr::is_ipv6);
            self.names.lookup(&flow.host, &open.dns, ipv6).await?
        };
        targets(&self.config, ips, flow)
    }
}

struct Open {
    tunnel: Tunnel,
    /// The way to the DNS servers inside this tunnel.
    dns: QueryNode,
}

/// The address to connect to, after the tunnel address to use for it.
pub(crate) type Target = (IpAddr, SocketAddr);

/// Without the DNS servers inside the tunnel.
pub(crate) async fn resolve_outside(
    flow: &Flow,
    resolver: Option<&HostResolver>,
) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = flow.host.parse() {
        return Ok(vec![ip]);
    }
    let addresses = calibox_transport::net::resolve_host(&flow.host, flow.port, resolver).await?;
    Ok(addresses.iter().map(SocketAddr::ip).collect())
}

/// The addresses that fit the tunnel.
pub(crate) fn targets(
    config: &OutboundConfig,
    ips: Vec<IpAddr>,
    flow: &Flow,
) -> Result<Vec<Target>> {
    let targets: Vec<_> = ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter_map(|ip| Some((config.source(ip)?, SocketAddr::new(ip, flow.port))))
        .take(MAX_TARGETS)
        .collect();
    ensure!(
        !targets.is_empty(),
        "addresses has no address of the family of {}",
        flow.host
    );
    Ok(targets)
}

/// Tries the targets in order.
pub(crate) async fn connect(stack: &Arc<Stack>, targets: Vec<Target>) -> Result<Stream> {
    let limit = CONNECT_TIMEOUT / targets.len() as u32;
    let mut last = None;
    for (source, target) in targets {
        match timeout(limit, stack.connect(source, target)).await {
            Ok(Ok(stream)) => return Ok(Box::new(stream)),
            Ok(Err(error)) => last = Some(error),
            Err(_) => last = Some(anyhow::anyhow!("connection to {target} timed out")),
        }
    }
    Err(last.expect("there is at least one target"))
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(
            flow.host != calibox_transport::icmp::TUNNEL_HOST,
            "WireGuard outbounds do not forward ping"
        );
        let open = self.tunnel().await?;
        let targets = self.targets(&open, &flow).await?;
        connect(&open.tunnel.stack, targets).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.config.udp {
            return Ok(None);
        }
        let open = self.tunnel().await?;
        let (source, target) = self.targets(&open, &flow).await?[0];
        Ok(Some(Box::new(open.tunnel.stack.bind_udp(source, target)?)))
    }

    fn on_network_changed(&self) {
        if let Some(open) = self.tunnel.lock().take() {
            open.tunnel.close();
            self.names.tunnel_changed();
        }
    }
}
