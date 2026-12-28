use crate::{config::OutboundConfig, dns, stack::Stack, tunnel::Tunnel};
use anyhow::{Context, Result, ensure};
use calibox_dns::QueryNode;
use calibox_transport::{
    Deliver, Flow, Handler, PacketFlow, Stream, Upstream,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    net::HostResolver,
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
    upstream: Upstream,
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
            upstream: Upstream::default(),
            tcp_buffer,
            opening: Default::default(),
            tunnel: Default::default(),
        })
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Self {
        self.upstream = upstream;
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
            resolver: self.upstream.resolver.clone(),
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
        if let Some(dialer) = &self.upstream.dialer {
            return open(dialer.udp(server, port).await?, HANDSHAKE_TIMEOUT).await;
        }
        let addresses = self.upstream.addresses(server, port).await?;
        let mut last = None;
        for (i, address) in addresses.iter().enumerate() {
            let limit = if i + 1 == addresses.len() {
                HANDSHAKE_TIMEOUT
            } else {
                NEXT_ADDRESS
            };
            let attempt = async {
                let socket = self.upstream.connect_udp_to(*address, 4 * 1024 * 1024);
                let socket = socket.await?;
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
        let ips = if self.config.dns.is_empty() || flow.target.host.ip().is_some() {
            resolve_outside(flow, self.upstream.resolver.as_deref()).await?
        } else {
            let ipv6 = self.config.addresses.iter().any(IpAddr::is_ipv6);
            self.names
                .lookup(&flow.target.host.text(), &open.dns, ipv6)
                .await?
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
pub type Target = (IpAddr, SocketAddr);

/// Without the DNS servers inside the tunnel.
pub(crate) async fn resolve_outside(
    flow: &Flow,
    resolver: Option<&HostResolver>,
) -> Result<Vec<IpAddr>> {
    if let Some(ip) = flow.target.host.ip() {
        return Ok(vec![ip]);
    }
    let addresses =
        calibox_transport::net::resolve_host(&flow.target.host.text(), flow.target.port, resolver)
            .await?;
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
        .filter_map(|ip| Some((config.source(ip)?, SocketAddr::new(ip, flow.target.port))))
        .take(MAX_TARGETS)
        .collect();
    ensure!(
        !targets.is_empty(),
        "addresses has no address of the family of {}",
        flow.target.host
    );
    Ok(targets)
}

/// The first target that packets of `client` can reach without a translation of the IP version.
pub fn of_family(targets: &[Target], client: SocketAddr) -> Option<Target> {
    let same = |(_, target): &&Target| target.is_ipv4() == client.is_ipv4();
    targets.iter().find(same).copied()
}

/// Tries the targets in order.
pub async fn connect(stack: &Arc<Stack>, targets: Vec<Target>) -> Result<Stream> {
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

/// Pings the first target, if possible one of the family that the client used.
pub async fn ping(
    stack: &Stack,
    targets: &[Target],
    echo: &IcmpEchoRequest,
) -> Result<IcmpEchoReply> {
    let same_family = |(_, target): &&Target| target.is_ipv6() == echo.ipv6;
    let target = targets.iter().find(same_family).or(targets.first());
    let (source, target) = target.context("the target has no address")?;
    stack.ping(*source, target.ip(), echo).await
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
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

    async fn open_packets(
        &self,
        flow: Flow,
        deliver: Deliver,
    ) -> Result<Option<Box<dyn PacketFlow>>> {
        let open = self.tunnel().await?;
        let client = flow.origin.client.source;
        let targets = self.targets(&open, &flow).await?;
        let Some((source, target)) = of_family(&targets, client) else {
            return Ok(None);
        };
        let flow = (open.tunnel.stack).open_packets(source, target, client, deliver)?;
        Ok(Some(Box::new(flow)))
    }

    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        let open = self.tunnel().await?;
        let targets = self.targets(&open, &flow).await?;
        ping(&open.tunnel.stack, &targets, &echo).await
    }

    fn on_network_changed(&self) {
        if let Some(open) = self.tunnel.lock().take() {
            open.tunnel.close();
            self.names.tunnel_changed();
        }
    }
}
