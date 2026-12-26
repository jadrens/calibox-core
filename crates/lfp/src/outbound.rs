use crate::{
    CLIENT, CLIENT_V4, CLIENT_V6, HANDSHAKE, MTU, RESUME, UNSENT_LIMIT,
    config::OutboundConfig,
    frame::{self, Addons, Head, Id, Kind, Reader},
    link::{self, Out, Queue},
};
use anyhow::{Context, Result, bail, ensure};
use calibox_adtp::AdtpPerf;
use calibox_dirtls::carrier;
use calibox_dns::QueryNode;
use calibox_transport::{
    CancellationToken, Deliver, Flow, Handler, PacketFlow, Stream, Upstream,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    net::{HostResolver, resolve_host},
    udp::Association,
};
use calibox_wireguard::{Names, Stack, Target};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncRead,
    sync::{Notify, mpsc::error::TrySendError, watch},
    time::{MissedTickBehavior, timeout},
};

const TICK: Duration = Duration::from_secs(1);
/// Without an answer to a packet, the client asks whether the server is still there.
const ASK: Duration = Duration::from_secs(5);
/// And after this time it connects again.
const SILENCE: Duration = Duration::from_secs(12);
/// Keeps the connection known to routers on the way while it is in use.
const KEEPALIVE: Duration = Duration::from_secs(30);
/// A tunnel without connections is closed after this time.
const IDLE: Duration = Duration::from_secs(300);
/// Frames handled before the sockets run again.
const BATCH: usize = 64;
const MAX_TARGETS: usize = 4;

pub struct Outbound {
    carrier: Arc<carrier::Client>,
    user: Id,
    has_dns: bool,
    udp: bool,
    resolver: Option<Arc<HostResolver>>,
    names: Names,
    tcp_buffer: usize,
    /// Held while the tunnel is opened, so that all connections share one handshake.
    opening: tokio::sync::Mutex<()>,
    tunnel: Mutex<Option<Arc<Tunnel>>>,
}

impl Outbound {
    pub fn new(
        name: &str,
        config: OutboundConfig,
        upstream: Upstream,
        tcp_buffer: usize,
        adtp_perf: Option<AdtpPerf>,
    ) -> Result<Self> {
        config.check()?;
        let resolver = upstream.resolver.clone();
        let carrier = carrier::Client::new(
            name,
            &config.server,
            config.port,
            config.transport,
            Some(UNSENT_LIMIT),
            adtp_perf,
        )?;
        Ok(Self {
            carrier: Arc::new(carrier.with_upstream(upstream)?),
            user: config.uuid.into_bytes(),
            has_dns: !config.dns.is_empty(),
            udp: config.udp,
            resolver,
            names: Names::new(&config.dns)?,
            tcp_buffer,
            opening: Default::default(),
            tunnel: Default::default(),
        })
    }

    fn current(&self) -> Option<Arc<Tunnel>> {
        let tunnel = self.tunnel.lock().clone();
        tunnel.filter(|tunnel| !tunnel.view.stack.is_closed())
    }

    async fn tunnel(&self) -> Result<Arc<Tunnel>> {
        if let Some(tunnel) = self.current() {
            return Ok(tunnel);
        }
        let _opening = self.opening.lock().await;
        if let Some(tunnel) = self.current() {
            return Ok(tunnel);
        }
        let tunnel = Tunnel::open(
            self.carrier.clone(),
            self.user,
            self.tcp_buffer,
            self.resolver.clone(),
        );
        let tunnel = Arc::new(tunnel.await?);
        self.names.tunnel_changed();
        *self.tunnel.lock() = Some(tunnel.clone());
        Ok(tunnel)
    }

    async fn targets(&self, tunnel: &Tunnel, flow: &Flow) -> Result<Vec<Target>> {
        let ips = if self.has_dns && flow.target.host.ip().is_none() {
            let ipv6 = *tunnel.view.ipv6.borrow() != Some(false);
            let host = flow.target.host.text();
            self.names.lookup(&host, &tunnel.dns, ipv6).await?
        } else {
            resolve_outside(flow, self.resolver.as_deref()).await?
        };
        tunnel.view.targets(ips, flow.target.port).await
    }
}

/// Without the DNS servers inside the tunnel.
async fn resolve_outside(flow: &Flow, resolver: Option<&HostResolver>) -> Result<Vec<IpAddr>> {
    if let Some(ip) = flow.target.host.ip() {
        return Ok(vec![ip]);
    }
    let addresses = resolve_host(&flow.target.host.text(), flow.target.port, resolver).await?;
    Ok(addresses.iter().map(SocketAddr::ip).collect())
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let tunnel = self.tunnel().await?;
        let targets = self.targets(&tunnel, &flow).await?;
        tunnel.view.connect(targets).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.udp {
            return Ok(None);
        }
        let tunnel = self.tunnel().await?;
        let (source, target) = self.targets(&tunnel, &flow).await?[0];
        Ok(Some(Box::new(tunnel.view.stack.bind_udp(source, target)?)))
    }

    async fn open_packets(
        &self,
        flow: Flow,
        deliver: Deliver,
    ) -> Result<Option<Box<dyn PacketFlow>>> {
        if flow.target.host.ip().is_none() {
            return Ok(None);
        }
        let tunnel = self.tunnel().await?;
        let (source, target) = self.targets(&tunnel, &flow).await?[0];
        let client = flow.origin.client.source;
        let flow = (tunnel.view.stack).open_packets(source, target, client, deliver)?;
        Ok(Some(Box::new(flow)))
    }

    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        let tunnel = self.tunnel().await?;
        let targets = self.targets(&tunnel, &flow).await?;
        calibox_wireguard::ping(&tunnel.view.stack, &targets, &echo).await
    }

    /// The connections in the tunnel go on once it has a new connection to the server.
    fn on_network_changed(&self) {
        self.carrier.on_network_changed();
        if let Some(tunnel) = self.current() {
            tunnel.redial.notify_one();
        }
    }
}

/// What connections in the tunnel need.
#[derive(Clone)]
struct View {
    stack: Arc<Stack>,
    /// Whether the server carries IPv6, once it has said so.
    ipv6: watch::Receiver<Option<bool>>,
    /// Why the tunnel was closed.
    failure: Arc<Mutex<Option<String>>>,
    resolver: Option<Arc<HostResolver>>,
}

impl View {
    async fn targets(&self, ips: Vec<IpAddr>, port: u16) -> Result<Vec<Target>> {
        let (v4, v6): (Vec<_>, Vec<_>) = ips
            .into_iter()
            .map(|ip| ip.to_canonical())
            .partition(IpAddr::is_ipv4);
        let mut ipv6 = self.ipv6.clone();
        // Only an address that cannot be reached otherwise is worth waiting for the answer.
        if v4.is_empty() && !v6.is_empty() {
            let _ = timeout(HANDSHAKE, ipv6.wait_for(Option::is_some)).await;
            ensure!(*ipv6.borrow() == Some(true), "the server has no IPv6");
        }
        let ipv6 = *ipv6.borrow() == Some(true);
        let v4 = v4.into_iter().map(|ip| (IpAddr::V4(CLIENT_V4), ip));
        let v6 = v6.into_iter().map(|ip| (IpAddr::V6(CLIENT_V6), ip));
        let targets: Vec<_> = v4
            .chain(v6.filter(|_| ipv6))
            .map(|(source, ip)| (source, SocketAddr::new(ip, port)))
            .take(MAX_TARGETS)
            .collect();
        ensure!(!targets.is_empty(), "the target has no address");
        Ok(targets)
    }

    async fn connect(&self, targets: Vec<Target>) -> Result<Stream> {
        let result = calibox_wireguard::connect(&self.stack, targets).await;
        result.map_err(|error| match &*self.failure.lock() {
            Some(reason) => error.context(reason.clone()),
            None => error,
        })
    }
}

/// For the DNS servers.
#[async_trait::async_trait]
impl Handler for View {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let ips = resolve_outside(&flow, self.resolver.as_deref()).await?;
        self.connect(self.targets(ips, flow.target.port).await?)
            .await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let ips = resolve_outside(&flow, self.resolver.as_deref()).await?;
        let (source, target) = self.targets(ips, flow.target.port).await?[0];
        Ok(Some(Box::new(self.stack.bind_udp(source, target)?)))
    }
}

struct Tunnel {
    view: View,
    dns: QueryNode,
    redial: Arc<Notify>,
    /// No new connections will come. The task ends when the last one does.
    detached: CancellationToken,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.detached.cancel();
    }
}

impl Tunnel {
    /// Returns once the server is reached. It does not wait for an answer of the server.
    async fn open(
        carrier: Arc<carrier::Client>,
        user: Id,
        tcp_buffer: usize,
        resolver: Option<Arc<HostResolver>>,
    ) -> Result<Self> {
        let stream = timeout(HANDSHAKE, carrier.open())
            .await
            .context("the server did not answer in time")??;
        let (ipv6, ipv6_seen) = watch::channel(None);
        let view = View {
            stack: Arc::new(Stack::new(&CLIENT, MTU, tcp_buffer)),
            ipv6: ipv6_seen,
            failure: Arc::default(),
            resolver,
        };
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tunnel = Self {
            dns: QueryNode {
                // Connections are kept by name, and must not be used in another tunnel.
                name: format!("lfp-{id}").into(),
                handler: Arc::new(view.clone()),
                remote_dns: true,
            },
            redial: Arc::default(),
            detached: CancellationToken::new(),
            view,
        };
        let driver = Driver {
            carrier,
            user,
            session: rand::random(),
            stack: tunnel.view.stack.clone(),
            ipv6,
            failure: tunnel.view.failure.clone(),
            redial: tunnel.redial.clone(),
            detached: tunnel.detached.clone(),
        };
        tokio::spawn(driver.run(stream));
        Ok(tunnel)
    }
}

enum End {
    /// Nobody uses the tunnel any more.
    Idle,
    Rejected(String),
}

struct Driver {
    carrier: Arc<carrier::Client>,
    user: Id,
    session: Id,
    stack: Arc<Stack>,
    ipv6: watch::Sender<Option<bool>>,
    failure: Arc<Mutex<Option<String>>>,
    redial: Arc<Notify>,
    detached: CancellationToken,
}

impl Driver {
    async fn run(self, first: Stream) {
        let mut stream = Some(first);
        while let Some(now) = stream.take() {
            match self.carry(now).await {
                Ok(End::Idle) => break,
                Ok(End::Rejected(reason)) => {
                    tracing::warn!("{reason}");
                    *self.failure.lock() = Some(reason);
                    break;
                }
                Err(error) => {
                    tracing::debug!(%error, "lfp lost the connection to its server");
                    if self.stack.is_idle() {
                        break;
                    }
                }
            }
            stream = self.connect_again().await;
        }
        self.stack.close();
    }

    /// The server keeps the address of the tunnel for a while, so the connections in it go on.
    async fn connect_again(&self) -> Option<Stream> {
        let deadline = Instant::now() + RESUME;
        let mut wait = Duration::from_millis(250);
        while Instant::now() < deadline {
            match timeout(HANDSHAKE, self.carrier.open()).await {
                Ok(Ok(stream)) => return Some(stream),
                Ok(Err(error)) => tracing::debug!(%error, "lfp cannot reach its server"),
                Err(_) => tracing::debug!("lfp cannot reach its server in time"),
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.redial.notified() => {}
            }
            wait = (wait * 2).min(Duration::from_secs(5));
        }
        *self.failure.lock() = Some("the lfp server cannot be reached".to_owned());
        None
    }

    async fn carry(&self, stream: Stream) -> Result<End> {
        let (read, write) = tokio::io::split(stream);
        let (queue, packets) = link::queue();
        let open = Addons {
            session: Some(self.session),
            mtu: Some(MTU),
            ..Default::default()
        };
        let _ = queue.try_send(Out::Frame(Kind::Open(self.user), open));
        let mut write = std::pin::pin!(link::write(write, packets));
        let end = tokio::select! {
            end = self.exchange(Reader::new(read), queue) => end?,
            result = &mut write => {
                result?;
                bail!("the connection was closed");
            }
        };
        // Sends what is left in the queue, which ends with `Close`.
        let _ = timeout(TICK, write).await;
        Ok(end)
    }

    async fn exchange(
        &self,
        mut reader: Reader<impl AsyncRead + Unpin>,
        queue: Queue,
    ) -> Result<End> {
        let mut timers = Timers::new();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut waiting = VecDeque::new();
        let mut delay = None;
        loop {
            // Our own TCP can wait for space in the queue, so nothing has to be dropped here.
            if waiting.is_empty() {
                let (packets, next) = self.stack.poll();
                waiting.extend(packets.into_iter().map(Out::packet));
                delay = next;
            }
            while let Some(packet) = waiting.pop_front() {
                timers.sent();
                if let Err(TrySendError::Full(packet)) = queue.try_send(packet) {
                    waiting.push_front(packet);
                    break;
                }
            }
            if self.detached.is_cancelled() && self.stack.is_idle() && waiting.is_empty() {
                let _ = queue.try_send(Out::Frame(Kind::Close, Addons::default()));
                return Ok(End::Idle);
            }
            tokio::select! {
                frame = reader.next() => {
                    timers.received();
                    let mut frame = Some(frame?);
                    for _ in 0..BATCH {
                        let Some((head, packet)) = frame.take() else { break };
                        if let Some(end) = self.receive(head, &packet, &queue)? {
                            return Ok(end);
                        }
                        frame = reader.buffered()?;
                    }
                    if let Some((head, packet)) = frame
                        && let Some(end) = self.receive(head, &packet, &queue)?
                    {
                        return Ok(end);
                    }
                }
                Ok(_) = queue.reserve(), if !waiting.is_empty() => {}
                () = self.stack.work(), if waiting.is_empty() => {}
                () = tokio::time::sleep(delay.unwrap_or(TICK)), if waiting.is_empty() && delay.is_some() => {}
                () = self.detached.cancelled(), if !self.detached.is_cancelled() => {}
                () = self.redial.notified() => bail!("the network has changed"),
                _ = tick.tick() => match timers.next(self.stack.is_idle()) {
                    Step::Wait => {}
                    Step::Ask => {
                        let ping = Addons { ping: Some(0), ..Default::default() };
                        let _ = queue.try_send(Out::Frame(Kind::Control, ping));
                    }
                    Step::Lost => bail!("the server does not answer"),
                    Step::Idle => {
                        let _ = queue.try_send(Out::Frame(Kind::Close, Addons::default()));
                        return Ok(End::Idle);
                    }
                },
            }
        }
    }

    fn receive(&self, head: Head, packet: &[u8], queue: &Queue) -> Result<Option<End>> {
        let addons = head.addons;
        match head.kind {
            Kind::Data => self.stack.receive(packet),
            Kind::Control => {
                if addons.mtu.is_some() {
                    self.ipv6.send_replace(Some(addons.ipv6));
                }
                if addons.ping.is_some() {
                    let pong = Addons {
                        pong: addons.ping,
                        ..Default::default()
                    };
                    let _ = queue.try_send(Out::Frame(Kind::Control, pong));
                }
            }
            Kind::Reject => {
                let reason = match addons.reason {
                    Some(frame::UNKNOWN_USER) => "the lfp server does not know this uuid",
                    Some(frame::NO_ADDRESS) => "the lfp server has no free address",
                    _ => "the lfp server refused the tunnel",
                };
                return Ok(Some(End::Rejected(reason.to_owned())));
            }
            Kind::Close => bail!("the server closed the tunnel"),
            Kind::Open(_) => bail!("unexpected frame"),
        }
        Ok(None)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Wait,
    Ask,
    Lost,
    Idle,
}

struct Timers {
    last_received: Instant,
    /// When something was sent that has had no answer yet.
    waiting_since: Option<Instant>,
    asked: bool,
    idle_since: Option<Instant>,
}

impl Timers {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_received: now,
            waiting_since: Some(now),
            asked: false,
            idle_since: None,
        }
    }

    fn sent(&mut self) {
        self.waiting_since.get_or_insert_with(Instant::now);
    }

    fn received(&mut self) {
        self.last_received = Instant::now();
        self.waiting_since = None;
        self.asked = false;
    }

    fn next(&mut self, idle: bool) -> Step {
        self.next_at(Instant::now(), idle)
    }

    fn next_at(&mut self, now: Instant, idle: bool) -> Step {
        if !idle {
            self.idle_since = None;
        } else if now - *self.idle_since.get_or_insert(now) >= IDLE {
            return Step::Idle;
        }
        match self.waiting_since {
            Some(since) if now - since >= SILENCE => Step::Lost,
            Some(since) if now - since >= ASK && !self.asked => {
                self.asked = true;
                Step::Ask
            }
            None if !idle && now - self.last_received >= KEEPALIVE => {
                self.waiting_since = Some(now);
                self.asked = true;
                Step::Ask
            }
            _ => Step::Wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_a_dead_connection() {
        let mut timers = Timers::new();
        let start = timers.last_received;
        let at = |timers: &mut Timers, secs, idle| {
            timers.next_at(start + Duration::from_secs(secs), idle)
        };
        assert_eq!(at(&mut timers, 1, false), Step::Wait);
        assert_eq!(at(&mut timers, 5, false), Step::Ask);
        assert_eq!(at(&mut timers, 6, false), Step::Wait);
        assert_eq!(at(&mut timers, 12, false), Step::Lost);
        timers.waiting_since = None;
        assert_eq!(at(&mut timers, 29, false), Step::Wait);
        assert_eq!(at(&mut timers, 30, false), Step::Ask);
        assert_eq!(at(&mut timers, 42, false), Step::Lost);
        timers.waiting_since = None;
        assert_eq!(at(&mut timers, 100, true), Step::Wait);
        assert_eq!(at(&mut timers, 399, true), Step::Wait);
        assert_eq!(at(&mut timers, 400, true), Step::Idle);
    }
}
