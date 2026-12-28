//! The TCP/IP stack at the client end of the tunnel.
use crate::nat::{self, Side};
use anyhow::{Context as _, Result, bail, ensure};
use calibox_transport::{
    Deliver, PacketFlow,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    udp::Datagram,
};
use calibox_tun::{
    icmp::{build_echo_request, parse_echo_reply},
    segments::Segments,
};
use parking_lot::Mutex;
use smoltcp::{
    iface::{Interface, PollResult, SocketHandle, SocketSet},
    phy::{self, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, oneshot},
};

/// Packets that wait for the tunnel. TCP slows down when the queue is full.
const MAX_QUEUE: usize = 512;
const UDP_BUFFER: usize = 256 * 1024;
const UDP_PACKETS: usize = 128;
/// How long the other side may leave data unanswered.
const TCP_TIMEOUT: Duration = Duration::from_secs(75);
/// How long a closed connection may take to say goodbye.
const LINGER: Duration = Duration::from_secs(10);
const FIRST_PORT: u16 = 32768;
/// Pings that wait for an answer.
const MAX_PINGS: usize = 1024;

struct Device {
    mtu: usize,
    /// `true` marks a packet whose confirmation has already gone ahead of it.
    incoming: VecDeque<(Vec<u8>, bool)>,
    outgoing: VecDeque<Vec<u8>>,
    /// How many packets the sockets may put there.
    limit: usize,
    /// Pings and packets of connections that pass through.
    others: VecDeque<Vec<u8>>,
    segments: Segments<u16>,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>, &'a mut Segments<u16>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.1.outgoing(&mut packet, |local, _| local.port());
        self.0.push_back(packet);
        result
    }
}

impl phy::Device for Device {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if self.outgoing.len() >= self.limit {
            return None;
        }
        let (mut packet, checked) = self.incoming.pop_front()?;
        if !checked && let Some(early) = self.segments.incoming(&packet, |local, _| local.port()) {
            let segment = std::mem::replace(&mut packet, early.packet);
            if early.keep_segment {
                self.incoming.push_front((segment, true));
            }
        }
        Some((
            RxToken(packet),
            TxToken(&mut self.outgoing, &mut self.segments),
        ))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        (self.outgoing.len() < self.limit)
            .then_some(TxToken(&mut self.outgoing, &mut self.segments))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Closing {
    handle: SocketHandle,
    port: u16,
    deadline: Instant,
}

/// The target, and the number of the ping.
type PingKey = (IpAddr, u16);

/// A connection of somebody else, whose packets only pass through.
struct Passing {
    client: SocketAddr,
    source: SocketAddr,
    target: SocketAddr,
    /// Where the client sends its packets, which can be a Fake-IP.
    seen: SocketAddr,
    deliver: Deliver,
}

struct State {
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    ports: HashSet<u16>,
    closing: Vec<Closing>,
    pings: HashMap<PingKey, oneshot::Sender<IcmpEchoReply>>,
    /// By the port in the tunnel.
    passing: HashMap<u16, Passing>,
    closed: bool,
}

pub struct Stack {
    state: Mutex<State>,
    /// Wakes the tunnel when a socket has something to send.
    work: Notify,
    tcp_buffer: usize,
}

impl Stack {
    pub fn new(addresses: &[IpAddr], mtu: u16, tcp_buffer: usize) -> Self {
        let mut device = Device {
            mtu: mtu.into(),
            incoming: VecDeque::new(),
            outgoing: VecDeque::new(),
            limit: MAX_QUEUE,
            others: VecDeque::new(),
            segments: Segments::default(),
        };
        let mut config = smoltcp::iface::Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|list| {
            for ip in addresses {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                // The configuration allows one address of each family, and there is room for both.
                let _ = list.push(IpCidr::new((*ip).into(), prefix));
            }
        });
        // There is no real gateway on a tunnel, but sending needs a route.
        let routes = iface.routes_mut();
        let _ = routes.add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = routes.add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        Self {
            state: Mutex::new(State {
                iface,
                device,
                sockets: SocketSet::new(Vec::new()),
                ports: HashSet::new(),
                closing: Vec::new(),
                pings: HashMap::new(),
                passing: HashMap::new(),
                closed: false,
            }),
            work: Notify::new(),
            tcp_buffer,
        }
    }

    pub async fn work(&self) {
        self.work.notified().await;
    }

    pub fn receive(&self, packet: &[u8]) {
        let mut state = self.state.lock();
        if !state.pings.is_empty()
            && let Some((from, reply)) = parse_echo_reply(packet)
            && let Some(ping) = state.pings.remove(&(from, reply.id))
        {
            let _ = ping.send(reply);
            return;
        }
        if !state.passing.is_empty()
            && let Some((from, to)) = nat::tcp_ends(packet)
            && let Some(passing) = state.passing.get(&to.port())
            && (from, to) == (passing.target, passing.source)
        {
            let (client, target, seen) = (passing.client, passing.target, passing.seen);
            let deliver = passing.deliver.clone();
            let mtu = state.device.mtu as u16;
            drop(state);
            let mut packet = packet.to_vec();
            nat::rewrite_tcp(&mut packet, Side::Destination, to, client);
            nat::rewrite_tcp(&mut packet, Side::Source, target, seen);
            nat::limit_mss(&mut packet, mtu);
            deliver(packet);
            return;
        }
        if state.device.incoming.len() < MAX_QUEUE {
            state.device.incoming.push_back((packet.to_vec(), false));
        }
    }

    /// Runs the sockets. Returns the packets to send and when to call this again.
    pub fn poll(&self) -> (VecDeque<Vec<u8>>, Option<std::time::Duration>) {
        let mut packets = self.take_others();
        let (mut own, delay) = self.poll_sockets(MAX_QUEUE);
        packets.append(&mut own);
        (packets, delay)
    }

    /// Pings and packets of connections that pass through. They do not wait for the sockets.
    pub fn take_others(&self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.state.lock().device.others)
    }

    /// Like [`Self::poll`], but only for the sockets, which send about `limit` packets at most.
    pub fn poll_sockets(&self, limit: usize) -> (VecDeque<Vec<u8>>, Option<std::time::Duration>) {
        let mut state = self.state.lock();
        let State {
            iface,
            device,
            sockets,
            ports,
            closing,
            ..
        } = &mut *state;
        device.limit = limit;
        let now = Instant::now();
        while iface.poll(now, device, sockets) == PollResult::SocketStateChanged
            && device.outgoing.len() < limit
            && !device.incoming.is_empty()
        {}
        closing.retain(|old| {
            let socket = sockets.get_mut::<tcp::Socket>(old.handle);
            let done = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
            if !done && now < old.deadline {
                return true;
            }
            sockets.remove(old.handle);
            ports.remove(&old.port);
            device.segments.remove(&old.port);
            false
        });
        let mut delay = iface.poll_delay(now, sockets);
        if !device.incoming.is_empty() {
            delay = Some(Duration::ZERO);
        }
        if let Some(old) = closing.iter().map(|old| old.deadline).min() {
            let left = if old > now { old - now } else { Duration::ZERO };
            delay = Some(delay.map_or(left, |delay| delay.min(left)));
        }
        (std::mem::take(&mut device.outgoing), delay.map(Into::into))
    }

    pub fn is_idle(&self) -> bool {
        let state = self.state.lock();
        state.pings.is_empty() && state.passing.is_empty() && state.sockets.iter().next().is_none()
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    /// Fails all connections.
    pub fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.pings.clear();
        for (_, socket) in state.sockets.iter_mut() {
            match socket {
                smoltcp::socket::Socket::Tcp(socket) => socket.abort(),
                smoltcp::socket::Socket::Udp(socket) => socket.close(),
                // Other crates may enable more kinds. None is used here.
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    fn take_port(state: &mut State) -> Result<u16> {
        for _ in 0..64 {
            let port = rand::Rng::gen_range(&mut rand::thread_rng(), FIRST_PORT..=u16::MAX);
            if state.ports.insert(port) {
                return Ok(port);
            }
        }
        bail!("no free port in the tunnel")
    }

    pub async fn connect(
        self: &Arc<Self>,
        source: IpAddr,
        target: SocketAddr,
    ) -> Result<TcpStream> {
        let stream = {
            let state = &mut *self.state.lock();
            ensure!(!state.closed, "the tunnel is closed");
            let buffer = || tcp::SocketBuffer::new(vec![0; self.tcp_buffer]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            socket.set_congestion_control(tcp::CongestionControl::Cubic);
            socket.set_nagle_enabled(false);
            socket.set_timeout(Some(TCP_TIMEOUT));
            let port = Self::take_port(state)?;
            let local = IpEndpoint::new(source.into(), port);
            if let Err(error) =
                socket.connect(state.iface.context(), IpEndpoint::from(target), local)
            {
                state.ports.remove(&port);
                bail!("cannot connect to {target}: {error}");
            }
            TcpStream {
                stack: self.clone(),
                handle: state.sockets.add(socket),
                port,
            }
        };
        self.work.notify_one();
        poll_fn(|cx| {
            stream.with(|socket| match socket.state() {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                tcp::State::Closed => {
                    Poll::Ready(Err(anyhow::anyhow!("connection refused by {target}")))
                }
                _ => Poll::Ready(Ok(())),
            })
        })
        .await?;
        Ok(stream)
    }

    /// Waits for the answer as long as it takes.
    pub async fn ping(
        &self,
        source: IpAddr,
        target: IpAddr,
        echo: &IcmpEchoRequest,
    ) -> Result<IcmpEchoReply> {
        let (sender, reply) = oneshot::channel();
        let _waiting = {
            let state = &mut *self.state.lock();
            ensure!(!state.closed, "the tunnel is closed");
            ensure!(
                state.pings.len() < MAX_PINGS && state.device.others.len() < MAX_QUEUE,
                "too many pings in the tunnel"
            );
            // The number that the client chose can be in use by another one.
            let key = loop {
                let key = (target, rand::random());
                if !state.pings.contains_key(&key) {
                    break key;
                }
            };
            let packet = build_echo_request(source, target, key.1, echo.seq, &echo.payload)
                .context("cannot build the ping")?;
            ensure!(
                packet.len() <= state.device.mtu,
                "the ping is too large for the tunnel"
            );
            state.device.others.push_back(packet);
            state.pings.insert(key, sender);
            Waiting { stack: self, key }
        };
        self.work.notify_one();
        let reply = reply.await.context("the tunnel was closed")?;
        Ok(IcmpEchoReply {
            id: echo.id,
            ..reply
        })
    }

    /// Lets the packets of a TCP connection from `client` through, with an address and a port of
    /// this tunnel. The client can send them to another address than `target`.
    pub fn open_packets(
        self: &Arc<Self>,
        source: IpAddr,
        target: SocketAddr,
        client: SocketAddr,
        deliver: Deliver,
    ) -> Result<PassingFlow> {
        let state = &mut *self.state.lock();
        ensure!(!state.closed, "the tunnel is closed");
        let source = SocketAddr::new(source, Self::take_port(state)?);
        let passing = Passing {
            client,
            source,
            target,
            seen: target,
            deliver,
        };
        state.passing.insert(source.port(), passing);
        Ok(PassingFlow {
            stack: self.clone(),
            client,
            source,
        })
    }

    pub fn bind_udp(self: &Arc<Self>, source: IpAddr, target: SocketAddr) -> Result<UdpFlow> {
        let state = &mut *self.state.lock();
        ensure!(!state.closed, "the tunnel is closed");
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
                vec![0; UDP_BUFFER],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        let port = Self::take_port(state)?;
        if let Err(error) = socket.bind(IpEndpoint::new(source.into(), port)) {
            state.ports.remove(&port);
            bail!("cannot open a UDP socket in the tunnel: {error}");
        }
        Ok(UdpFlow {
            stack: self.clone(),
            handle: state.sockets.add(socket),
            port,
            target,
            peer: None,
            // IPv6 has no fragmentation here.
            max_payload: match target {
                SocketAddr::V4(_) => 8192,
                SocketAddr::V6(_) => state.device.mtu - 48,
            },
        })
    }
}

pub struct PassingFlow {
    stack: Arc<Stack>,
    client: SocketAddr,
    source: SocketAddr,
}

impl PacketFlow for PassingFlow {
    fn send(&self, mut packet: Vec<u8>) -> bool {
        let mut state = self.stack.state.lock();
        if state.closed {
            return false;
        }
        let State {
            device, passing, ..
        } = &mut *state;
        let Some((_, seen)) = nat::tcp_ends(&packet) else {
            return true;
        };
        let Some(passing) = passing.get_mut(&self.source.port()) else {
            return false;
        };
        passing.seen = seen;
        // TCP sends again what is lost here.
        if packet.len() <= device.mtu
            && device.others.len() < MAX_QUEUE
            && nat::rewrite_tcp(&mut packet, Side::Source, self.client, self.source)
            && nat::rewrite_tcp(&mut packet, Side::Destination, seen, passing.target)
        {
            nat::limit_mss(&mut packet, device.mtu as u16);
            device.others.push_back(packet);
            drop(state);
            self.stack.work.notify_one();
        }
        true
    }

    fn is_closed(&self) -> bool {
        self.stack.is_closed()
    }
}

impl Drop for PassingFlow {
    fn drop(&mut self) {
        let mut state = self.stack.state.lock();
        state.passing.remove(&self.source.port());
        state.ports.remove(&self.source.port());
        drop(state);
        self.stack.work.notify_one();
    }
}

struct Waiting<'a> {
    stack: &'a Stack,
    key: PingKey,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.stack.state.lock().pings.remove(&self.key);
    }
}

pub struct TcpStream {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
}

impl TcpStream {
    fn with<T>(&self, f: impl FnOnce(&mut tcp::Socket<'static>) -> T) -> T {
        f(self.stack.state.lock().sockets.get_mut(self.handle))
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let read = self.with(|socket| {
            if socket.can_recv() {
                let n = socket
                    .recv_slice(buf.initialize_unfilled())
                    .map_err(io::Error::other)?;
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if socket.may_recv() {
                socket.register_recv_waker(cx.waker());
                return Poll::Pending;
            }
            // `Finished` is an orderly end. Anything else is a reset or a timeout.
            Poll::Ready(match socket.recv(|_| (0, ())) {
                Err(tcp::RecvError::Finished) | Ok(()) => Ok(()),
                Err(tcp::RecvError::InvalidState) => Err(io::ErrorKind::ConnectionReset.into()),
            })
        });
        if read.is_ready() {
            // The window may have grown.
            self.stack.work.notify_one();
        }
        read
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.with(|socket| {
            if !socket.may_send() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if !data.is_empty() && !socket.can_send() {
                socket.register_send_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(socket.send_slice(data).map_err(io::Error::other))
        });
        if written.is_ready() {
            self.stack.work.notify_one();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|socket| socket.close());
        self.stack.work.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let state = &mut *self.stack.state.lock();
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.may_recv() && socket.may_send() {
            // Dropped in the middle, so the other side must not take it for the end of the data.
            socket.abort();
        } else {
            socket.close();
        }
        state.closing.push(Closing {
            handle: self.handle,
            port: self.port,
            deadline: Instant::now() + LINGER,
        });
        self.stack.work.notify_one();
    }
}

pub struct UdpFlow {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
    target: SocketAddr,
    /// Who sent the last packet, if it was not the target.
    peer: Option<SocketAddr>,
    max_payload: usize,
}

impl UdpFlow {
    fn poll<T>(
        &self,
        f: impl FnOnce(&mut udp::Socket<'static>) -> Poll<Result<T>>,
    ) -> Poll<Result<T>> {
        let state = &mut *self.stack.state.lock();
        if state.closed {
            return Poll::Ready(Err(anyhow::anyhow!("the tunnel is closed")));
        }
        f(state.sockets.get_mut(self.handle))
    }
}

#[async_trait::async_trait]
impl Datagram for UdpFlow {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if packet.len() > self.max_payload {
            tracing::debug!(len = packet.len(), "UDP packet too large for the tunnel");
            return Ok(());
        }
        poll_fn(|cx| {
            self.poll(|socket| {
                if !socket.can_send() {
                    socket.register_send_waker(cx.waker());
                    return Poll::Pending;
                }
                match socket.send_slice(&packet, IpEndpoint::from(self.target)) {
                    Err(udp::SendError::BufferFull) => {
                        socket.register_send_waker(cx.waker());
                        Poll::Pending
                    }
                    result => Poll::Ready(result.map_err(|error| anyhow::anyhow!("{error}"))),
                }
            })
        })
        .await?;
        self.stack.work.notify_one();
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (data, from) = poll_fn(|cx| {
            self.poll(|socket| {
                if !socket.can_recv() {
                    socket.register_recv_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(match socket.recv() {
                    Ok((data, meta)) => Ok((data.to_vec(), meta.endpoint)),
                    Err(error) => Err(anyhow::anyhow!("{error}")),
                })
            })
        })
        .await?;
        let from = SocketAddr::new(to_std(from.addr), from.port);
        self.peer = (from != self.target).then_some(from);
        Ok(data)
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.peer
    }
}

fn to_std(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(ip) => ip.into(),
        IpAddress::Ipv6(ip) => ip.into(),
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        let state = &mut *self.stack.state.lock();
        state.sockets.remove(self.handle);
        state.ports.remove(&self.port);
        self.stack.work.notify_one();
    }
}
