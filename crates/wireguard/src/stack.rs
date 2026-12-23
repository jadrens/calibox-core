//! The TCP/IP stack at the client end of the tunnel.
use anyhow::{Result, bail, ensure};
use calibox_transport::udp::Datagram;
use parking_lot::Mutex;
use smoltcp::{
    iface::{Interface, PollResult, SocketHandle, SocketSet},
    phy::{self, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::{Duration, Instant},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
        Ipv6Address, Ipv6Packet, TcpPacket, TcpSeqNumber,
    },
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
    sync::Notify,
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

struct Device {
    mtu: usize,
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl phy::Device for Device {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if self.outgoing.len() >= MAX_QUEUE {
            return None;
        }
        let packet = self.incoming.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        (self.outgoing.len() < MAX_QUEUE).then_some(TxToken(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// After a timeout, smoltcp goes back to the oldest unconfirmed byte, and puts that sequence number
/// in plain ACKs too. The other side may already have that byte, and then ignores the ACK as old.
/// If it runs smoltcp as well and is also resending, both sides wait forever. So plain ACKs carry
/// the newest sequence number here, as RFC 9293 (3.10.7.4) says.
fn fix_ack(packet: &mut [u8], sent: &mut HashMap<u16, TcpSeqNumber>) {
    let (src, dst, start) = if let Ok(ip) = Ipv4Packet::new_checked(&*packet) {
        if ip.next_header() != IpProtocol::Tcp {
            return;
        }
        let start = usize::from(ip.header_len());
        (
            IpAddress::Ipv4(ip.src_addr()),
            IpAddress::Ipv4(ip.dst_addr()),
            start,
        )
    } else if let Ok(ip) = Ipv6Packet::new_checked(&*packet) {
        if ip.next_header() != IpProtocol::Tcp {
            return;
        }
        (
            IpAddress::Ipv6(ip.src_addr()),
            IpAddress::Ipv6(ip.dst_addr()),
            ip.header_len(),
        )
    } else {
        return;
    };
    let Ok(mut tcp) = TcpPacket::new_checked(&mut packet[start..]) else {
        return;
    };
    let (port, seq, len) = (tcp.src_port(), tcp.seq_number(), tcp.segment_len());
    if tcp.syn() {
        sent.insert(port, seq + len);
        return;
    }
    let Some(end) = sent.get_mut(&port) else {
        return;
    };
    if seq + len > *end {
        *end = seq + len;
    } else if len == 0 && !tcp.rst() && seq < *end {
        tcp.set_seq_number(*end);
        tcp.fill_checksum(&src, &dst);
    }
}

struct Closing {
    handle: SocketHandle,
    port: u16,
    deadline: Instant,
}

struct State {
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    ports: HashSet<u16>,
    /// The end of the data sent so far on each TCP port.
    sent: HashMap<u16, TcpSeqNumber>,
    closing: Vec<Closing>,
    closed: bool,
}

pub(crate) struct Stack {
    state: Mutex<State>,
    /// Wakes the tunnel when a socket has something to send.
    work: Notify,
    tcp_buffer: usize,
}

impl Stack {
    pub(crate) fn new(addresses: &[IpAddr], mtu: u16, tcp_buffer: usize) -> Self {
        let mut device = Device {
            mtu: mtu.into(),
            incoming: VecDeque::new(),
            outgoing: VecDeque::new(),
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
                sent: HashMap::new(),
                closing: Vec::new(),
                closed: false,
            }),
            work: Notify::new(),
            tcp_buffer,
        }
    }

    pub(crate) async fn work(&self) {
        self.work.notified().await;
    }

    pub(crate) fn receive(&self, packet: &[u8]) {
        let mut state = self.state.lock();
        if state.device.incoming.len() < MAX_QUEUE {
            state.device.incoming.push_back(packet.to_vec());
        }
    }

    /// Runs the sockets. Returns the packets to send and when to call this again.
    pub(crate) fn poll(&self) -> (VecDeque<Vec<u8>>, Option<std::time::Duration>) {
        let mut state = self.state.lock();
        let State {
            iface,
            device,
            sockets,
            ports,
            sent,
            closing,
            ..
        } = &mut *state;
        let now = Instant::now();
        while iface.poll(now, device, sockets) == PollResult::SocketStateChanged
            && device.outgoing.len() < MAX_QUEUE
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
            sent.remove(&old.port);
            false
        });
        for packet in &mut device.outgoing {
            fix_ack(packet, sent);
        }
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

    pub(crate) fn is_idle(&self) -> bool {
        self.state.lock().sockets.iter().next().is_none()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    /// Fails all connections.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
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
        bail!("no free port in the WireGuard tunnel")
    }

    pub(crate) async fn connect(
        self: &Arc<Self>,
        source: IpAddr,
        target: SocketAddr,
    ) -> Result<TcpStream> {
        let stream = {
            let state = &mut *self.state.lock();
            ensure!(!state.closed, "the WireGuard tunnel is closed");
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

    pub(crate) fn bind_udp(
        self: &Arc<Self>,
        source: IpAddr,
        target: SocketAddr,
    ) -> Result<UdpFlow> {
        let state = &mut *self.state.lock();
        ensure!(!state.closed, "the WireGuard tunnel is closed");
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

pub(crate) struct TcpStream {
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

pub(crate) struct UdpFlow {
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
            return Poll::Ready(Err(anyhow::anyhow!("the WireGuard tunnel is closed")));
        }
        f(state.sockets.get_mut(self.handle))
    }
}

#[async_trait::async_trait]
impl Datagram for UdpFlow {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if packet.len() > self.max_payload {
            tracing::debug!(
                len = packet.len(),
                "UDP packet too large for the WireGuard tunnel"
            );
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

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(seq: i32, payload: usize) -> Vec<u8> {
        let mut data = vec![0; 40 + payload];
        let mut ip = Ipv4Packet::new_unchecked(&mut data[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40 + payload as u16);
        ip.set_next_header(IpProtocol::Tcp);
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(1);
        tcp.set_dst_port(2);
        tcp.set_header_len(20);
        tcp.set_seq_number(TcpSeqNumber(seq));
        tcp.set_ack(true);
        data
    }

    #[test]
    fn plain_acks_carry_the_newest_sequence_number() {
        let mut sent = HashMap::from([(1, TcpSeqNumber(100))]);
        let mut send = |seq, payload| {
            let mut data = packet(seq, payload);
            fix_ack(&mut data, &mut sent);
            let tcp = TcpPacket::new_checked(&data[20..]).unwrap();
            let zero = IpAddress::v4(0, 0, 0, 0);
            (tcp.seq_number().0, tcp.verify_checksum(&zero, &zero))
        };
        assert_eq!(send(100, 50).0, 100);
        assert_eq!(send(150, 50).0, 150);
        // Sent again after a timeout.
        assert_eq!(send(100, 50).0, 100);
        assert_eq!(send(100, 0), (200, true));
        assert_eq!(send(200, 0).0, 200);
    }
}
