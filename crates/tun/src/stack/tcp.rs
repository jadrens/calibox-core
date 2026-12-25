use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use etherparse::IpSlice;
use parking_lot::Mutex;
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, PollResult, SocketHandle, SocketSet},
    phy::{self, Checksum, DeviceCapabilities, Medium},
    socket::tcp,
    time::{Duration, Instant},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address,
        Ipv6Packet, TcpPacket, TcpSeqNumber,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, OwnedSemaphorePermit},
};

use super::{Dispatcher, Endpoints};
use crate::checksum::{ChecksumFn, finalize_checksum};

const MAX_OUTGOING: usize = 512;
const KEEP_ALIVE: Duration = Duration::from_secs(28);
const TCP_TIMEOUT: Duration = Duration::from_secs(7200);
const SYN_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSING_DATA_STALL: Duration = Duration::from_secs(120);
const CLOSING_FIN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Default)]
pub(super) enum Clock {
    #[default]
    Monotonic,
    #[cfg(test)]
    Manual(Arc<std::sync::atomic::AtomicI64>),
}

impl Clock {
    #[inline]
    fn now(&self) -> Instant {
        match self {
            Self::Monotonic => Instant::from(std::time::Instant::now()),
            #[cfg(test)]
            Self::Manual(micros) => {
                Instant::from_micros(micros.load(std::sync::atomic::Ordering::SeqCst))
            }
        }
    }
}

fn device_capabilities(mtu: usize) -> DeviceCapabilities {
    let mut caps = DeviceCapabilities::default();
    caps.medium = Medium::Ip;
    caps.max_transmission_unit = mtu;
    // IPv4 header and IPv4/IPv6 TCP checksums are verified on ingress and filled on egress
    // using the startup-selected SIMD/scalar `ChecksumFn`.
    caps.checksum.ipv4 = Checksum::None;
    caps.checksum.tcp = Checksum::None;
    caps
}

/// Verifies inbound IPv4 header checksum (for IPv4) and TCP pseudo-header + payload checksum.
pub(super) fn verify_tcp_checksums(
    ip: &IpSlice<'_>,
    tcp_bytes: &[u8],
    checksum_fn: ChecksumFn,
) -> bool {
    if tcp_bytes.len() < 20 {
        return false;
    }
    let len = tcp_bytes.len() as u32;
    let len_sum = (len >> 16) + (len & 0xffff);
    match ip {
        IpSlice::Ipv4(v4) => {
            let hdr = v4.header().slice();
            if finalize_checksum(checksum_fn(hdr)) != 0 {
                return false;
            }
            let sum = checksum_fn(&hdr[12..20]) + 6u32 + len_sum + checksum_fn(tcp_bytes);
            finalize_checksum(sum) == 0
        }
        IpSlice::Ipv6(v6) => {
            let hdr = v6.header().slice();
            let sum = checksum_fn(&hdr[8..40]) + 6u32 + len_sum + checksum_fn(tcp_bytes);
            finalize_checksum(sum) == 0
        }
    }
}

fn fill_outbound_checksums(packet: &mut [u8], checksum_fn: ChecksumFn) {
    let Some(&first) = packet.first() else {
        return;
    };
    match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
            if total < ihl {
                return;
            }
            packet[10..12].copy_from_slice(&[0, 0]);
            let ip_csum = finalize_checksum(checksum_fn(&packet[..ihl]));
            packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            if packet[9] == 6 && total >= ihl + 20 {
                packet[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);
                let tcp_len = (total - ihl) as u32;
                let sum = checksum_fn(&packet[12..20])
                    + 6u32
                    + tcp_len
                    + checksum_fn(&packet[ihl..total]);
                let tcp_csum = finalize_checksum(sum);
                packet[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            }
        }
        6 => {
            if packet.len() < 40 {
                return;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let end = (40 + payload_len).min(packet.len());
            if packet[6] == 6 && end >= 60 {
                let tcp_len = (end - 40) as u32;
                packet[40 + 16..40 + 18].copy_from_slice(&[0, 0]);
                let sum =
                    checksum_fn(&packet[8..40]) + 6u32 + tcp_len + checksum_fn(&packet[40..end]);
                let tcp_csum = finalize_checksum(sum);
                packet[40 + 16..40 + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            }
        }
        _ => {}
    }
}

/// Ensures plain ACKs after an RTO carry the highest sent sequence number (RFC 9293 §3.10.7.4).
/// Runs before `fill_outbound_checksums`, so no extra checksum pass is needed.
fn fix_ack_seq(packet: &mut [u8], sent: &mut HashMap<Endpoints, TcpSeqNumber>) {
    let (srv_ip, cli_ip, start) = if let Ok(ip) = Ipv4Packet::new_checked(&*packet) {
        if ip.next_header() != IpProtocol::Tcp {
            return;
        }
        let start = usize::from(ip.header_len());
        (
            IpAddr::V4(ip.src_addr().into()),
            IpAddr::V4(ip.dst_addr().into()),
            start,
        )
    } else if let Ok(ip) = Ipv6Packet::new_checked(&*packet) {
        if ip.next_header() != IpProtocol::Tcp {
            return;
        }
        (
            IpAddr::V6(ip.src_addr().into()),
            IpAddr::V6(ip.dst_addr().into()),
            ip.header_len(),
        )
    } else {
        return;
    };
    let Ok(mut tcp) = TcpPacket::new_checked(&mut packet[start..]) else {
        return;
    };
    let endpoints = Endpoints {
        source: SocketAddr::new(cli_ip, tcp.dst_port()),
        target: SocketAddr::new(srv_ip, tcp.src_port()),
    };
    let (seq, len) = (tcp.seq_number(), tcp.segment_len());
    if tcp.syn() {
        sent.insert(endpoints, seq + len);
        return;
    }
    let Some(end) = sent.get_mut(&endpoints) else {
        return;
    };
    if seq + len > *end {
        *end = seq + len;
    } else if len == 0 && !tcp.rst() && seq < *end {
        tcp.set_seq_number(*end);
    }
}

struct InitDevice {
    mtu: usize,
}

impl phy::Device for InitDevice {
    type RxToken<'a> = SliceRxToken<'a>;
    type TxToken<'a> = DummyTxToken;

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        device_capabilities(self.mtu)
    }
}

struct DummyTxToken;

impl phy::TxToken for DummyTxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        f(&mut buf)
    }
}

struct SliceRxToken<'a>(&'a [u8]);

impl phy::RxToken for SliceRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

struct OutTxToken<'a> {
    checksum_fn: ChecksumFn,
    sent: &'a mut HashMap<Endpoints, TcpSeqNumber>,
    outgoing: &'a mut VecDeque<Vec<u8>>,
}

impl phy::TxToken for OutTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        fix_ack_seq(&mut packet, self.sent);
        fill_outbound_checksums(&mut packet, self.checksum_fn);
        self.outgoing.push_back(packet);
        result
    }
}

struct SinglePacketDevice<'p, 's> {
    mtu: usize,
    checksum_fn: ChecksumFn,
    incoming: Option<&'p [u8]>,
    sent: &'s mut HashMap<Endpoints, TcpSeqNumber>,
    outgoing: &'s mut VecDeque<Vec<u8>>,
}

impl<'p> phy::Device for SinglePacketDevice<'p, '_> {
    type RxToken<'a>
        = SliceRxToken<'p>
    where
        Self: 'a;
    type TxToken<'a>
        = OutTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.outgoing.len() >= MAX_OUTGOING {
            return None;
        }
        let pkt = self.incoming.take()?;
        Some((
            SliceRxToken(pkt),
            OutTxToken {
                checksum_fn: self.checksum_fn,
                sent: self.sent,
                outgoing: self.outgoing,
            },
        ))
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        (self.outgoing.len() < MAX_OUTGOING).then_some(OutTxToken {
            checksum_fn: self.checksum_fn,
            sent: self.sent,
            outgoing: self.outgoing,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        device_capabilities(self.mtu)
    }
}

struct ActiveConn {
    handle: SocketHandle,
    syn_deadline: Option<Instant>,
}

struct Closing {
    handle: SocketHandle,
    endpoints: Endpoints,
    started_at: Instant,
    last_queue: usize,
    last_state: tcp::State,
    last_progress: Instant,
}

impl Closing {
    fn stall_timeout(&self) -> Duration {
        if self.last_queue > 0
            || matches!(
                self.last_state,
                tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck
            )
        {
            CLOSING_DATA_STALL
        } else {
            CLOSING_FIN_TIMEOUT
        }
    }

    fn deadline(&self) -> Instant {
        (self.last_progress + self.stall_timeout()).min(self.started_at + TCP_TIMEOUT)
    }
}

struct State {
    iface: Interface,
    sockets: SocketSet<'static>,
    active: HashMap<Endpoints, ActiveConn>,
    sent: HashMap<Endpoints, TcpSeqNumber>,
    closing: Vec<Closing>,
    outgoing: VecDeque<Vec<u8>>,
}

impl State {
    fn poll_single(&mut self, now: Instant, pkt: &[u8], mtu: usize, checksum_fn: ChecksumFn) {
        let Self {
            iface,
            sockets,
            sent,
            outgoing,
            ..
        } = self;
        let mut dev = SinglePacketDevice {
            mtu,
            checksum_fn,
            incoming: Some(pkt),
            sent,
            outgoing,
        };
        let _ = iface.poll_ingress_single(now, &mut dev, sockets);
    }

    fn poll_all_egress(&mut self, now: Instant, mtu: usize, checksum_fn: ChecksumFn) {
        let Self {
            iface,
            sockets,
            sent,
            outgoing,
            ..
        } = self;
        iface.poll_maintenance(now);
        let mut dev = SinglePacketDevice {
            mtu,
            checksum_fn,
            incoming: None,
            sent,
            outgoing,
        };
        while iface.poll_egress(now, &mut dev, sockets) == PollResult::SocketStateChanged
            && dev.outgoing.len() < MAX_OUTGOING
        {}
    }
}

pub(super) struct AcceptedTcp {
    pub stream: TcpStream,
    pub permit: OwnedSemaphorePermit,
    pub source: SocketAddr,
    pub target: SocketAddr,
    pub dscp: u8,
}

pub(super) struct TcpStack {
    state: Mutex<State>,
    work: Notify,
    mtu: usize,
    tcp_buffer: usize,
    checksum_fn: ChecksumFn,
    clock: Clock,
}

impl TcpStack {
    pub(super) fn new_with_clock(
        mtu: u16,
        tcp_buffer: u32,
        checksum_fn: ChecksumFn,
        clock: Clock,
    ) -> Self {
        let mtu = usize::from(mtu);
        let mut init_dev = InitDevice { mtu };
        let mut cfg = InterfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut init_dev, clock.now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0))
                .expect("iface IPv4");
            addrs
                .push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0))
                .expect("iface IPv6");
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        iface.set_any_ip(true);

        Self {
            state: Mutex::new(State {
                iface,
                sockets: SocketSet::new(Vec::new()),
                active: HashMap::new(),
                sent: HashMap::new(),
                closing: Vec::new(),
                outgoing: VecDeque::new(),
            }),
            work: Notify::new(),
            mtu,
            // Each socket has 2 buffers (rx + tx) instead of netstack-smoltcp's 4 buffers,
            // so 2x per-buffer keeps total per-connection memory (4x config) identical while
            // avoiding zero-window stalls under 64 KiB relay chunks.
            tcp_buffer: (tcp_buffer as usize).max(8 * 1024).saturating_mul(2),
            checksum_fn,
            clock,
        }
    }

    pub(super) fn checksum_fn(&self) -> ChecksumFn {
        self.checksum_fn
    }

    pub(super) async fn work(&self) {
        self.work.notified().await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn ingest(
        self: &Arc<Self>,
        source: SocketAddr,
        target: SocketAddr,
        dscp: u8,
        is_pure_syn: bool,
        is_rst: bool,
        raw_packet: &[u8],
        dispatcher: &Dispatcher,
    ) -> Option<AcceptedTcp> {
        let mut state = self.state.lock();
        if state.outgoing.len() >= MAX_OUTGOING {
            return None;
        }
        let now = self.clock.now();
        let endpoints = Endpoints { source, target };

        if is_pure_syn {
            if state.active.contains_key(&endpoints) {
                state.poll_single(now, raw_packet, self.mtu, self.checksum_fn);
                return None;
            }
            if let Some(pos) = state.closing.iter().position(|c| c.endpoints == endpoints) {
                let old = state.closing.swap_remove(pos);
                state.sockets.remove(old.handle);
                state.sent.remove(&endpoints);
            }
            let permit = dispatcher.reserve_tcp()?;
            let rx = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer]);
            let tx = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer]);
            let mut socket = tcp::Socket::new(rx, tx);
            socket.set_congestion_control(tcp::CongestionControl::None);
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            socket.set_keep_alive(Some(KEEP_ALIVE));
            socket.set_timeout(Some(TCP_TIMEOUT));
            if socket.listen(target).is_err() {
                return None;
            }
            let handle = state.sockets.add(socket);
            state.poll_single(now, raw_packet, self.mtu, self.checksum_fn);
            let sock_state = state.sockets.get::<tcp::Socket>(handle).state();
            if sock_state == tcp::State::Listen {
                state.sockets.remove(handle);
                return None;
            }
            let syn_deadline = matches!(sock_state, tcp::State::SynSent | tcp::State::SynReceived)
                .then(|| now + SYN_TIMEOUT);
            state.active.insert(
                endpoints,
                ActiveConn {
                    handle,
                    syn_deadline,
                },
            );
            return Some(AcceptedTcp {
                stream: TcpStream {
                    stack: self.clone(),
                    handle,
                    endpoints,
                    shutdown_called: false,
                },
                permit,
                source,
                target,
                dscp,
            });
        }

        state.poll_single(now, raw_packet, self.mtu, self.checksum_fn);
        let State {
            sockets,
            active,
            closing,
            ..
        } = &mut *state;
        if let Some(conn) = active.get_mut(&endpoints)
            && conn.syn_deadline.is_some()
        {
            let sock_state = sockets.get::<tcp::Socket>(conn.handle).state();
            if !matches!(
                sock_state,
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
            ) {
                conn.syn_deadline = None;
            }
        } else if !is_rst && let Some(old) = closing.iter_mut().find(|c| c.endpoints == endpoints) {
            let socket = sockets.get::<tcp::Socket>(old.handle);
            let cur_queue = socket.send_queue();
            let cur_state = socket.state();
            if cur_queue < old.last_queue || cur_state != old.last_state || cur_queue > 0 {
                old.last_queue = cur_queue;
                old.last_state = cur_state;
                old.last_progress = now;
            }
        }
        None
    }

    pub(super) fn poll_egress(&self, out: &mut Vec<Vec<u8>>) -> Option<std::time::Duration> {
        let mut state = self.state.lock();
        let now = self.clock.now();
        state.poll_all_egress(now, self.mtu, self.checksum_fn);

        let mut newly_aborted = false;
        {
            let State {
                sockets,
                active,
                closing,
                ..
            } = &mut *state;
            for conn in active.values_mut() {
                let Some(deadline) = conn.syn_deadline else {
                    continue;
                };
                let socket = sockets.get_mut::<tcp::Socket>(conn.handle);
                if matches!(
                    socket.state(),
                    tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
                ) {
                    if now >= deadline {
                        conn.syn_deadline = None;
                        socket.abort();
                        newly_aborted = true;
                    }
                } else {
                    conn.syn_deadline = None;
                }
            }
            for old in closing.iter_mut() {
                let socket = sockets.get_mut::<tcp::Socket>(old.handle);
                let cur_queue = socket.send_queue();
                let cur_state = socket.state();
                if matches!(cur_state, tcp::State::Closed | tcp::State::TimeWait) {
                    old.last_queue = cur_queue;
                    old.last_state = cur_state;
                    continue;
                }
                if cur_queue < old.last_queue || cur_state != old.last_state {
                    old.last_queue = cur_queue;
                    old.last_state = cur_state;
                    old.last_progress = now;
                } else if now >= old.deadline() {
                    socket.abort();
                    old.last_state = tcp::State::Closed;
                    newly_aborted = true;
                }
            }
        }
        if newly_aborted {
            state.poll_all_egress(now, self.mtu, self.checksum_fn);
        }
        {
            let State {
                sockets,
                sent,
                closing,
                ..
            } = &mut *state;
            closing.retain(|old| {
                let socket = sockets.get_mut::<tcp::Socket>(old.handle);
                let done = (socket.state() == tcp::State::Closed
                    && socket.remote_endpoint().is_none())
                    || socket.state() == tcp::State::TimeWait;
                if !done {
                    return true;
                }
                sockets.remove(old.handle);
                sent.remove(&old.endpoints);
                false
            });
        }
        let full = state.outgoing.len() >= MAX_OUTGOING;
        out.extend(state.outgoing.drain(..));
        if full {
            return Some(std::time::Duration::ZERO);
        }
        let State {
            iface,
            sockets,
            active,
            closing,
            ..
        } = &mut *state;
        let mut delay = iface.poll_delay(now, sockets);
        let syn_min = active.values().filter_map(|c| c.syn_deadline).min();
        let close_min = closing
            .iter()
            .filter(|c| !matches!(c.last_state, tcp::State::Closed | tcp::State::TimeWait))
            .map(Closing::deadline)
            .min();
        for deadline in [syn_min, close_min].into_iter().flatten() {
            let left = if deadline > now {
                deadline - now
            } else {
                Duration::ZERO
            };
            delay = Some(delay.map_or(left, |d| d.min(left)));
        }
        delay.map(Into::into)
    }
}

pub(super) struct TcpStream {
    stack: Arc<TcpStack>,
    handle: SocketHandle,
    endpoints: Endpoints,
    shutdown_called: bool,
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
        let mut freed_window = false;
        let read = self.with(|socket| {
            if socket.can_recv() {
                let n = socket
                    .recv_slice(buf.initialize_unfilled())
                    .map_err(io::Error::other)?;
                buf.advance(n);
                freed_window = n > 0;
                return Poll::Ready(Ok(()));
            }
            if socket.may_recv()
                || matches!(
                    socket.state(),
                    tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
                )
            {
                socket.register_recv_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(match socket.recv(|_| (0, ())) {
                Err(tcp::RecvError::Finished) | Ok(()) => Ok(()),
                Err(tcp::RecvError::InvalidState) => Err(io::ErrorKind::ConnectionReset.into()),
            })
        });
        if freed_window {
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
        let mut queued = false;
        let written = self.with(|socket| {
            if matches!(
                socket.state(),
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
            ) {
                socket.register_send_waker(cx.waker());
                return Poll::Pending;
            }
            if !socket.may_send() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if !data.is_empty() && !socket.can_send() {
                socket.register_send_waker(cx.waker());
                return Poll::Pending;
            }
            let n = socket.send_slice(data).map_err(io::Error::other)?;
            queued = n > 0;
            Poll::Ready(Ok(n))
        });
        if queued {
            self.stack.work.notify_one();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ready = self.with(|socket| {
            if matches!(
                socket.state(),
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
            ) {
                socket.register_send_waker(cx.waker());
                return false;
            }
            socket.close();
            true
        });
        if !ready {
            return Poll::Pending;
        }
        self.shutdown_called = true;
        self.stack.work.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let now = self.stack.clock.now();
        let mut state = self.stack.state.lock();
        state.active.remove(&self.endpoints);
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        if !self.shutdown_called {
            socket.abort();
        } else {
            socket.close();
        }
        let last_queue = socket.send_queue();
        let last_state = socket.state();
        state.closing.push(Closing {
            handle: self.handle,
            endpoints: self.endpoints,
            started_at: now,
            last_queue,
            last_state,
            last_progress: now,
        });
        drop(state);
        self.stack.work.notify_one();
    }
}
