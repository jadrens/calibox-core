//! `ftcp-mode: driver` on Windows.
//!
//! Windows lets no program send TCP segments of its own, so a driver has to. WinDivert sends
//! finished segments, and takes those of the peer off the network before Windows can answer them
//! with an RST. Without it, segments travel as marked UDP datagrams, and `ftcp-win.sys` converts
//! them, as the eBPF programs do on Linux.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use bytes::Bytes;
use calibox_transport::net::{BindOptions, udp_socket_with_bind};
use calibox_windows::ftcp_driver::Claim;
use calibox_windows::windivert::{Address, MAX_BATCH, Receiver, Sender};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::config::{CarrierOptions, DriverType};
use crate::error::{AdtpError, Result};

use super::ftcp::envelope::{datagram, parse_datagram};
use super::ftcp::flow::{Endpoint, Outgoing, Role, Segment};
use super::ftcp::segment::{
    Header, Tcp, checksum_ok, next_frame, overhead, packet, parse_ip, parse_tcp,
};
use super::ftcp::{Stack, canonical};
use super::udp::UdpCarrier;
use super::{CarrierFuture, PacketCarrier};

const WSAEMSGSIZE: i32 = 10040;
/// Room for a full batch of ordinary packets, and for the largest one.
const DIVERT_BUF: usize = MAX_BATCH * 1600;
/// Batches that wait for `calibox`. More of them wait in the driver.
const DIVERT_BATCHES: usize = 64;
/// Attempts to find a port that is free for TCP and UDP.
const PORT_ATTEMPTS: usize = 16;

/// How segments get from here to the network and back.
enum Link {
    /// `ftcp-win.sys` converts the datagrams of this socket.
    Driver { socket: UdpSocket, _claim: Claim },
    /// WinDivert sends segments, and a thread receives them.
    Divert {
        sender: Arc<Sender>,
        receiver: Arc<Receiver>,
    },
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Self::Divert { receiver, .. } = self {
            receiver.shutdown();
        }
    }
}

/// A segment from the network.
struct Received {
    src: SocketAddr,
    dst: IpAddr,
    tcp: Tcp,
    payload: Bytes,
}

struct Rx {
    segments: VecDeque<Received>,
    /// Inner packets on their way up.
    ready: VecDeque<(Bytes, SocketAddr)>,
    /// From the thread of [`Link::Divert`].
    batches: Option<mpsc::Receiver<Vec<Received>>>,
    buf: Vec<u8>,
}

/// Fake-TCP `PacketCarrier` for Windows.
pub struct WindowsCarrier {
    link: Link,
    /// Keeps the TCP port reserved. Never listens or connects.
    _port: Socket,
    local_addr: SocketAddr,
    stack: Stack,
    /// The only destination a client may use: the filter covers no other.
    server: Option<SocketAddr>,
    bind: BindOptions,
    rx: tokio::sync::Mutex<Rx>,
    bad_checksums: Arc<AtomicU64>,
}

impl WindowsCarrier {
    pub fn bind_with_role(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        for (name, set) in [
            ("driver-type: ebpf", opts.driver_type == DriverType::Ebpf),
            ("driver-iface", opts.driver_iface.is_some()),
            ("ebpf-object", !opts.ebpf_object.is_built_in()),
            ("allow-udp-fallback", opts.allow_udp_fallback),
        ] {
            if set {
                return Err(AdtpError::InvalidConfig(format!(
                    "{name} is only supported on Linux"
                )));
            }
        }
        Self::open(bind_addr, is_server, peer_hint, opts).map_err(AdtpError::Io)
    }

    fn open(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> io::Result<Self> {
        let server = peer_hint.filter(|_| !is_server).map(canonical);
        let mut bind = opts.bind.clone();
        match bind_addr.ip().to_canonical() {
            ip if ip.is_unspecified() => {}
            IpAddr::V4(ip) => bind.ipv4 = Some(ip),
            IpAddr::V6(ip) => bind.ipv6 = Some(ip),
        }
        // A client needs its server's family only.
        let listen = match server {
            Some(s) if s.is_ipv4() => {
                (bind.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED), bind_addr.port()).into()
            }
            _ => bind_addr,
        };

        let bad_checksums = Arc::new(AtomicU64::new(0));
        let (port, local_addr, link, batches) =
            match Self::open_divert(listen, server, &bad_checksums) {
                Err(error) if error.kind() != io::ErrorKind::AddrInUse => {
                    match Self::open_driver(listen, server, &bind) {
                        Ok((port, local_addr, link)) => (port, local_addr, link, None),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(error),
                        Err(e) => return Err(io::Error::new(e.kind(), format!("{error}; {e}"))),
                    }
                }
                opened => opened?,
            };

        // Without a route yet (a client started offline) the caller's assumption stands.
        let mtu = |v6: bool| {
            server
                .filter(|s| s.is_ipv6() == v6)
                .and_then(|s| probe_route(s, &bind).ok())
                .and_then(|(_, mtu)| mtu)
                .unwrap_or(u16::MAX)
        };
        let endpoint = Endpoint {
            role: if is_server {
                Role::Server
            } else {
                Role::Client
            },
            port: local_addr.port(),
            mtu_v4: mtu(false),
            mtu_v6: mtu(true),
        };
        tracing::info!(
            driver = match link {
                Link::Driver { .. } => "ftcp-win.sys",
                Link::Divert { .. } => "WinDivert",
            },
            %local_addr,
            "opened Windows Fake-TCP carrier"
        );
        Ok(Self {
            link,
            _port: port,
            local_addr,
            stack: Stack::new(endpoint, opts.tfo),
            server,
            bind,
            rx: tokio::sync::Mutex::new(Rx {
                segments: VecDeque::new(),
                ready: VecDeque::new(),
                batches,
                buf: vec![0; 65_536],
            }),
            bad_checksums,
        })
    }

    #[allow(clippy::type_complexity)]
    fn open_divert(
        listen: SocketAddr,
        server: Option<SocketAddr>,
        bad_checksums: &Arc<AtomicU64>,
    ) -> io::Result<(
        Socket,
        SocketAddr,
        Link,
        Option<mpsc::Receiver<Vec<Received>>>,
    )> {
        let sender = Sender::shared()?;
        let (port, local_addr) = reserve_port(listen)?;
        let receiver = Arc::new(Receiver::open(&filter(local_addr, server))?);
        let (tx, rx) = mpsc::channel(DIVERT_BATCHES);
        let (source, bad) = (receiver.clone(), bad_checksums.clone());
        std::thread::Builder::new()
            .name("adtp-ftcp-recv".into())
            .spawn(move || receive(&source, &tx, &bad))?;
        Ok((
            port,
            local_addr,
            Link::Divert { sender, receiver },
            Some(rx),
        ))
    }

    /// The error is `NotFound` if there is no `ftcp-win.sys`.
    fn open_driver(
        listen: SocketAddr,
        server: Option<SocketAddr>,
        bind: &BindOptions,
    ) -> io::Result<(Socket, SocketAddr, Link)> {
        let v4 = server.map_or(listen.is_ipv4() || listen.ip().is_unspecified(), |s| {
            s.is_ipv4()
        });
        let v6 = listen.is_ipv6();
        let mut attempts = if listen.port() == 0 { PORT_ATTEMPTS } else { 1 };
        loop {
            let (port, local_addr) = reserve_port(listen)?;
            let number = local_addr.port();
            let opened = Claim::port(number, v4, v6).and_then(|claim| {
                let address = SocketAddr::new(listen.ip(), number);
                let socket = UdpCarrier::open_socket(address, bind)?;
                calibox_windows::never_fragment(&socket, v6);
                Ok(Link::Driver {
                    socket: UdpSocket::from_std(socket.into())?,
                    _claim: claim,
                })
            });
            attempts -= 1;
            match opened {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts != 0 => {}
                opened => return opened.map(|link| (port, local_addr, link)),
            }
        }
    }

    fn check_len(&self, dst: SocketAddr, len: usize) -> io::Result<()> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Fake-TCP inner packet",
            ));
        }
        if len + overhead(dst.is_ipv6()) > self.mtu(dst.is_ipv6()) {
            return Err(io::Error::from_raw_os_error(WSAEMSGSIZE));
        }
        Ok(())
    }

    fn mtu(&self, v6: bool) -> usize {
        let ep = &self.stack.endpoint;
        usize::from(if v6 { ep.mtu_v6 } else { ep.mtu_v4 })
    }

    /// Send segments without waiting. An error means that none was sent.
    fn transmit(&self, segments: &[(Header, &[u8])]) -> io::Result<()> {
        match &self.link {
            Link::Driver { socket, .. } => {
                for (i, (h, inner)) in segments.iter().enumerate() {
                    match socket.try_send_to(&datagram(h, inner), h.dst) {
                        Ok(_) => {}
                        Err(e) if i == 0 => return Err(e),
                        // Like a loss on the path, which ADTP repairs.
                        Err(_) => break,
                    }
                }
                Ok(())
            }
            Link::Divert { sender, .. } => {
                for (i, chunk) in segments.chunks(MAX_BATCH).enumerate() {
                    let sent = match chunk {
                        [(h, inner)] => sender.send(&packet(h, inner), 1),
                        _ => {
                            let mut wire = Vec::with_capacity(
                                chunk.iter().map(|(_, inner)| inner.len() + 84).sum(),
                            );
                            for (h, inner) in chunk {
                                wire.extend_from_slice(&packet(h, inner));
                            }
                            sender.send(&wire, chunk.len())
                        }
                    };
                    if i == 0 {
                        sent?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Send a packet, or several that shall share the SYN of a new connection. An error of the
    /// kind `WouldBlock` leaves the rest in `packets`.
    fn send_packets(&self, dst: SocketAddr, packets: &mut &[&[u8]]) -> io::Result<()> {
        for packet in *packets {
            self.check_len(dst, packet.len())?;
        }
        while let [first, rest @ ..] = *packets {
            let now = Instant::now();
            let outgoing = {
                let mut peers = self.stack.peers();
                match self
                    .stack
                    .flow(&mut peers, dst, now, |dst| self.source_to(dst))?
                {
                    Some(flow) => self.stack.send_on(flow, dst, packets, now),
                    // Reset or evicted; the peer's next segment brings the flow back.
                    None => return Ok(()),
                }
            };
            let sent = match &outgoing {
                Outgoing::Data(h) => self.transmit(&[(*h, first)]),
                Outgoing::Syn(h, payload) => self.transmit(&[(*h, payload)]),
                Outgoing::Queued => return Ok(()),
            };
            if let Err(ref e) = sent
                && e.raw_os_error() != Some(WSAEMSGSIZE)
                && e.kind() != io::ErrorKind::WouldBlock
            {
                self.stack.recheck_route(dst, now);
            }
            sent?;
            if matches!(outgoing, Outgoing::Syn(..)) {
                break;
            }
            *packets = rest;
        }
        Ok(())
    }

    async fn send_all(&self, dst: SocketAddr, mut packets: &[&[u8]]) -> io::Result<()> {
        let dst = canonical(dst);
        loop {
            match (self.send_packets(dst, &mut packets), &self.link) {
                (Err(e), Link::Driver { socket, .. }) if e.kind() == io::ErrorKind::WouldBlock => {
                    socket.writable().await?;
                }
                (done, _) => return done,
            }
        }
    }

    fn source_to(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "a Fake-TCP client carrier serves one server only",
            ));
        }
        probe_route(dst, &self.bind).map(|(ip, _)| ip)
    }

    fn send_segments(&self, dst: SocketAddr, data: &[u8], segment: usize) -> io::Result<()> {
        // The engine turns batching off for good on any other error, and sends these packets
        // one by one on this one, which reports the real problem.
        let one_by_one = || io::Error::from(io::ErrorKind::WouldBlock);
        let dst = canonical(dst);
        if segment == 0 || self.check_len(dst, segment.min(data.len())).is_err() {
            return Err(one_by_one());
        }
        let now = Instant::now();
        let count = data.len().div_ceil(segment);
        let segments: Vec<(Header, &[u8])> = {
            let mut peers = self.stack.peers();
            let flow = self
                .stack
                .flow(&mut peers, dst, now, |dst| self.source_to(dst));
            let Ok(Some(flow)) = flow else {
                return Err(one_by_one());
            };
            if !flow.is_established() {
                return Err(one_by_one());
            }
            // PSH on the last one only, as a real stack does for one write.
            let ep = &self.stack.endpoint;
            let chunks = data.chunks(segment).enumerate();
            chunks
                .map(|(i, p)| (flow.data(ep, dst, p.len(), i + 1 == count, now), p))
                .collect()
        };
        // On failure the skipped sequence numbers look like loss, which costs nothing.
        self.transmit(&segments).map_err(|_| one_by_one())
    }

    /// Run one segment through the state machine, send whatever it calls for, and queue its
    /// inner packets.
    fn on_segment(&self, seg: &Received, ready: &mut VecDeque<(Bytes, SocketAddr)>) {
        if seg.tcp.dst_port != self.local_addr.port() || self.server.is_some_and(|s| s != seg.src) {
            return;
        }
        let reaction =
            self.stack
                .on_segment(&Segment::new(seg.src, seg.dst, &seg.tcp, &seg.payload));
        if !reaction.segments.is_empty() {
            let segments: Vec<(Header, &[u8])> = (reaction.segments.iter())
                .map(|(h, inner)| (*h, &inner[..]))
                .collect();
            // Losing them here is like losing them on the path.
            let _ = self.transmit(&segments);
        }
        let mut payload = &seg.payload[..];
        while reaction.deliver
            && let Some((inner, rest)) = next_frame(payload)
        {
            ready.push_back((seg.payload.slice_ref(inner), seg.src));
            payload = rest;
        }
    }

    /// Wait for segments. Can be cancelled at any time.
    async fn fill(&self, rx: &mut Rx) -> io::Result<()> {
        match (&self.link, &mut rx.batches) {
            (Link::Divert { .. }, Some(batches)) => match batches.recv().await {
                Some(batch) => rx.segments.extend(batch),
                None => return Err(io::Error::other("WinDivert stopped receiving")),
            },
            (Link::Driver { socket, .. }, _) => {
                let mut received = socket.recv_from(&mut rx.buf).await;
                let port = self.local_addr.port();
                for _ in 0..MAX_BATCH {
                    let (n, src) = match received {
                        Ok(got) => got,
                        Err(e) if rx.segments.is_empty() => return Err(e),
                        Err(_) => break,
                    };
                    let src = canonical(src);
                    if let Some((tcp, payload)) = parse_datagram(&rx.buf[..n], src.port(), port) {
                        rx.segments.push_back(Received {
                            src,
                            dst: self.local_addr.ip(),
                            tcp,
                            payload: Bytes::copy_from_slice(payload),
                        });
                    }
                    received = socket.try_recv_from(&mut rx.buf);
                }
            }
            (Link::Divert { .. }, None) => std::future::pending().await,
        }
        Ok(())
    }

    async fn recv_packet(&self) -> io::Result<(Bytes, SocketAddr)> {
        // Everything pending lives in `Rx`, so a cancelled call loses nothing.
        let mut rx = self.rx.lock().await;
        loop {
            if let Some(got) = self.next_ready(&mut rx) {
                return Ok(got);
            }
            tokio::select! {
                filled = self.fill(&mut rx) => filled?,
                due = self.stack.due_syns() => {
                    for (h, payload) in &due {
                        let _ = self.transmit(&[(*h, payload)]);
                    }
                }
            }
        }
    }

    fn next_ready(&self, rx: &mut Rx) -> Option<(Bytes, SocketAddr)> {
        loop {
            if let Some(got) = rx.ready.pop_front() {
                return Some(got);
            }
            let segment = rx.segments.pop_front()?;
            self.on_segment(&segment, &mut rx.ready);
        }
    }
}

impl Drop for WindowsCarrier {
    fn drop(&mut self) {
        let bad = self.bad_checksums.load(Ordering::Relaxed);
        if bad != 0 {
            tracing::debug!(bad, "Fake-TCP segments with a bad checksum were dropped");
        }
    }
}

/// Reserves a TCP port, so that no connection of this computer gets the same one.
fn reserve_port(addr: SocketAddr) -> io::Result<(Socket, SocketAddr)> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Fake-TCP: reserving TCP port {addr} failed: {e}"),
        )
    })?;
    let local = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("reserved socket has no IP address"))?;
    Ok((socket, local))
}

/// Ask the routing table which source address and MTU lead to `dst`. Sends nothing.
fn probe_route(dst: SocketAddr, bind: &BindOptions) -> io::Result<(IpAddr, Option<u16>)> {
    let socket = udp_socket_with_bind(dst.is_ipv4(), bind)?;
    socket.connect(dst)?;
    let ip = socket.local_addr()?.ip().to_canonical();
    let mtu = calibox_windows::path_mtu(&socket, dst.is_ipv6())
        .map(|mtu| mtu.clamp(1280, u32::from(u16::MAX)) as u16);
    Ok((ip, mtu))
}

/// Segments for this carrier. Packets between two programs of one computer count as outbound.
fn filter(local: SocketAddr, server: Option<SocketAddr>) -> String {
    let mut filter = format!(
        "(inbound or loopback) and tcp and tcp.DstPort == {}",
        local.port()
    );
    let mut and = |field: &str, value: String| filter += &format!(" and {field} == {value}");
    if let Some(server) = server {
        match server.ip() {
            IpAddr::V4(ip) => and("ip.SrcAddr", ip.to_string()),
            IpAddr::V6(ip) => and("ipv6.SrcAddr", ip.to_string()),
        }
        and("tcp.SrcPort", server.port().to_string());
    } else {
        match local.ip().to_canonical() {
            IpAddr::V4(ip) if ip.is_unspecified() => filter += " and ip",
            IpAddr::V4(ip) => and("ip.DstAddr", ip.to_string()),
            IpAddr::V6(ip) if ip.is_unspecified() => {}
            IpAddr::V6(ip) => and("ipv6.DstAddr", ip.to_string()),
        }
    }
    filter
}

/// The thread of a [`Link::Divert`], until its carrier is dropped.
fn receive(source: &Receiver, batches: &mpsc::Sender<Vec<Received>>, bad: &AtomicU64) {
    let mut buf = vec![0; DIVERT_BUF];
    let mut addresses = [Address::default(); MAX_BATCH];
    loop {
        let (bytes, count) = match source.recv(&mut buf, &mut addresses) {
            Ok(Some(got)) => got,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!("WinDivert receive failed: {e}");
                return;
            }
        };
        let packets = Bytes::copy_from_slice(&buf[..bytes]);
        let batch = split(&packets, &addresses[..count], bad);
        if !batch.is_empty() && batches.blocking_send(batch).is_err() {
            return;
        }
    }
}

/// Splits the packets of one batch, which lie one behind the other.
fn split(packets: &Bytes, addresses: &[Address], bad: &AtomicU64) -> Vec<Received> {
    let mut batch = Vec::with_capacity(addresses.len());
    let mut rest = &packets[..];
    for address in addresses {
        let len = match rest {
            [first, _, a, b, ..] if first >> 4 == 4 => usize::from(u16::from_be_bytes([*a, *b])),
            [_, _, _, _, a, b, ..] => 40 + usize::from(u16::from_be_bytes([*a, *b])),
            _ => break,
        };
        let Some((ip, others)) = rest.split_at_checked(len) else {
            break;
        };
        rest = others;
        let Some((src, dst, segment)) = parse_ip(ip) else {
            continue;
        };
        let Some(tcp) = parse_tcp(segment) else {
            continue;
        };
        if !address.tcp_checksum_verified() && !checksum_ok(src, dst, segment) {
            bad.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        batch.push(Received {
            src: SocketAddr::new(src, tcp.src_port),
            dst,
            payload: packets.slice_ref(&segment[tcp.header_len..]),
            tcp,
        });
    }
    batch
}

impl PacketCarrier for WindowsCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        link_mtu
            .min(self.mtu(is_ipv6))
            .saturating_sub(overhead(is_ipv6))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn supports_segments(&self) -> bool {
        true
    }

    fn try_send_segments(&self, dst: SocketAddr, data: &[u8], segment: u16) -> io::Result<()> {
        self.send_segments(dst, data, usize::from(segment))
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        match self.send_packets(canonical(dst), &mut &[packet][..]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            done => Some(done),
        }
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        self.stack.peers().trust(&canonical(peer));
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move { self.send_all(dst, &[packet]).await })
    }

    fn syn_room(&self, dst: SocketAddr) -> Option<usize> {
        self.stack.syn_room(canonical(dst))
    }

    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        Box::pin(self.send_all(dst, packets))
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (inner, src) = self.recv_packet().await?;
            let n = inner.len().min(buf.len());
            buf[..n].copy_from_slice(&inner[..n]);
            Ok((n, src))
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.next_ready(&mut *self.rx.try_lock().ok()?)
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(self.recv_packet())
    }
}

impl super::ftcp_tls::client::RawTcpTransport for WindowsCarrier {
    fn reported_local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn tcp_local_port(&self) -> u16 {
        self.local_addr.port()
    }

    fn route_source_ip(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        self.source_to(canonical(dst))
    }

    fn max_tcp_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.max_inner_payload(link_mtu, is_ipv6) + 2
    }

    fn supports_batch(&self) -> bool {
        true
    }

    fn try_send_raw_segments(&self, segments: &[(Header, u16, &[u8])]) -> io::Result<usize> {
        if segments.is_empty() {
            return Ok(0);
        }
        match &self.link {
            Link::Driver { socket, .. } => {
                let mut sent = 0usize;
                for (h, _w, payload) in segments {
                    let wire = super::ftcp::envelope::datagram_raw(h, payload);
                    match socket.try_send_to(&wire, h.dst) {
                        Ok(_) => sent += 1,
                        Err(e) if sent == 0 => return Err(e),
                        Err(_) => break,
                    }
                }
                Ok(sent)
            }
            Link::Divert { sender, .. } => {
                let mut sent = 0usize;
                for chunk in segments.chunks(MAX_BATCH) {
                    let res = match chunk {
                        [(h, w, inner)] => {
                            sender.send(&super::ftcp::segment::packet_raw(h, *w, inner), 1)
                        }
                        _ => {
                            let mut wire = Vec::with_capacity(
                                chunk.iter().map(|(_, _, inner)| inner.len() + 84).sum(),
                            );
                            for (h, w, inner) in chunk {
                                wire.extend_from_slice(&super::ftcp::segment::packet_raw(
                                    h, *w, inner,
                                ));
                            }
                            sender.send(&wire, chunk.len())
                        }
                    };
                    match res {
                        Ok(()) => sent += chunk.len(),
                        Err(e) if sent == 0 => return Err(e),
                        Err(_) => break,
                    }
                }
                Ok(sent)
            }
        }
    }

    fn send_raw_segment<'a>(
        &'a self,
        header: &'a Header,
        window: u16,
        payload: &'a [u8],
    ) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            loop {
                match (
                    self.try_send_raw_segments(&[(*header, window, payload)]),
                    &self.link,
                ) {
                    (Err(e), Link::Driver { socket, .. })
                        if e.kind() == io::ErrorKind::WouldBlock =>
                    {
                        socket.writable().await?;
                    }
                    (done, _) => return done.map(drop),
                }
            }
        })
    }

    fn recv_raw_segment<'a>(&'a self) -> CarrierFuture<'a, super::ftcp_tls::client::RawTcpSegment> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let port = self.local_addr.port();
            loop {
                while let Some(seg) = rx.segments.pop_front() {
                    if seg.tcp.dst_port != port || self.server.is_some_and(|s| s != seg.src) {
                        continue;
                    }
                    return Ok(super::ftcp_tls::client::RawTcpSegment {
                        src: seg.src,
                        dst_ip: seg.dst,
                        tcp: seg.tcp,
                        payload: seg.payload,
                    });
                }
                self.fill(&mut rx).await?;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::ftcp::fastopen::Tfo;
    use super::super::ftcp::segment::{ACK, PSH};
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filters_cover_exactly_the_own_segments() {
        let base = "(inbound or loopback) and tcp and tcp.DstPort == 4433";
        for (local, server, rest) in [
            (
                "0.0.0.0:4433",
                Some("192.0.2.1:443"),
                " and ip.SrcAddr == 192.0.2.1 and tcp.SrcPort == 443",
            ),
            (
                "[::]:4433",
                Some("[2001:db8::1]:443"),
                " and ipv6.SrcAddr == 2001:db8::1 and tcp.SrcPort == 443",
            ),
            ("0.0.0.0:4433", None, " and ip"),
            ("[::]:4433", None, ""),
            ("192.0.2.9:4433", None, " and ip.DstAddr == 192.0.2.9"),
        ] {
            assert_eq!(
                filter(addr(local), server.map(addr)),
                format!("{base}{rest}")
            );
        }
    }

    #[test]
    fn batches_are_split_and_checked() {
        let segment = |src: &str, dst: &str, inner: &[u8]| {
            let h = Header {
                src: addr(src),
                dst: addr(dst),
                seq: 7,
                ack: 9,
                flags: PSH | ACK,
                ip_id: 1,
                flow_label: 1,
                mss: 0,
                tfo: Tfo::None,
            };
            packet(&h, inner)
        };
        let mut wire = segment("192.0.2.1:443", "192.0.2.9:4433", b"one");
        wire.extend(segment("[2001:db8::1]:443", "[2001:db8::9]:4433", b"three"));
        let mut broken = segment("192.0.2.1:443", "192.0.2.9:4433", b"bad");
        *broken.last_mut().unwrap() ^= 1;
        wire.extend(broken);
        wire.extend(segment("192.0.2.1:443", "192.0.2.9:4433", b"last"));

        let bad = AtomicU64::new(0);
        let batch = split(&Bytes::from(wire), &[Address::default(); 4], &bad);
        let inner: Vec<_> = batch
            .iter()
            .map(|s| next_frame(&s.payload).unwrap().0)
            .collect();
        assert_eq!(inner, [&b"one"[..], b"three", b"last"]);
        assert_eq!(batch[1].src, addr("[2001:db8::1]:443"));
        assert_eq!(bad.into_inner(), 1);
    }

    /// Needs an administrator, and a driver next to the test program.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "loads a driver"]
    async fn a_driver_carries_packets_between_two_ends() {
        for listen in ["127.0.0.1:0", "[::1]:0"] {
            let opts = CarrierOptions::default();
            let server = WindowsCarrier::bind_with_role(addr(listen), true, None, &opts).unwrap();
            let to = server.local_addr().unwrap();
            let any = SocketAddr::new(to.ip(), 0);
            let client = WindowsCarrier::bind_with_role(any, false, Some(to), &opts).unwrap();

            let mut buf = [0; 2048];
            for round in 0..50u8 {
                let ask = vec![round; 1 + usize::from(round) * 20];
                client.send_inner(to, &ask).await.unwrap();
                let wait = std::time::Duration::from_secs(5);
                // The client's receive loop also completes its handshake.
                let received = async {
                    tokio::select! {
                        got = server.recv_packet() => got.unwrap(),
                        _ = client.recv_packet() => unreachable!("nothing was sent to the client"),
                    }
                };
                let (got, from) = tokio::time::timeout(wait, received).await.unwrap();
                assert_eq!(got, ask);
                server
                    .send_segments(from, &[&ask[..], &ask[..]].concat(), ask.len())
                    .unwrap();
                for _ in 0..2 {
                    let answer = client.recv_inner(&mut buf);
                    let (n, src) = tokio::time::timeout(wait, answer).await.unwrap().unwrap();
                    assert_eq!((&buf[..n], src), (&ask[..], to));
                }
            }
        }
    }
}
