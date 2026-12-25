//! Userspace Fake-TCP over raw sockets (`adtp-ftcp-raw`).
//!
//! Same wire format as `adtp-ftcp-driver` and `adtp-ftcp-tun`, without eBPF, a TUN device or
//! NAT. The carrier builds whole IP packets for a header-included raw socket and reads the
//! peer's segments from a raw TCP socket with a port filter. Three kernel objects belong to a
//! carrier, all of them tied to its file descriptors:
//!
//! - a bound, non-listening TCP socket that keeps the port reserved;
//! - the raw sockets of each IP family in use;
//! - an nf_tables table with one rule, dropping the RSTs the kernel would send from that port.
//!
//! Received segments have passed the host's INPUT chain like those of any TCP service.

#[cfg(test)]
mod netns_tests;
mod nft;
mod sock;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use calibox_transport::net::BindOptions;

use crate::config::CarrierOptions;
use crate::error::{AdtpError, Result};

use super::ftcp::Stack;
use super::ftcp::flow::{Endpoint, Flow, Outgoing, Peers, Role, Segment};
use super::ftcp::segment::{Encoded, Header, encode, overhead};
use super::{CarrierFuture, PacketCarrier};
use nft::{RstGuard, RstScope};
use sock::{BATCH, RawPair, Received, RxBatch};

/// How often a sending client checks that its source address is still the right one.
const ROUTE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Userspace Fake-TCP `PacketCarrier` over raw sockets.
pub struct RawCarrier {
    // Declared first, so the rule goes away before the port is released.
    _rst_guard: RstGuard,
    v4: Option<RawPair>,
    v6: Option<RawPair>,
    _port: OwnedFd,
    local_addr: SocketAddr,
    stack: Stack,
    /// The only destination a client may use: the filter and the RST rule cover no other.
    server: Option<SocketAddr>,
    /// Configured source address.
    source: Option<IpAddr>,
    bind: BindOptions,
    rx: tokio::sync::Mutex<RxBatch>,
    bad_checksums: AtomicU64,
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(ip.into(), a.port()),
            None => std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, a.scope_id()).into(),
        },
        v4 => v4,
    }
}

impl RawCarrier {
    pub fn bind_with_role(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        Self::open(bind_addr, is_server, peer_hint, opts).map_err(AdtpError::Io)
    }

    fn open(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> io::Result<Self> {
        let bind = opts.bind.clone();
        let server = peer_hint.filter(|_| !is_server).map(canonical);
        let bind_ip = Some(bind_addr.ip().to_canonical()).filter(|ip| !ip.is_unspecified());

        // A wildcard IPv6 listener is dual-stack, as with UDP. A client needs its server's
        // family only.
        let (use_v4, use_v6) = match (server, bind_ip) {
            (Some(s), _) => (s.is_ipv4(), s.is_ipv6()),
            (None, Some(ip)) => (ip.is_ipv4(), ip.is_ipv6()),
            (None, None) => (true, bind_addr.is_ipv6()),
        };
        let source = bind_ip.or(match server {
            Some(s) if s.is_ipv4() => bind.ipv4.map(IpAddr::V4),
            Some(_) => bind.ipv6.map(IpAddr::V6),
            None => None,
        });

        let reserve = match (bind_ip, server) {
            (None, Some(s)) if s.is_ipv4() => SocketAddr::from(([0, 0, 0, 0], bind_addr.port())),
            _ => bind_addr,
        };
        let (port_fd, local_addr) = sock::reserve_port(reserve, &bind)?;
        let port = local_addr.port();

        let rst_guard = RstGuard::install(&RstScope {
            v4: use_v4,
            v6: use_v6,
            local_ip: bind_ip,
            local_port: port,
            peer: server,
        })?;
        let pair = |v6| RawPair::open(v6, source, port, server, &bind);
        let v4 = use_v4.then(|| pair(false)).transpose()?;
        let v6 = use_v6.then(|| pair(true)).transpose()?;

        // Without a route yet (a client started offline) the caller's assumption stands.
        let mtu = |on: bool, v6: bool| {
            let dst = server.unwrap_or_else(|| sock::default_route_probe(v6));
            on.then(|| sock::probe_route(dst, source, &bind).ok())
                .flatten()
                .map_or(u16::MAX, |(_, mtu)| mtu)
        };
        let endpoint = Endpoint {
            role: if is_server {
                Role::Server
            } else {
                Role::Client
            },
            port,
            mtu_v4: mtu(use_v4, false),
            mtu_v6: mtu(use_v6, true),
        };
        tracing::info!(
            local_addr = %local_addr,
            is_server,
            mtu_v4 = endpoint.mtu_v4,
            mtu_v6 = endpoint.mtu_v6,
            "opened adtp-ftcp-raw carrier"
        );
        Ok(Self {
            _rst_guard: rst_guard,
            v4,
            v6,
            _port: port_fd,
            local_addr,
            stack: Stack::new(endpoint, opts.enable_tfo),
            server,
            source,
            bind,
            rx: tokio::sync::Mutex::new(RxBatch::new()),
            bad_checksums: AtomicU64::new(0),
        })
    }

    fn pair(&self, dst: SocketAddr) -> io::Result<&RawPair> {
        if dst.is_ipv6() { &self.v6 } else { &self.v4 }
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "adtp-ftcp-raw carrier on {} cannot reach {dst}",
                        self.local_addr
                    ),
                )
            })
    }

    /// The flow to `dst`. A client creates it and follows changes of its source address; a
    /// server has none until the peer has been heard from.
    fn flow<'a>(
        &self,
        peers: &'a mut Peers,
        dst: SocketAddr,
        now: Instant,
    ) -> io::Result<Option<&'a mut Flow>> {
        if self.stack.endpoint.role == Role::Server {
            return Ok(peers.get(&dst));
        }
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "adtp-ftcp-raw client carrier serves one server only",
            ));
        }
        let due = peers
            .get(&dst)
            .is_none_or(|f| now.saturating_duration_since(f.route_checked) >= ROUTE_CHECK_INTERVAL);
        if due {
            let (ip, _) = sock::probe_route(dst, self.source, &self.bind)?;
            if peers.get(&dst).is_none() {
                peers.insert_trusted(dst, self.stack.dial(ip, dst, now));
            }
            if let Some(flow) = peers.get(&dst) {
                flow.route_checked = now;
                if flow.local_ip != ip {
                    // A new address is a new 4-tuple: middleboxes there want a handshake.
                    tracing::debug!(old = %flow.local_ip, new = %ip, "adtp-ftcp-raw source changed");
                    flow.local_ip = ip;
                    flow.restart();
                }
            }
        }
        Ok(peers.get(&dst))
    }

    fn check_len(&self, dst: SocketAddr, len: usize) -> io::Result<()> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty adtp-ftcp-raw inner packet",
            ));
        }
        if len + overhead(dst.is_ipv6()) > usize::from(u16::MAX) {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok(())
    }

    /// Send segments without waiting, returning the error if the kernel took none.
    fn send_now(
        &self,
        src: IpAddr,
        dst: SocketAddr,
        segs: &[(Encoded, &[u8])],
    ) -> Option<io::Error> {
        let pair = match self.pair(dst) {
            Ok(pair) => pair,
            Err(e) => return Some(e),
        };
        for (i, chunk) in segs.chunks(BATCH).enumerate() {
            let mut refs: [(&[u8], &[u8]); BATCH] = [(&[], &[]); BATCH];
            for (r, (head, inner)) in refs.iter_mut().zip(chunk) {
                *r = (head.as_slice(), inner);
            }
            let mut sent = 0;
            while sent < chunk.len() {
                match pair.try_send(src, dst, &refs[sent..chunk.len()]) {
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if i == 0 && sent == 0 => return Some(e),
                    // Part of the batch is out. With megabytes queued locally the rest is a
                    // tail drop, and ADTP's loss recovery treats it as one.
                    Err(_) => return None,
                }
            }
        }
        None
    }

    /// Send a packet, or several that shall share the SYN of a new connection.
    async fn send_packets(&self, dst: SocketAddr, mut packets: &[&[u8]]) -> io::Result<()> {
        let dst = canonical(dst);
        for packet in packets {
            self.check_len(dst, packet.len())?;
        }
        while let [first, rest @ ..] = packets {
            let now = Instant::now();
            let outgoing = {
                let mut peers = self.stack.peers();
                match self.flow(&mut peers, dst, now)? {
                    Some(flow) => self.stack.send_on(flow, dst, packets, now),
                    // Reset or evicted; the peer's next segment brings the flow back.
                    None => return Ok(()),
                }
            };
            let (h, inner) = match &outgoing {
                Outgoing::Data(h) => (h, *first),
                Outgoing::Syn(h, payload) => (h, &payload[..]),
                Outgoing::Queued => return Ok(()),
            };
            let sent = self
                .pair(dst)?
                .send(h.src.ip(), dst, &encode(h, inner), inner)
                .await;
            if let Err(ref e) = sent
                && e.raw_os_error() != Some(libc::EMSGSIZE)
                && let Some(flow) = self.stack.peers().get(&dst)
                && let Some(past) = now.checked_sub(ROUTE_CHECK_INTERVAL)
            {
                // The source address may be gone: look again before the next packet.
                flow.route_checked = past;
            }
            sent?;
            if matches!(outgoing, Outgoing::Syn(..)) {
                break;
            }
            packets = rest;
        }
        Ok(())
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
        let headers: Vec<Header> = {
            let mut peers = self.stack.peers();
            let Ok(Some(flow)) = self.flow(&mut peers, dst, now) else {
                return Err(one_by_one());
            };
            if !flow.is_established() {
                return Err(one_by_one());
            }
            // PSH on the last one only, as a real stack does for one write. It also lets the
            // receiver's GRO merge the batch.
            data.chunks(segment)
                .enumerate()
                .map(|(i, p)| flow.data(&self.stack.endpoint, dst, p.len(), i + 1 == count, now))
                .collect()
        };
        let segs: Vec<(Encoded, &[u8])> = headers
            .iter()
            .zip(data.chunks(segment))
            .map(|(h, inner)| (encode(h, inner), inner))
            .collect();
        // On failure the skipped sequence numbers look like loss, which costs nothing.
        match self.send_now(headers[0].src.ip(), dst, &segs) {
            Some(_) => Err(one_by_one()),
            None => Ok(()),
        }
    }

    /// Run one segment through the state machine and send whatever it calls for. Returns
    /// whether its payload goes up.
    fn on_segment(&self, batch: &RxBatch, seg: &Received) -> bool {
        let port = self.stack.endpoint.port;
        if seg.tcp.dst_port != port || self.server.is_some_and(|s| s != seg.src) {
            return false;
        }
        let payload = batch.payload(seg);
        let reaction = self
            .stack
            .on_segment(&Segment::new(seg.src, seg.dst_ip, &seg.tcp, payload));
        if let Some((first, _)) = reaction.segments.first() {
            // Losing them to a full buffer is like losing them on the path.
            let segs: Vec<(Encoded, &[u8])> = reaction
                .segments
                .iter()
                .map(|(h, inner)| (encode(h, inner), &inner[..]))
                .collect();
            self.send_now(first.src.ip(), first.dst, &segs);
        }
        reaction.deliver
    }

    /// Wait for segments, repeating an unanswered SYN meanwhile.
    async fn fill(&self, batch: &mut RxBatch) -> io::Result<()> {
        loop {
            // The family that was not served last goes first, so neither starves the other.
            let order = if batch.is_v6() {
                [&self.v4, &self.v6]
            } else {
                [&self.v6, &self.v4]
            };
            for pair in order.into_iter().flatten() {
                match pair.try_recv(batch) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    done => return done,
                }
            }
            tokio::select! {
                r = readable(&self.v4) => r?,
                r = readable(&self.v6) => r?,
                due = self.stack.due_syns() => {
                    for (h, payload) in &due {
                        self.send_now(h.src.ip(), h.dst, &[(encode(h, payload), payload)]);
                    }
                }
            }
        }
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // Everything pending lives in the batch, so a cancelled call loses nothing.
        let mut batch = self.rx.lock().await;
        loop {
            if let Some(got) = batch.next_packet(buf) {
                return Ok(got);
            }
            let mut bad = 0;
            let next = batch.next_segment(&mut bad);
            if bad != 0 {
                let total = self.bad_checksums.fetch_add(bad, Ordering::Relaxed) + bad;
                if total.is_power_of_two() {
                    tracing::warn!(total, "adtp-ftcp-raw dropped segments with a bad checksum");
                }
            }
            match next {
                Some(seg) => {
                    if self.on_segment(&batch, &seg) {
                        batch.deliver(&seg);
                    }
                }
                None => self.fill(&mut batch).await?,
            }
        }
    }
}

async fn readable(pair: &Option<RawPair>) -> io::Result<()> {
    match pair {
        Some(pair) => pair.readable().await,
        None => std::future::pending().await,
    }
}

impl PacketCarrier for RawCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let mtu = if is_ipv6 {
            self.stack.endpoint.mtu_v6
        } else {
            self.stack.endpoint.mtu_v4
        };
        link_mtu
            .min(usize::from(mtu))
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

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        self.stack.peers().trust(&canonical(peer));
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move { self.send_packets(dst, &[packet]).await })
    }

    fn syn_room(&self, dst: SocketAddr) -> Option<usize> {
        self.stack.syn_room(canonical(dst))
    }

    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        Box::pin(self.send_packets(dst, packets))
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(self.recv_packet(buf))
    }
}
