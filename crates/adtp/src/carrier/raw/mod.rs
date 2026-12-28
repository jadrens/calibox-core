//! Userspace Fake-TCP over raw sockets (`ftcp-mode: raw`).
//!
//! Same wire format as the other modes, without eBPF, a TUN device or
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
pub(crate) mod sock;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use calibox_transport::net::BindOptions;

use crate::config::CarrierOptions;
use crate::error::{AdtpError, Result};

use super::ftcp::flow::{Endpoint, Flow, Outgoing, Peers, Role, Segment};
use super::ftcp::segment::{Encoded, Header, encode, overhead};
use super::ftcp::{Stack, canonical};
use super::{CarrierFuture, PacketCarrier};
use nft::{RstGuard, RstScope};
use sock::{BATCH, RawPair, Received, RxBatch};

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
    aux_batch_errors: AtomicU64,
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
        tracing::debug!(
            local_addr = %local_addr,
            is_server,
            mtu_v4 = endpoint.mtu_v4,
            mtu_v6 = endpoint.mtu_v6,
            "opened raw Fake-TCP carrier"
        );
        Ok(Self {
            _rst_guard: rst_guard,
            v4,
            v6,
            _port: port_fd,
            local_addr,
            stack: Stack::new(endpoint, opts.tfo),
            server,
            source,
            bind,
            rx: tokio::sync::Mutex::new(RxBatch::new()),
            bad_checksums: AtomicU64::new(0),
            aux_batch_errors: AtomicU64::new(0),
        })
    }

    fn pair(&self, dst: SocketAddr) -> io::Result<&RawPair> {
        if dst.is_ipv6() { &self.v6 } else { &self.v4 }
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "raw Fake-TCP carrier on {} cannot reach {dst}",
                        self.local_addr
                    ),
                )
            })
    }

    /// See [`Stack::flow`].
    fn flow<'a>(
        &self,
        peers: &'a mut Peers,
        dst: SocketAddr,
        now: Instant,
    ) -> io::Result<Option<&'a mut Flow>> {
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "raw Fake-TCP client carrier serves one server only",
            ));
        }
        self.stack.flow(peers, dst, now, |dst| {
            sock::probe_route(dst, self.source, &self.bind).map(|(ip, _)| ip)
        })
    }

    fn check_len(&self, dst: SocketAddr, len: usize) -> io::Result<()> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty raw Fake-TCP inner packet",
            ));
        }
        if len + overhead(dst.is_ipv6()) > usize::from(u16::MAX) {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok(())
    }

    /// Send segments without waiting, returning how many the kernel took, or the error if none.
    fn send_now(
        &self,
        src: IpAddr,
        dst: SocketAddr,
        segs: &[(Encoded, &[u8])],
    ) -> io::Result<usize> {
        let pair = self.pair(dst)?;
        send_batches(segs, |batch| pair.try_send(src, dst, batch))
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
            {
                self.stack.recheck_route(dst, now);
            }
            sent?;
            if matches!(outgoing, Outgoing::Syn(..)) {
                break;
            }
            packets = rest;
        }
        Ok(())
    }

    fn send_segments(&self, dst: SocketAddr, data: &[u8], segment: usize) -> io::Result<usize> {
        // The engine turns batching off for good on any other error, and sends these packets
        // one by one on this one, which reports the real problem.
        let one_by_one = || io::Error::from(io::ErrorKind::WouldBlock);
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        let dst = canonical(dst);
        if self.check_len(dst, segment.min(data.len())).is_err() {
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
        self.send_now(headers[0].src.ip(), dst, &segs)
            .map_err(|_| one_by_one())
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
            if !matches!(self.send_now(first.src.ip(), first.dst, &segs), Ok(n) if n == segs.len())
            {
                self.aux_batch_errors.fetch_add(1, Ordering::Relaxed);
            }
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
                        if !matches!(
                            self.send_now(h.src.ip(), h.dst, &[(encode(h, payload), payload)]),
                            Ok(1)
                        ) {
                            self.aux_batch_errors.fetch_add(1, Ordering::Relaxed);
                        }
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
                    tracing::warn!(total, "raw Fake-TCP dropped segments with a bad checksum");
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

pub(crate) fn send_batches(
    segs: &[(Encoded, &[u8])],
    mut try_send: impl FnMut(&[(&[u8], &[u8])]) -> io::Result<usize>,
) -> io::Result<usize> {
    let mut sent_total = 0usize;
    for chunk in segs.chunks(BATCH) {
        let mut refs: [(&[u8], &[u8]); BATCH] = [(&[], &[]); BATCH];
        for (r, (head, inner)) in refs.iter_mut().zip(chunk) {
            *r = (head.as_slice(), inner);
        }
        let mut sent = 0;
        while sent < chunk.len() {
            match try_send(&refs[sent..chunk.len()]) {
                Ok(0) => {
                    return if sent_total == 0 {
                        Err(io::Error::from(io::ErrorKind::WriteZero))
                    } else {
                        Ok(sent_total)
                    };
                }
                Ok(n) => {
                    sent += n;
                    sent_total += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return if sent_total == 0 {
                        Err(e)
                    } else {
                        Ok(sent_total)
                    };
                }
            }
        }
    }
    Ok(sent_total)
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
        let seg = usize::from(segment);
        let count = if seg == 0 || data.is_empty() {
            0
        } else {
            data.len().div_ceil(seg)
        };
        let sent = self.send_segments(dst, data, seg)?;
        if sent < count {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        } else {
            Ok(())
        }
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        self.send_segments(dst, data, usize::from(segment))
    }

    fn aux_batch_errors(&self) -> u64 {
        self.aux_batch_errors.load(Ordering::Relaxed)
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

impl super::ftcp_tls::client::RawTcpTransport for RawCarrier {
    fn reported_local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn tcp_local_port(&self) -> u16 {
        self.stack.endpoint.port
    }

    fn route_source_ip(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        let dst = canonical(dst);
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "raw Fake-TCP client carrier serves one server only",
            ));
        }
        sock::probe_route(dst, self.source, &self.bind).map(|(ip, _)| ip)
    }

    fn max_tcp_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.max_inner_payload(link_mtu, is_ipv6) + 2
    }

    fn supports_batch(&self) -> bool {
        true
    }

    fn try_send_raw_segments(&self, segments: &[(Header, u16, &[u8])]) -> io::Result<usize> {
        let Some((first, _, _)) = segments.first() else {
            return Ok(0);
        };
        let dst = canonical(first.dst);
        let encoded: Vec<(Encoded, &[u8])> = segments
            .iter()
            .map(|(h, w, p)| (super::ftcp::segment::encode_raw(h, *w, p), *p))
            .collect();
        self.send_now(first.src.ip(), dst, &encoded)
    }

    fn send_raw_segment<'a>(
        &'a self,
        header: &'a Header,
        window: u16,
        payload: &'a [u8],
    ) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let dst = canonical(header.dst);
            let head = super::ftcp::segment::encode_raw(header, window, payload);
            self.pair(dst)?
                .send(header.src.ip(), dst, &head, payload)
                .await
        })
    }

    fn recv_raw_segment<'a>(&'a self) -> CarrierFuture<'a, super::ftcp_tls::client::RawTcpSegment> {
        Box::pin(async move {
            let mut batch = self.rx.lock().await;
            let port = self.stack.endpoint.port;
            loop {
                let mut bad = 0;
                let next = batch.next_segment(&mut bad);
                if bad != 0 {
                    self.bad_checksums.fetch_add(bad, Ordering::Relaxed);
                }
                if let Some(seg) = next {
                    if seg.tcp.dst_port != port || self.server.is_some_and(|s| s != seg.src) {
                        continue;
                    }
                    let payload = bytes::Bytes::copy_from_slice(batch.payload(&seg));
                    return Ok(super::ftcp_tls::client::RawTcpSegment {
                        src: seg.src,
                        dst_ip: seg.dst_ip,
                        tcp: seg.tcp,
                        payload,
                    });
                }
                let order = if batch.is_v6() {
                    [&self.v4, &self.v6]
                } else {
                    [&self.v6, &self.v4]
                };
                let mut filled = false;
                for pair in order.into_iter().flatten() {
                    match pair.try_recv(&mut batch) {
                        Ok(()) => {
                            filled = true;
                            break;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                if filled {
                    continue;
                }
                tokio::select! {
                    r = readable(&self.v4) => r?,
                    r = readable(&self.v6) => r?,
                }
            }
        })
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use crate::carrier::ftcp::segment::ACK;

    fn dummy_segs(count: usize) -> Vec<(Encoded, &'static [u8])> {
        let payload: &'static [u8] = &[0x42; 64];
        let src: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        (0..count)
            .map(|i| {
                let h = Header {
                    src,
                    dst,
                    seq: 1 + (i as u32) * 66,
                    ack: 1,
                    flags: ACK,
                    ip_id: i as u16,
                    flow_label: 0,
                    mss: 0,
                    tfo: Default::default(),
                };
                (encode(&h, payload), payload)
            })
            .collect()
    }

    #[test]
    fn partial_batch_send_returns_accepted_prefix_instead_of_dropping_tail() {
        let segs = dummy_segs(20);

        // Partial progress inside the first BATCH (5 accepted, then WouldBlock):
        // must report Ok(5) rather than pretending all 20 left or 0 left.
        let mut step = 0usize;
        let sent = send_batches(&segs, |batch| {
            step += 1;
            match step {
                1 => Ok(5.min(batch.len())),
                _ => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            }
        })
        .expect("partial batch must report accepted prefix");
        assert_eq!(sent, 5);

        // Full first BATCH (16), EINTR retry on second BATCH, then 3 accepted before WouldBlock.
        let mut step = 0usize;
        let sent = send_batches(&segs, |batch| {
            step += 1;
            match step {
                1 => Ok(batch.len()),
                2 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                3 => Ok(3.min(batch.len())),
                _ => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            }
        })
        .expect("multi-chunk partial batch must report total accepted count");
        assert_eq!(sent, 19);

        // Zero segments accepted returns the underlying error so caller falls back cleanly.
        let err = send_batches(&segs, |_| Err(io::Error::from(io::ErrorKind::WouldBlock)))
            .expect_err("zero accepted segments must return error");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }
}
