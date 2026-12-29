//! `adtp-ftcp`: the same connections and the same framing over every [`Device`].

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;

use super::device::{Device, Inbound, Link, Outbound};
use super::flow::{Endpoint, Flow, Outgoing, Role, Segment};
use super::plain::PlainPeers;
use super::segment::next_frame;
use super::{Stack, canonical, is_too_big, too_big};
use crate::carrier::{CarrierFuture, PacketCarrier};
use crate::config::CarrierOptions;

const MAX_PLAIN_PEERS: usize = 1024;

pub(crate) struct FtcpCarrier {
    link: Link,
    stack: Stack,
    /// Inner packets on their way up.
    ready: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    /// For a server that also takes plain UDP.
    plain: Option<Mutex<PlainPeers>>,
    /// Segments of the state machine's own that could not be sent.
    lost_replies: AtomicU64,
}

impl FtcpCarrier {
    pub(crate) fn new(device: Arc<dyn Device>, is_server: bool, opts: &CarrierOptions) -> Self {
        let endpoint = Endpoint {
            role: if is_server {
                Role::Server
            } else {
                Role::Client
            },
            port: device.local_addr().port(),
            mtu_v4: device.mtu(false),
            mtu_v6: device.mtu(true),
        };
        Self {
            link: Link::new(device),
            stack: Stack::new(endpoint, opts.tfo),
            ready: Default::default(),
            plain: (is_server && opts.allow_udp_fallback)
                .then(|| Mutex::new(PlainPeers::new(MAX_PLAIN_PEERS))),
            lost_replies: AtomicU64::new(0),
        }
    }

    fn check_len(&self, dst: SocketAddr, len: usize) -> io::Result<()> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Fake-TCP inner packet",
            ));
        }
        if len > self.max_inner_payload(usize::MAX, dst.is_ipv6()) {
            return Err(too_big());
        }
        Ok(())
    }

    fn is_plain(&self, dst: &SocketAddr) -> bool {
        self.plain.as_ref().is_some_and(|plain| {
            self.stack.peers().get(dst).is_none() && plain.lock().unwrap().contains(dst)
        })
    }

    /// `account` for data on the connection to `dst`. `None` if it is not established.
    fn on_connection<T>(
        &self,
        dst: SocketAddr,
        account: impl FnOnce(&mut Flow, Instant) -> T,
    ) -> io::Result<Option<T>> {
        let now = Instant::now();
        let mut peers = self.stack.peers();
        let source_to = |dst| self.link.source_to(dst);
        let flow = self.stack.flow(&mut peers, dst, now, source_to)?;
        Ok(flow
            .filter(|flow| flow.is_established())
            .map(|flow| account(flow, now)))
    }

    /// Look at the outcome of sending to `dst`.
    fn sent(&self, dst: SocketAddr, result: io::Result<()>) -> io::Result<()> {
        if let Err(e) = &result
            && !is_too_big(e)
        {
            self.stack.recheck_route(dst, Instant::now());
        }
        result
    }

    /// Send a packet, or several that shall share the SYN of a new connection.
    async fn send_packets(&self, dst: SocketAddr, mut packets: &[&[u8]]) -> io::Result<()> {
        let dst = canonical(dst);
        if self.is_plain(&dst) {
            for packet in packets {
                self.link.send_plain(dst, packet).await?;
            }
            return Ok(());
        }
        for packet in packets {
            self.check_len(dst, packet.len())?;
        }
        while let [first, rest @ ..] = packets {
            let source_to = |dst| self.link.source_to(dst);
            match self.stack.send(dst, packets, source_to)? {
                Outgoing::Data(h) => {
                    let sent = self.link.send(&[Outbound::packet(h, first)]).await;
                    self.sent(dst, sent)?;
                }
                Outgoing::Syn(h, payload) => {
                    let sent = self.link.send(&[Outbound::packet(h, &payload)]).await;
                    return self.sent(dst, sent);
                }
                Outgoing::Queued => return Ok(()),
            }
            packets = rest;
        }
        Ok(())
    }

    /// Send what the state machine calls for. Losing it here is like losing it on the path.
    fn reply(&self, segments: &[Outbound<'_>]) {
        if !segments.is_empty()
            && !matches!(self.link.try_send(segments), Ok(n) if n == segments.len())
        {
            self.lost_replies.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Run one segment through the state machine, and queue its inner packets.
    fn on_segment(&self, received: Inbound) {
        let Inbound { src, payload, .. } = received;
        let Some(tcp) = received.tcp else {
            if let Some(plain) = &self.plain
                && !payload.is_empty()
                && self.stack.peers().get(&src).is_none()
            {
                plain.lock().unwrap().record_pending(src);
                self.ready.lock().unwrap().push_back((payload, src));
            }
            return;
        };
        let segment = Segment::new(src, received.dst_ip, &tcp, &payload);
        let reaction = self.stack.on_segment(&segment);
        let replies: Vec<_> = (reaction.segments.iter())
            .map(|(h, inner)| Outbound::packet(*h, inner))
            .collect();
        self.reply(&replies);
        if !reaction.deliver {
            return;
        }
        if let Some(plain) = &self.plain {
            plain.lock().unwrap().remove(&src);
        }
        let mut ready = self.ready.lock().unwrap();
        let mut rest = &payload[..];
        while let Some((inner, others)) = next_frame(rest) {
            ready.push_back((payload.slice_ref(inner), src));
            rest = others;
        }
    }

    fn next_ready(&self) -> Option<(Bytes, SocketAddr)> {
        loop {
            let ready = self.ready.lock().unwrap().pop_front();
            if ready.is_some() {
                return ready;
            }
            self.on_segment(self.link.try_next()?);
        }
    }

    /// Everything pending is kept in `self`, so a cancelled call loses nothing.
    async fn recv_packet(&self) -> io::Result<(Bytes, SocketAddr)> {
        loop {
            if let Some(packet) = self.next_ready() {
                return Ok(packet);
            }
            tokio::select! {
                received = self.link.recv() => self.on_segment(received?),
                due = self.stack.due_syns() => {
                    for (h, payload) in &due {
                        self.reply(&[Outbound::packet(*h, payload)]);
                    }
                }
            }
        }
    }
}

impl PacketCarrier for FtcpCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.link.max_payload(link_mtu, is_ipv6).saturating_sub(2)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.link.local_addr())
    }

    fn supports_segments(&self) -> bool {
        true
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        // The engine turns batching off for good on any other error, and sends these packets
        // one by one on this one, which reports the real problem.
        let one_by_one = || io::Error::from(io::ErrorKind::WouldBlock);
        let segment = usize::from(segment);
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        let dst = canonical(dst);
        if self.check_len(dst, segment.min(data.len())).is_err() {
            return Err(one_by_one());
        }
        let last = data.len().div_ceil(segment) - 1;
        // PSH on the last one only, as a real stack does for one write. It also lets the
        // receiver's GRO merge the batch.
        let segments: Vec<_> = self
            .on_connection(dst, |flow, now| {
                let ep = &self.stack.endpoint;
                let packets = data.chunks(segment).enumerate();
                packets
                    .map(|(i, p)| Outbound::packet(flow.data(ep, dst, p.len(), i == last, now), p))
                    .collect()
            })
            .ok()
            .flatten()
            .ok_or_else(one_by_one)?;
        // On failure the skipped sequence numbers look like loss, which costs nothing.
        self.link.try_send(&segments).map_err(|_| one_by_one())
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        let dst = canonical(dst);
        if self.is_plain(&dst) {
            return None;
        }
        let header = self.check_len(dst, packet.len()).and_then(|()| {
            self.on_connection(dst, |flow, now| {
                flow.data(&self.stack.endpoint, dst, packet.len(), true, now)
            })
        });
        let sent = match header {
            Ok(header) => self.link.try_send(&[Outbound::packet(header?, packet)]),
            Err(e) => return Some(Err(e)),
        };
        match sent {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            done => Some(self.sent(dst, done.map(drop))),
        }
    }

    fn aux_batch_errors(&self) -> u64 {
        self.lost_replies.load(Ordering::Relaxed)
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        let peer = canonical(peer);
        let mut peers = self.stack.peers();
        peers.trust(&peer);
        if let Some(plain) = &self.plain
            && peers.get(&peer).is_none()
        {
            plain.lock().unwrap().confirm(peer);
        }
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
        Box::pin(async move {
            let (packet, src) = self.recv_packet().await?;
            let n = packet.len().min(buf.len());
            buf[..n].copy_from_slice(&packet[..n]);
            Ok((n, src))
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.next_ready()
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(self.recv_packet())
    }
}
