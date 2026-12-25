//! Per-peer Fake-TCP state: handshake, sequence tracking, reset rules and the bounded table.
//!
//! A server keeps nothing for a SYN. Its initial sequence number is a keyed hash of the
//! addresses and the client's ISN, so a repeated SYN gets the same SYN-ACK, and the first data
//! segment carries everything needed to pick the flow up (its `ack` is our next sequence
//! number). A SYN flood therefore costs no memory, and a flow that arrives mid-stream, for
//! example behind a rebound NAT, continues with plausible numbers.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rand::RngCore;

use super::segment::{ACK, Header, PSH, RST, SYN, Tcp, WINDOW_SCALE, next_frame};

/// The advertised receive window: every segment says 65535 with this scale.
const WINDOW: u32 = 65_535 << WINDOW_SCALE;
/// Packets held while the handshake is under way.
const MAX_PENDING: usize = 32;
/// A bare ACK is due after this much data without any segment going the other way.
const BARE_ACK_BYTES: usize = 32 * 1024;
/// Shortest gap between SYNs when the caller keeps sending.
const SYN_MIN_INTERVAL: Duration = Duration::from_millis(120);
/// First timer-driven SYN repeat; doubles each time.
const SYN_RTO: Duration = Duration::from_millis(250);
const SYN_TIMER_RETRIES: u32 = 5;
/// RFC 5961 asks for a limit on challenge ACKs. Per flow, so it leaks nothing about others.
const CHALLENGE_INTERVAL: Duration = Duration::from_millis(500);

/// Peers whose ADTP handshake authenticated.
const MAX_TRUSTED: usize = 1024;
/// Other peers, per generation (two generations are kept).
const MAX_UNTRUSTED_GENERATION: usize = 512;
const TRUSTED_IDLE: Duration = Duration::from_secs(600);
/// Untrusted peers live between one and two of these when idle.
const GENERATION_AGE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

fn random_u32() -> u32 {
    rand::rngs::OsRng.next_u32()
}

#[derive(Debug)]
pub(crate) struct Flow {
    established: bool,
    /// Our initial sequence number (client flows).
    isn: u32,
    /// The peer's initial sequence number.
    irs: u32,
    snd_nxt: u32,
    /// End of the highest segment seen, which is also what we acknowledge.
    rcv_nxt: u32,
    /// `(peer ISN, our ISN)` of a SYN answered while this flow was up. Taken over only once a
    /// segment proves that the peer received our SYN-ACK.
    reopening: Option<(u32, u32)>,
    pub(crate) local_ip: IpAddr,
    pub(crate) route_checked: Instant,
    ip_id: u16,
    flow_label: u32,
    pending: VecDeque<Bytes>,
    unacked_rx: usize,
    last_syn: Option<Instant>,
    syn_timer_retries: u32,
    last_challenge: Option<Instant>,
    last_active: Instant,
}

/// What a client flow does with a packet.
#[derive(Debug)]
pub(crate) enum Outgoing {
    /// Send the packet behind this header.
    Data(Header),
    /// The packet waits for the handshake; send this SYN.
    Syn(Header),
    /// The packet waits for the handshake.
    Queued,
}

impl Flow {
    fn new(local_ip: IpAddr, now: Instant) -> Self {
        let isn = random_u32();
        Self {
            established: false,
            isn,
            irs: 0,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt: 0,
            reopening: None,
            local_ip,
            route_checked: now,
            ip_id: random_u32() as u16,
            flow_label: random_u32(),
            pending: VecDeque::new(),
            unacked_rx: 0,
            last_syn: None,
            syn_timer_retries: 0,
            last_challenge: None,
            last_active: now,
        }
    }

    pub(crate) fn client(local_ip: IpAddr, now: Instant) -> Self {
        Self::new(local_ip, now)
    }

    /// Continue a flow from a data segment: its `ack` is where our own stream stands.
    fn from_data(seg: &Segment, now: Instant) -> Self {
        let mut flow = Self::new(seg.local_ip, now);
        flow.adopt(seg);
        flow
    }

    fn adopt(&mut self, seg: &Segment) {
        self.established = true;
        self.irs = seg.seq.wrapping_sub(1);
        self.snd_nxt = seg.ack;
        self.rcv_nxt = seg.end();
        self.reopening = None;
    }

    pub(crate) fn is_established(&self) -> bool {
        self.established
    }

    /// Forget the connection and open a new one with the next packet.
    pub(crate) fn restart(&mut self) {
        self.established = false;
        self.isn = random_u32();
        self.snd_nxt = self.isn.wrapping_add(1);
        self.reopening = None;
        self.unacked_rx = 0;
    }

    fn header(&mut self, local_port: u16, peer: SocketAddr, mss: u16, flags: u8) -> Header {
        self.ip_id = self.ip_id.wrapping_add(1);
        let syn = flags & SYN != 0;
        Header {
            src: SocketAddr::new(self.local_ip, local_port),
            dst: peer,
            seq: if syn { self.isn } else { self.snd_nxt },
            ack: if syn { 0 } else { self.rcv_nxt },
            flags,
            ip_id: self.ip_id,
            flow_label: self.flow_label,
            mss,
        }
    }

    /// Header for the next `inner_len`-byte packet of an established flow.
    pub(crate) fn data(
        &mut self,
        ep: &Endpoint,
        peer: SocketAddr,
        inner_len: usize,
        push: bool,
        now: Instant,
    ) -> Header {
        let flags = if push { PSH | ACK } else { ACK };
        let h = self.header(ep.port, peer, 0, flags);
        self.snd_nxt = self.snd_nxt.wrapping_add(inner_len as u32 + 2);
        self.unacked_rx = 0;
        self.last_active = now;
        h
    }

    pub(crate) fn bare_ack(&mut self, ep: &Endpoint, peer: SocketAddr) -> Header {
        self.unacked_rx = 0;
        self.header(ep.port, peer, 0, ACK)
    }

    fn syn(&mut self, ep: &Endpoint, peer: SocketAddr, now: Instant) -> Header {
        self.last_syn = Some(now);
        self.header(ep.port, peer, ep.mss(peer), SYN)
    }

    pub(crate) fn send(
        &mut self,
        ep: &Endpoint,
        peer: SocketAddr,
        packet: &[u8],
        now: Instant,
    ) -> Outgoing {
        if self.established {
            return Outgoing::Data(self.data(ep, peer, packet.len(), true, now));
        }
        self.last_active = now;
        self.syn_timer_retries = 0;
        if self.pending.len() >= MAX_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back(Bytes::copy_from_slice(packet));
        if self
            .last_syn
            .is_none_or(|t| now.saturating_duration_since(t) >= SYN_MIN_INTERVAL)
        {
            Outgoing::Syn(self.syn(ep, peer, now))
        } else {
            Outgoing::Queued
        }
    }

    pub(crate) fn take_pending(&mut self) -> VecDeque<Bytes> {
        std::mem::take(&mut self.pending)
    }

    /// When the unanswered SYN is due again, for a caller that has gone quiet.
    fn syn_deadline(&self) -> Option<Instant> {
        if self.established
            || self.pending.is_empty()
            || self.syn_timer_retries >= SYN_TIMER_RETRIES
        {
            return None;
        }
        Some(self.last_syn? + SYN_RTO * (1 << self.syn_timer_retries))
    }

    /// Account for a received data segment.
    fn observe(&mut self, seg: &Segment) {
        let ahead = seg.end().wrapping_sub(self.rcv_nxt);
        let forward = ahead != 0 && ahead < 1 << 31;
        // A jump past the window is believed only from someone who knows our side as well:
        // otherwise one forged segment would make every later ACK look wrong to the path.
        let knows_us = self.snd_nxt.wrapping_sub(seg.ack) < WINDOW;
        if forward && (ahead <= WINDOW || knows_us) {
            self.rcv_nxt = seg.end();
        }
    }

    fn challenge(&mut self, now: Instant) -> Verdict {
        if self
            .last_challenge
            .is_some_and(|t| now.saturating_duration_since(t) < CHALLENGE_INTERVAL)
        {
            return Verdict::Drop;
        }
        self.last_challenge = Some(now);
        Verdict::BareAck
    }
}

/// The local side of every flow of one carrier.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Endpoint {
    pub(crate) role: Role,
    pub(crate) port: u16,
    pub(crate) mtu_v4: u16,
    pub(crate) mtu_v6: u16,
}

impl Endpoint {
    fn mss(&self, peer: SocketAddr) -> u16 {
        if peer.is_ipv6() {
            self.mtu_v6.min(1500).saturating_sub(60)
        } else {
            self.mtu_v4.min(1500).saturating_sub(40)
        }
    }
}

/// A received segment, reduced to what the state machine needs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Segment {
    pub(crate) peer: SocketAddr,
    pub(crate) local_ip: IpAddr,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    pub(crate) len: usize,
    /// The payload starts with a complete frame.
    pub(crate) framed: bool,
}

impl Segment {
    pub(crate) fn new(peer: SocketAddr, local_ip: IpAddr, tcp: &Tcp, payload: &[u8]) -> Self {
        Self {
            peer,
            local_ip,
            seq: tcp.seq,
            ack: tcp.ack,
            flags: tcp.flags,
            len: payload.len(),
            framed: next_frame(payload).is_some(),
        }
    }

    fn end(&self) -> u32 {
        self.seq.wrapping_add(self.len as u32)
    }
}

#[derive(Debug)]
pub(crate) enum Verdict {
    Drop,
    /// Hand the payload up, and acknowledge it on its own if `ack`.
    Deliver {
        ack: bool,
    },
    /// Send this SYN-ACK.
    SynAck(Header),
    /// Send a bare ACK for this flow (RFC 5961 challenge).
    BareAck,
    /// The handshake completed: send the waiting packets, or a bare ACK.
    Connected,
}

/// Peers of one carrier, bounded in number and in idle time.
pub(crate) struct Peers {
    /// Peers this side dialled, or whose ADTP handshake authenticated.
    trusted: HashMap<SocketAddr, Flow>,
    /// Everyone else, in two generations. A full or old `young` replaces `old`, which evicts
    /// roughly the least recently seen peers in constant time, whatever a flood does.
    young: HashMap<SocketAddr, Flow>,
    old: HashMap<SocketAddr, Flow>,
    rotated: Instant,
    isn_key: RandomState,
}

impl Peers {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            trusted: HashMap::new(),
            young: HashMap::new(),
            old: HashMap::new(),
            rotated: now,
            isn_key: RandomState::new(),
        }
    }

    pub(crate) fn get(&mut self, peer: &SocketAddr) -> Option<&mut Flow> {
        if self.trusted.contains_key(peer) {
            return self.trusted.get_mut(peer);
        }
        if let Some(flow) = self.old.remove(peer) {
            self.insert_untrusted(*peer, flow);
        }
        self.young.get_mut(peer)
    }

    fn insert_untrusted(&mut self, peer: SocketAddr, flow: Flow) {
        if self.young.len() >= MAX_UNTRUSTED_GENERATION {
            self.old = std::mem::take(&mut self.young);
        }
        self.young.insert(peer, flow);
    }

    pub(crate) fn insert_trusted(&mut self, peer: SocketAddr, flow: Flow) -> &mut Flow {
        if self.trusted.len() >= MAX_TRUSTED
            && !self.trusted.contains_key(&peer)
            && let Some(stalest) = self
                .trusted
                .iter()
                .min_by_key(|(_, f)| f.last_active)
                .map(|(addr, _)| *addr)
        {
            self.trusted.remove(&stalest);
        }
        self.trusted.entry(peer).insert_entry(flow).into_mut()
    }

    fn remove(&mut self, peer: &SocketAddr) {
        self.trusted.remove(peer);
        self.young.remove(peer);
        self.old.remove(peer);
    }

    /// The peer's ADTP handshake authenticated: keep it out of reach of floods.
    pub(crate) fn trust(&mut self, peer: &SocketAddr) {
        if let Some(flow) = self.young.remove(peer).or_else(|| self.old.remove(peer)) {
            self.insert_trusted(*peer, flow);
        }
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        if now.saturating_duration_since(self.rotated) < GENERATION_AGE {
            return;
        }
        self.rotated = now;
        self.old = std::mem::take(&mut self.young);
        self.trusted
            .retain(|_, f| now.saturating_duration_since(f.last_active) < TRUSTED_IDLE);
    }

    pub(crate) fn syn_deadline(&self) -> Option<Instant> {
        self.trusted.values().filter_map(Flow::syn_deadline).min()
    }

    /// SYNs whose timer has run out.
    pub(crate) fn due_syns(&mut self, ep: &Endpoint, now: Instant) -> Vec<Header> {
        self.trusted
            .iter_mut()
            .filter(|(_, f)| f.syn_deadline().is_some_and(|t| t <= now))
            .map(|(peer, f)| {
                f.syn_timer_retries += 1;
                f.syn(ep, *peer, now)
            })
            .collect()
    }

    fn syn_ack(&mut self, ep: &Endpoint, seg: &Segment) -> Header {
        let key = self.isn_key.hash_one((seg.peer, seg.local_ip, seg.seq));
        let isn = key as u32;
        if let Some(flow) = self.get(&seg.peer)
            && flow.irs != seg.seq
        {
            // RFC 5961 section 4 forbids a SYN from disturbing a live flow. The other
            // carriers do not answer a challenge ACK with RST, so the new handshake runs
            // beside the flow until the peer proves that it saw this SYN-ACK.
            flow.reopening = Some((seg.seq, isn));
        }
        Header {
            src: SocketAddr::new(seg.local_ip, ep.port),
            dst: seg.peer,
            seq: isn,
            ack: seg.seq.wrapping_add(1),
            flags: SYN | ACK,
            ip_id: 0,
            flow_label: (key >> 32) as u32,
            mss: ep.mss(seg.peer),
        }
    }

    /// Advance the state machine by one received segment.
    pub(crate) fn on_segment(&mut self, ep: &Endpoint, seg: &Segment, now: Instant) -> Verdict {
        self.expire(now);
        if seg.flags & RST != 0 {
            return self.on_reset(ep, seg, now);
        }
        match (seg.flags & (SYN | ACK), ep.role) {
            (SYN, Role::Server) => return Verdict::SynAck(self.syn_ack(ep, seg)),
            (0b1_0010, Role::Client) => {
                let Some(flow) = self.get(&seg.peer) else {
                    return Verdict::Drop;
                };
                if flow.established {
                    // Our final ACK was lost, or the SYN-ACK is forged.
                    return flow.challenge(now);
                }
                if seg.ack != flow.isn.wrapping_add(1) {
                    return Verdict::Drop;
                }
                flow.established = true;
                flow.irs = seg.seq;
                flow.rcv_nxt = seg.seq.wrapping_add(1);
                flow.snd_nxt = seg.ack;
                flow.last_active = now;
                return Verdict::Connected;
            }
            (ACK, _) => {}
            _ => return Verdict::Drop,
        }

        if !seg.framed {
            if let Some(flow) = self.get(&seg.peer) {
                flow.last_active = now;
            }
            return Verdict::Drop;
        }
        let Some(flow) = self.get(&seg.peer) else {
            if ep.role == Role::Client {
                return Verdict::Drop;
            }
            self.insert_untrusted(seg.peer, Flow::from_data(seg, now));
            return Verdict::Deliver { ack: false };
        };
        flow.last_active = now;
        if !flow.established {
            // Data of the connection we just gave up; the new one is still opening.
            return Verdict::Deliver { ack: false };
        }
        let reopened = flow.reopening.is_some_and(|(irs, isn)| {
            seg.ack == isn.wrapping_add(1) && seg.seq.wrapping_sub(irs) <= WINDOW
        });
        if reopened {
            flow.adopt(seg);
        } else {
            flow.observe(seg);
        }
        if ep.role == Role::Server {
            flow.local_ip = seg.local_ip;
        }
        flow.unacked_rx += seg.len;
        Verdict::Deliver {
            ack: flow.unacked_rx >= BARE_ACK_BYTES,
        }
    }

    /// RFC 5961 section 3: only a reset at exactly the next expected byte ends the flow, one
    /// elsewhere in the window is challenged, anything else is dropped.
    fn on_reset(&mut self, ep: &Endpoint, seg: &Segment, now: Instant) -> Verdict {
        let Some(flow) = self.get(&seg.peer) else {
            return Verdict::Drop;
        };
        if !flow.established {
            // RFC 9293 section 3.10.7.3: valid if it acknowledges our SYN. The caller keeps
            // retrying anyway; only the sequence numbers start over.
            if seg.flags & ACK != 0 && seg.ack == flow.isn.wrapping_add(1) {
                flow.restart();
            }
            return Verdict::Drop;
        }
        match seg.seq.wrapping_sub(flow.rcv_nxt) {
            0 => {
                tracing::debug!(peer = %seg.peer, "Fake-TCP flow reset");
                match ep.role {
                    // The next packet opens a new connection from the same port.
                    Role::Client => {
                        flow.restart();
                        flow.last_syn = None;
                    }
                    // A server cannot dial; the peer's next segment picks the flow up again.
                    Role::Server => self.remove(&seg.peer),
                }
                Verdict::Drop
            }
            d if d < WINDOW => flow.challenge(now),
            _ => Verdict::Drop,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: Endpoint = Endpoint {
        role: Role::Client,
        port: 40000,
        mtu_v4: 1500,
        mtu_v6: 1500,
    };
    const SERVER: Endpoint = Endpoint {
        role: Role::Server,
        port: 443,
        ..CLIENT
    };

    fn client_addr() -> SocketAddr {
        "10.0.0.1:40000".parse().unwrap()
    }

    fn server_addr() -> SocketAddr {
        "10.0.0.2:443".parse().unwrap()
    }

    /// The segment the other side sees for `h` with an `inner`-byte packet.
    fn wire(h: &Header, inner: usize) -> Segment {
        Segment {
            peer: h.src,
            local_ip: h.dst.ip(),
            seq: h.seq,
            ack: h.ack,
            flags: h.flags,
            len: if inner == 0 { 0 } else { inner + 2 },
            framed: inner != 0,
        }
    }

    struct Pair {
        now: Instant,
        client: Peers,
        server: Peers,
    }

    impl Pair {
        fn connected() -> Self {
            let now = Instant::now();
            let mut p = Self {
                now,
                client: Peers::new(now),
                server: Peers::new(now),
            };
            p.client
                .insert_trusted(server_addr(), Flow::client(client_addr().ip(), now));
            p.handshake();
            p
        }

        /// Client sends 100 bytes through a fresh handshake; the server receives them.
        fn handshake(&mut self) {
            let flow = self.client.get(&server_addr()).unwrap();
            let Outgoing::Syn(syn) = flow.send(&CLIENT, server_addr(), &[7; 100], self.now) else {
                panic!("expected a SYN");
            };
            let Verdict::SynAck(syn_ack) =
                self.server.on_segment(&SERVER, &wire(&syn, 0), self.now)
            else {
                panic!("expected a SYN-ACK");
            };
            assert!(matches!(
                self.client
                    .on_segment(&CLIENT, &wire(&syn_ack, 0), self.now),
                Verdict::Connected
            ));
            let flow = self.client.get(&server_addr()).unwrap();
            assert_eq!(flow.take_pending().len(), 1);
            let h = flow.data(&CLIENT, server_addr(), 100, true, self.now);
            assert_eq!(h.seq, syn.seq.wrapping_add(1));
            assert_eq!(h.ack, syn_ack.seq.wrapping_add(1));
            assert!(matches!(
                self.server.on_segment(&SERVER, &wire(&h, 100), self.now),
                Verdict::Deliver { .. }
            ));
            let sf = self.server.get(&client_addr()).unwrap();
            assert_eq!(sf.snd_nxt, syn_ack.seq.wrapping_add(1));
            assert_eq!(sf.rcv_nxt, h.seq.wrapping_add(102));
        }

        fn reset(&mut self, offset: u32) -> Verdict {
            let seq = self.client.get(&server_addr()).unwrap().rcv_nxt;
            let seg = Segment {
                peer: server_addr(),
                local_ip: client_addr().ip(),
                seq: seq.wrapping_add(offset),
                ack: 0,
                flags: RST,
                len: 0,
                framed: false,
            };
            self.client.on_segment(&CLIENT, &seg, self.now)
        }

        fn client_up(&mut self) -> bool {
            self.client.get(&server_addr()).unwrap().established
        }
    }

    #[test]
    fn handshake_carries_queued_packets_and_syn_keeps_no_state() {
        let mut p = Pair::connected();
        assert!(p.client_up());
        // SYNs alone never create entries, and a repeated one gets the same answer.
        let before = p.server.young.len();
        let mut syn = wire(
            &Flow::client(client_addr().ip(), p.now).syn(&CLIENT, server_addr(), p.now),
            0,
        );
        syn.peer = "10.0.0.9:5".parse().unwrap();
        let isns: Vec<u32> = (0..3)
            .map(|_| match p.server.on_segment(&SERVER, &syn, p.now) {
                Verdict::SynAck(h) => h.seq,
                v => panic!("{v:?}"),
            })
            .collect();
        assert!(isns.iter().all(|&i| i == isns[0]));
        assert_eq!(p.server.young.len(), before);
    }

    #[test]
    fn reset_counts_only_at_the_exact_sequence_number() {
        let mut p = Pair::connected();
        // Outside the window: before it, and past its end.
        for off in [u32::MAX, WINDOW, 1 << 31] {
            assert!(matches!(p.reset(off), Verdict::Drop));
            assert!(p.client_up());
        }
        // Inside: challenged, at a limited rate.
        assert!(matches!(p.reset(1), Verdict::BareAck));
        assert!(matches!(p.reset(WINDOW - 1), Verdict::Drop));
        p.now += CHALLENGE_INTERVAL;
        assert!(matches!(p.reset(WINDOW - 1), Verdict::BareAck));
        assert!(p.client_up());
        // Exact: the flow ends, and the next packet opens a new one the server accepts.
        assert!(matches!(p.reset(0), Verdict::Drop));
        assert!(!p.client_up());
        p.handshake();
        assert!(p.client_up());
    }

    #[test]
    fn server_reset_removes_the_flow_and_data_picks_it_up_again() {
        let mut p = Pair::connected();
        let sf = p.server.get(&client_addr()).unwrap();
        let (rcv, snd) = (sf.rcv_nxt, sf.snd_nxt);
        let mut seg = wire(
            &p.client
                .get(&server_addr())
                .unwrap()
                .data(&CLIENT, server_addr(), 10, true, p.now),
            10,
        );
        let data = seg;
        seg.flags = RST;
        seg.seq = rcv;
        seg.len = 0;
        assert!(matches!(
            p.server.on_segment(&SERVER, &seg, p.now),
            Verdict::Drop
        ));
        assert!(p.server.get(&client_addr()).is_none());
        p.server.on_segment(&SERVER, &data, p.now);
        assert_eq!(p.server.get(&client_addr()).unwrap().snd_nxt, snd);
    }

    #[test]
    fn refused_syn_needs_a_matching_ack() {
        let now = Instant::now();
        let mut peers = Peers::new(now);
        let flow = peers.insert_trusted(server_addr(), Flow::client(client_addr().ip(), now));
        flow.send(&CLIENT, server_addr(), b"x", now);
        let isn = flow.isn;
        let mut rst = Segment {
            peer: server_addr(),
            local_ip: client_addr().ip(),
            seq: 0,
            ack: isn,
            flags: RST | ACK,
            len: 0,
            framed: false,
        };
        peers.on_segment(&CLIENT, &rst, now);
        assert_eq!(peers.get(&server_addr()).unwrap().isn, isn);
        rst.ack = isn.wrapping_add(1);
        peers.on_segment(&CLIENT, &rst, now);
        let flow = peers.get(&server_addr()).unwrap();
        assert_ne!(flow.isn, isn);
        assert_eq!(flow.pending.len(), 1, "queued packets survive");
    }

    #[test]
    fn syn_ack_must_acknowledge_our_syn() {
        let now = Instant::now();
        let mut peers = Peers::new(now);
        let flow = peers.insert_trusted(server_addr(), Flow::client(client_addr().ip(), now));
        flow.send(&CLIENT, server_addr(), b"x", now);
        let seg = Segment {
            peer: server_addr(),
            local_ip: client_addr().ip(),
            seq: 5,
            ack: flow.isn,
            flags: SYN | ACK,
            len: 0,
            framed: false,
        };
        assert!(matches!(
            peers.on_segment(&CLIENT, &seg, now),
            Verdict::Drop
        ));
        assert!(!peers.get(&server_addr()).unwrap().established);
    }

    #[test]
    fn forged_syn_does_not_disturb_a_flow_but_a_real_reconnect_takes_over() {
        let mut p = Pair::connected();
        let sf = p.server.get(&client_addr()).unwrap();
        let (snd, rcv) = (sf.snd_nxt, sf.rcv_nxt);
        // A SYN alone, forged or not, changes nothing.
        let mut other = Flow::client(client_addr().ip(), p.now);
        let syn = other.syn(&CLIENT, server_addr(), p.now);
        let Verdict::SynAck(syn_ack) = p.server.on_segment(&SERVER, &wire(&syn, 0), p.now) else {
            panic!();
        };
        // The old flow goes on.
        let h = p
            .client
            .get(&server_addr())
            .unwrap()
            .data(&CLIENT, server_addr(), 10, true, p.now);
        p.server.on_segment(&SERVER, &wire(&h, 10), p.now);
        let sf = p.server.get(&client_addr()).unwrap();
        assert_eq!((sf.snd_nxt, sf.rcv_nxt), (snd, rcv.wrapping_add(12)));
        // The new handshake completes, even with its first data segment lost.
        other.established = true;
        other.rcv_nxt = syn_ack.seq.wrapping_add(1);
        other.data(&CLIENT, server_addr(), 500, true, p.now);
        let h = other.data(&CLIENT, server_addr(), 10, true, p.now);
        p.server.on_segment(&SERVER, &wire(&h, 10), p.now);
        let sf = p.server.get(&client_addr()).unwrap();
        assert_eq!(sf.snd_nxt, syn_ack.seq.wrapping_add(1));
        assert_eq!(sf.rcv_nxt, h.seq.wrapping_add(12));
    }

    #[test]
    fn acks_advance_monotonically_across_wraparound_and_ignore_wild_jumps() {
        let mut p = Pair::connected();
        let peer = client_addr();
        let sf = p.server.get(&peer).unwrap();
        sf.rcv_nxt = u32::MAX - 5;
        let snd = sf.snd_nxt;
        let mut seg = Segment {
            peer,
            local_ip: server_addr().ip(),
            seq: u32::MAX - 5,
            ack: snd,
            flags: PSH | ACK,
            len: 20,
            framed: true,
        };
        p.server.on_segment(&SERVER, &seg, p.now);
        assert_eq!(p.server.get(&peer).unwrap().rcv_nxt, 14);
        // Reordered older segment.
        seg.seq = u32::MAX - 100;
        p.server.on_segment(&SERVER, &seg, p.now);
        assert_eq!(p.server.get(&peer).unwrap().rcv_nxt, 14);
        // A jump beyond the window needs a plausible ack.
        seg.seq = 14 + WINDOW + 1000;
        seg.ack = snd.wrapping_sub(WINDOW + 1);
        p.server.on_segment(&SERVER, &seg, p.now);
        assert_eq!(p.server.get(&peer).unwrap().rcv_nxt, 14);
        seg.ack = snd;
        p.server.on_segment(&SERVER, &seg, p.now);
        assert_eq!(p.server.get(&peer).unwrap().rcv_nxt, seg.end());
    }

    #[test]
    fn bare_ack_is_due_after_32_kib_one_way() {
        let mut p = Pair::connected();
        let mut acks = 0;
        for _ in 0..100 {
            let h = p.client.get(&server_addr()).unwrap().data(
                &CLIENT,
                server_addr(),
                1398,
                true,
                p.now,
            );
            if let Verdict::Deliver { ack: true } =
                p.server.on_segment(&SERVER, &wire(&h, 1398), p.now)
            {
                acks += 1;
                p.server
                    .get(&client_addr())
                    .unwrap()
                    .bare_ack(&SERVER, client_addr());
            }
        }
        assert_eq!(acks, 100 * 1400 / BARE_ACK_BYTES);
    }

    #[test]
    fn syn_is_repeated_by_sends_and_by_the_timer() {
        let t0 = Instant::now();
        let mut peers = Peers::new(t0);
        let ms = Duration::from_millis;
        assert_eq!(peers.syn_deadline(), None);
        let flow = peers.insert_trusted(server_addr(), Flow::client(client_addr().ip(), t0));
        let mut send = |at| flow.send(&CLIENT, server_addr(), b"hello", t0 + at);
        let Outgoing::Syn(first) = send(ms(0)) else {
            panic!()
        };
        assert!(matches!(send(ms(50)), Outgoing::Queued));
        let Outgoing::Syn(second) = send(ms(120)) else {
            panic!()
        };
        assert_eq!(first.seq, second.seq);
        // No more sends: the timer takes over, backs off and gives up.
        let mut at = t0 + ms(120);
        let mut gaps = Vec::new();
        while let Some(due) = peers.syn_deadline() {
            assert!(peers.due_syns(&CLIENT, due - ms(1)).is_empty());
            let syns = peers.due_syns(&CLIENT, due);
            assert_eq!((syns.len(), syns[0].seq), (1, first.seq));
            gaps.push((due - at).as_millis());
            at = due;
        }
        assert_eq!(gaps, [250, 500, 1000, 2000, 4000]);
        let flow = peers.get(&server_addr()).unwrap();
        for _ in 0..100 {
            flow.send(&CLIENT, server_addr(), b"x", at);
        }
        assert_eq!(flow.pending.len(), MAX_PENDING);
    }

    #[test]
    fn floods_are_bounded_and_never_evict_authenticated_peers() {
        let mut p = Pair::connected();
        p.server.trust(&client_addr());
        for i in 0..20_000u32 {
            let seg = Segment {
                peer: SocketAddr::new(IpAddr::from((0x0b00_0000 + i).to_be_bytes()), 1),
                local_ip: server_addr().ip(),
                seq: i,
                ack: i,
                flags: PSH | ACK,
                len: 12,
                framed: true,
            };
            p.server.on_segment(&SERVER, &seg, p.now);
        }
        assert!(p.server.young.len() + p.server.old.len() <= 2 * MAX_UNTRUSTED_GENERATION);
        assert!(p.server.get(&client_addr()).is_some());
        // The authenticated table itself is bounded too.
        for i in 0..2_000u32 {
            let peer = SocketAddr::new(IpAddr::from((0x0c00_0000 + i).to_be_bytes()), 1);
            p.server
                .insert_trusted(peer, Flow::client(server_addr().ip(), p.now));
        }
        assert_eq!(p.server.trusted.len(), MAX_TRUSTED);
        // Garbage without a frame never creates state.
        let len = p.server.young.len();
        p.server.on_segment(
            &SERVER,
            &Segment {
                peer: "10.9.9.9:9".parse().unwrap(),
                local_ip: server_addr().ip(),
                seq: 0,
                ack: 0,
                flags: ACK,
                len: 50,
                framed: false,
            },
            p.now,
        );
        assert_eq!(p.server.young.len(), len);
    }

    #[test]
    fn idle_peers_expire() {
        let mut p = Pair::connected();
        assert!(p.server.young.contains_key(&client_addr()));
        p.server.expire(p.now + GENERATION_AGE);
        assert!(p.server.old.contains_key(&client_addr()));
        p.server.expire(p.now + GENERATION_AGE * 2);
        assert!(p.server.get(&client_addr()).is_none());

        let mut p = Pair::connected();
        p.server.trust(&client_addr());
        p.server.expire(p.now + GENERATION_AGE);
        assert!(p.server.get(&client_addr()).is_some());
        p.server.expire(p.now + TRUSTED_IDLE);
        assert!(p.server.get(&client_addr()).is_none());
    }
}
