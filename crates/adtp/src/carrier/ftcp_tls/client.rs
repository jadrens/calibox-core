//! Client-side `adtp-ftcp-tls` Fake-TCP carrier over any [`Device`].
//!
//! - Completes a real 3-way TCP handshake (`SYN` -> `SYN-ACK` -> `ACK`) with the server's
//!   kernel `TcpListener`, clamping outgoing record sizes to `min(local_mtu, peer_mss) - 5`
//!   so `1 ADTP packet == 1 TLS record <= 1 TCP segment` (`Req 9`).
//! - Transmits the Chrome 155 `ClientHello` (with GREASE ECH auth + real `X25519MLKEM768` share)
//!   and optional 0-RTT `EarlyData` TLS records over [`TxHandshakeStream`]: every retransmission
//!   reuses the exact original TCP sequence number and identical ciphertext bytes, never encrypting
//!   two different plaintexts under the same nonce (`Req 3`).
//! - With `tfo` and a cookie of the server's kernel, the `SYN` carries the `ClientHello`, and
//!   `EarlyData` if there is room.
//! - Reassembles out-of-order/segmented server handshake flights via [`RxByteAssembler`], sends
//!   `ChangeCipherSpec + ClientFinished`, publishes the 64-byte hybrid PQ secret for
//!   `SessionKeys::derive_with_hybrid`, and switches to single-layer [`Veil`] header-masked
//!   `0x17` records. Steady-state TCP sequence holes stay, unless both ends [`Refill`] them.
//! - Emits an authenticated 24-byte `close_notify` alert record + `FIN|ACK` on close.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::Notify;

use super::handshake::{ClientHandshake, RxByteAssembler, TxHandshakeStream};
use super::refill::Refill;
use super::veil::{DecodedApp, PoppedRecord, RecordDeframer, TLS_RECORD_HDR_LEN, Veil};
use crate::carrier::ftcp::device::{Device, Inbound, Link, Outbound};
use crate::carrier::ftcp::fastopen::{Outcome, PATHS, Tfo};
use crate::carrier::ftcp::segment::{ACK, FIN, Header, PSH, RST, SYN};
use crate::carrier::ftcp::{canonical, dial};
use crate::carrier::{CarrierFuture, PacketCarrier};
use crate::config::CarrierOptions;
use crate::engine_now_ms_fallback;
use crate::error::{AdtpError, Result};
use crate::wire::{PacketHeader, PacketType};

const DEFAULT_TCP_WINDOW: u16 = u16::MAX;
const MIN_TCP_MSS: usize = 536;
const INITIAL_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_millis(1_600);
const MAX_SYN_RETRIES: u32 = 8;
const MAX_EARLY_STREAM_BYTES: u32 = 48 * 1024;
/// What a `ClientHello` without ML-KEM and with the largest ECH takes, besides the server name.
const HELLO_LEN: usize = 640;
const CLOSING_DRAIN_WAIT: Duration = Duration::from_millis(250);

enum FlowPhase {
    Idle,
    SynSent {
        first_adtp_pkt: Vec<u8>,
        hs: Box<ClientHandshake>,
        tx_stream: TxHandshakeStream,
        syn_mss: u16,
        /// Of the first SYN, with the data that it carried.
        tfo: Tfo,
        syn_len: u32,
        /// A SYN without the option went out.
        plain: bool,
        last_tx_at: Instant,
        rto: Duration,
        retries: u32,
    },
    Handshaking {
        first_adtp_pkt: Vec<u8>,
        hs: Box<ClientHandshake>,
        tx_stream: TxHandshakeStream,
        rx_asm: RxByteAssembler,
        last_tx_at: Instant,
        rto: Duration,
        dup_acks: u8,
    },
    Established {
        handshake_end_rcv_nxt: u32,
        flight3_seq: u32,
        flight3_bytes: Bytes,
        last_rx_end: u32,
        deframer: RecordDeframer,
        local_closed: bool,
        peer_closed: bool,
    },
    Closed,
}

#[derive(Clone, Copy)]
struct HeaderGen {
    local_port: u16,
    ip_id: u16,
    flow_label: u32,
    window: u16,
}

impl HeaderGen {
    fn next(
        &mut self,
        local_ip: IpAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        mss: u16,
    ) -> Header {
        self.ip_id = self.ip_id.wrapping_add(1);
        // Subtle window jitter across steady-state ACKs/records (`64512..=65535`).
        if flags & SYN == 0 {
            self.window = 64_512 + (self.ip_id & 0x03ff);
        }
        Header {
            src: SocketAddr::new(local_ip, self.local_port),
            dst,
            seq,
            ack,
            flags,
            ip_id: self.ip_id,
            flow_label: self.flow_label,
            mss,
            tfo: Default::default(),
            sack: Default::default(),
        }
    }
}

struct ClientFlow {
    local_ip: Option<IpAddr>,
    hdr: HeaderGen,
    isn: u32,
    snd_una: u32,
    snd_nxt: u32,
    irs: u32,
    rcv_nxt: u32,
    phase: FlowPhase,
    ready_rx: VecDeque<(Bytes, SocketAddr)>,
    /// Only while established, if both ends want it.
    refill: Option<Refill>,
}

impl ClientFlow {
    fn new(local_port: u16) -> Self {
        let mut rnd = [0u8; 10];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let isn = u32::from_ne_bytes([rnd[0], rnd[1], rnd[2], rnd[3]]);
        let ip_id = u16::from_ne_bytes([rnd[4], rnd[5]]);
        let flow_label = u32::from_ne_bytes([rnd[6], rnd[7], rnd[8], rnd[9]]) & 0xf_ffff;
        Self {
            local_ip: None,
            hdr: HeaderGen {
                local_port,
                ip_id,
                flow_label,
                window: DEFAULT_TCP_WINDOW,
            },
            isn,
            snd_una: isn,
            snd_nxt: isn,
            irs: 0,
            rcv_nxt: 0,
            phase: FlowPhase::Idle,
            ready_rx: VecDeque::with_capacity(32),
            refill: None,
        }
    }

    /// Give segments that are about to leave the acknowledgment of [`Refill`].
    fn acknowledge(&mut self, segments: &mut [(Header, u16, Vec<u8>)]) {
        if let Some(refill) = &mut self.refill {
            for (header, _, payload) in segments {
                (header.ack, header.sack) = refill.acknowledge(payload.len());
            }
        }
    }

    /// Remember records in case they get lost. Wakes whoever waits for the timers if there were
    /// none.
    fn sent(&mut self, segments: Vec<(Header, u16, Vec<u8>)>, timers: &Notify) {
        if let Some(refill) = &mut self.refill {
            let now = Instant::now();
            let idle = refill.deadline().is_none();
            for (header, _, payload) in segments {
                refill.sent(header.seq, payload.into(), now);
            }
            if idle {
                timers.notify_one();
            }
        }
    }
}

/// Client-side `adtp-ftcp-tls` `PacketCarrier`.
pub(crate) struct FtcpTlsClientCarrier {
    inner: Arc<Link>,
    server: SocketAddr,
    psk: [u8; 32],
    sni: String,
    zero_rtt: bool,
    fill_holes: bool,
    fast_open: bool,
    veil: Veil,
    peer_mss_cap: AtomicUsize,
    mtu_gen: AtomicU64,
    close_drain_started: AtomicBool,
    hybrid_secret: Mutex<Option<[u8; 64]>>,
    flow: Mutex<ClientFlow>,
    /// The timers of the flow changed while nobody was receiving.
    timers: Notify,
    rx_gate: tokio::sync::Mutex<()>,
}

impl FtcpTlsClientCarrier {
    pub(crate) fn new(
        device: Arc<dyn Device>,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        let server = canonical(peer_hint.ok_or_else(|| {
            AdtpError::InvalidConfig("adtp-ftcp-tls client requires server address".into())
        })?);
        let psk = *opts
            .psks
            .first()
            .ok_or_else(|| AdtpError::InvalidConfig("adtp-ftcp-tls requires a psk".into()))?;
        let sni = opts
            .sni
            .clone()
            .ok_or_else(|| AdtpError::InvalidConfig("adtp-ftcp-tls client requires sni".into()))?;
        let local_port = device.local_addr().port();
        Ok(Self {
            inner: Arc::new(Link::new(device)),
            server,
            psk,
            sni,
            zero_rtt: opts.zero_rtt,
            fill_holes: opts.fill_holes,
            fast_open: opts.tfo,
            veil: Veil::new(&psk, false),
            peer_mss_cap: AtomicUsize::new(usize::MAX),
            mtu_gen: AtomicU64::new(0),
            close_drain_started: AtomicBool::new(false),
            hybrid_secret: Mutex::new(None),
            flow: Mutex::new(ClientFlow::new(local_port)),
            timers: Notify::new(),
            rx_gate: tokio::sync::Mutex::new(()),
        })
    }

    fn effective_tcp_mss(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.inner
            .max_payload(link_mtu, is_ipv6)
            .min(self.peer_mss_cap.load(Ordering::Relaxed))
            .max(MIN_TCP_MSS)
    }

    fn ensure_local_ip(&self, flow: &mut ClientFlow) -> io::Result<IpAddr> {
        if let Some(ip) = flow.local_ip {
            return Ok(ip);
        }
        let ip = self.inner.source_to(self.server)?;
        flow.local_ip = Some(ip);
        Ok(ip)
    }

    fn prepare_send_batch(
        &self,
        dst: SocketAddr,
        packets: &[&[u8]],
    ) -> io::Result<Vec<(Header, u16, Vec<u8>)>> {
        let dst = canonical(dst);
        if dst != self.server {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Fake-TCP TLS client carrier serves one configured server only",
            ));
        }
        if packets.iter().any(|p| p.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty ADTP inner packet",
            ));
        }

        let mut flow_guard = self.flow.lock().unwrap();
        let flow = &mut *flow_guard;
        let local_ip = self.ensure_local_ip(flow)?;
        let now = Instant::now();
        let mut out = Vec::new();

        match &mut flow.phase {
            FlowPhase::Idle => {
                let first = packets[0];
                let advertised_mss =
                    self.inner
                        .max_payload(1500, dst.is_ipv6())
                        .clamp(MIN_TCP_MSS, usize::from(u16::MAX)) as u16;
                let tfo = if self.fast_open {
                    PATHS.offer(dst, now).0
                } else {
                    Tfo::None
                };
                let syn_room = (self.fast_open)
                    .then(|| dial::room(dst, advertised_mss, now))
                    .flatten();
                let hs = ClientHandshake::new(
                    &self.psk,
                    &self.sni,
                    first,
                    self.fill_holes,
                    syn_room.is_none(),
                    engine_now_ms_fallback(),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                let mss = syn_room.map_or(advertised_mss, |room| room as u16);
                let early: Vec<Vec<u8>> = (packets[1..].iter())
                    .filter(|_| self.zero_rtt)
                    .scan(hs.client_hello_record().len(), |sent, extra| {
                        let room = *sent < MAX_EARLY_STREAM_BYTES as usize;
                        let rec = room.then(|| self.veil.encode_record(extra).ok())?;
                        *sent += rec.as_ref().map_or(0, Vec::len);
                        Some(rec)
                    })
                    .flatten()
                    .collect();
                // Every append begins a new segment, and the SYN has only the first one.
                let tx_stream = if syn_room.is_some() {
                    let all = [hs.client_hello_record(), &early.concat()].concat();
                    TxHandshakeStream::new(&all, mss)
                } else {
                    let mut stream = TxHandshakeStream::new(hs.client_hello_record(), mss);
                    early.iter().for_each(|rec| stream.append(rec));
                    stream
                };
                let isn = flow.isn;
                flow.snd_una = isn;
                flow.snd_nxt = isn.wrapping_add(1);
                let mut syn_hdr = flow.hdr.next(local_ip, dst, isn, 0, SYN, advertised_mss);
                syn_hdr.tfo = tfo;
                let in_syn = match (syn_room, tx_stream.unacked_segments(0).first()) {
                    (Some(_), Some((_, bytes))) => bytes.to_vec(),
                    _ => Vec::new(),
                };
                let syn_len = in_syn.len() as u32;
                out.push((syn_hdr, DEFAULT_TCP_WINDOW, in_syn));
                flow.phase = FlowPhase::SynSent {
                    first_adtp_pkt: first.to_vec(),
                    hs: Box::new(hs),
                    tx_stream,
                    syn_mss: advertised_mss,
                    tfo,
                    syn_len,
                    plain: tfo == Tfo::None,
                    last_tx_at: now,
                    rto: INITIAL_RTO,
                    retries: 0,
                };
            }
            FlowPhase::SynSent {
                first_adtp_pkt,
                tx_stream,
                syn_mss,
                plain,
                last_tx_at,
                ..
            } => {
                let mut resend_syn = false;
                for pkt in packets {
                    if *pkt == first_adtp_pkt.as_slice() {
                        if now.saturating_duration_since(*last_tx_at) >= Duration::from_millis(80) {
                            resend_syn = true;
                        }
                    } else if self.zero_rtt
                        && is_early_data_pkt(pkt)
                        && tx_stream.total_len() < MAX_EARLY_STREAM_BYTES
                        && let Ok(rec) = self.veil.encode_record(pkt)
                    {
                        tx_stream.append(&rec);
                    }
                }
                if resend_syn {
                    *last_tx_at = now;
                    // Whatever swallowed the first SYN, a plain one has the best chance.
                    *plain = true;
                    let mss = *syn_mss;
                    let isn = flow.isn;
                    let syn_hdr = flow.hdr.next(local_ip, dst, isn, 0, SYN, mss);
                    out.push((syn_hdr, DEFAULT_TCP_WINDOW, Vec::new()));
                }
            }
            FlowPhase::Handshaking {
                first_adtp_pkt,
                tx_stream,
                last_tx_at,
                ..
            } => {
                let base_seq = flow.isn.wrapping_add(1);
                let ack = flow.rcv_nxt;
                let mut retry_unacked = false;
                let prev_len = tx_stream.total_len();
                for pkt in packets {
                    if *pkt == first_adtp_pkt.as_slice() {
                        retry_unacked = true;
                    } else if self.zero_rtt
                        && is_early_data_pkt(pkt)
                        && tx_stream.total_len() < MAX_EARLY_STREAM_BYTES
                        && let Ok(rec) = self.veil.encode_record(pkt)
                    {
                        tx_stream.append(&rec);
                    }
                }
                let new_total = tx_stream.total_len();
                flow.snd_nxt = base_seq.wrapping_add(new_total);
                let segs = if retry_unacked {
                    *last_tx_at = now;
                    let acked_off = flow.snd_una.wrapping_sub(base_seq);
                    tx_stream.unacked_segments(acked_off)
                } else if new_total > prev_len {
                    tx_stream.unacked_segments(prev_len)
                } else {
                    Vec::new()
                };
                let count = segs.len();
                for (i, (off, bytes)) in segs.into_iter().enumerate() {
                    let flags = if i + 1 == count { ACK | PSH } else { ACK };
                    let h = flow
                        .hdr
                        .next(local_ip, dst, base_seq.wrapping_add(off), ack, flags, 0);
                    out.push((h, flow.hdr.window, bytes.to_vec()));
                }
            }
            FlowPhase::Established { local_closed, .. } => {
                if *local_closed {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                let count = packets.len();
                let mut pending_vecs = Vec::with_capacity(count);
                for pkt in packets {
                    let rec = self
                        .veil
                        .encode_record(pkt)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                    pending_vecs.push(rec);
                }
                let ack = flow.rcv_nxt;
                for (i, rec) in pending_vecs.into_iter().enumerate() {
                    let seq = flow.snd_nxt;
                    flow.snd_nxt = seq.wrapping_add(rec.len() as u32);
                    let flags = if i + 1 == count { ACK | PSH } else { ACK };
                    let h = flow.hdr.next(local_ip, dst, seq, ack, flags, 0);
                    out.push((h, flow.hdr.window, rec));
                }
                flow.acknowledge(&mut out);
                if flow.refill.is_some() {
                    flow.sent(out.clone(), &self.timers);
                }
            }
            FlowPhase::Closed => {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
        }
        Ok(out)
    }

    fn next_timer_deadline(&self) -> Option<Instant> {
        let flow = self.flow.lock().unwrap();
        match &flow.phase {
            FlowPhase::SynSent {
                last_tx_at, rto, ..
            }
            | FlowPhase::Handshaking {
                last_tx_at, rto, ..
            } => Some(*last_tx_at + *rto),
            _ => flow.refill.as_ref().and_then(Refill::deadline),
        }
    }

    fn on_timer_expired(&self) -> io::Result<Vec<(Header, u16, Vec<u8>)>> {
        let mut flow_guard = self.flow.lock().unwrap();
        let flow = &mut *flow_guard;
        let Some(local_ip) = flow.local_ip else {
            return Ok(Vec::new());
        };
        let now = Instant::now();
        let dst = self.server;
        let mut out = Vec::new();
        match &mut flow.phase {
            FlowPhase::SynSent {
                syn_mss,
                plain,
                last_tx_at,
                rto,
                retries,
                ..
            } => {
                if now < *last_tx_at + *rto {
                    return Ok(out);
                }
                if *retries >= MAX_SYN_RETRIES {
                    flow.phase = FlowPhase::Closed;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Fake-TCP TLS SYN handshake timed out",
                    ));
                }
                *retries += 1;
                *plain = true;
                *rto = (*rto * 2).min(MAX_RTO);
                *last_tx_at = now;
                let mss = *syn_mss;
                let isn = flow.isn;
                let h = flow.hdr.next(local_ip, dst, isn, 0, SYN, mss);
                out.push((h, DEFAULT_TCP_WINDOW, Vec::new()));
            }
            FlowPhase::Handshaking {
                tx_stream,
                last_tx_at,
                rto,
                ..
            } => {
                if now < *last_tx_at + *rto {
                    return Ok(out);
                }
                *rto = (*rto * 2).min(MAX_RTO);
                *last_tx_at = now;
                let base_seq = flow.isn.wrapping_add(1);
                let acked_off = flow.snd_una.wrapping_sub(base_seq);
                let segs = tx_stream.unacked_segments(acked_off);
                let ack = flow.rcv_nxt;
                let count = segs.len();
                for (i, (off, bytes)) in segs.into_iter().enumerate() {
                    let flags = if i + 1 == count { ACK | PSH } else { ACK };
                    let h = flow
                        .hdr
                        .next(local_ip, dst, base_seq.wrapping_add(off), ack, flags, 0);
                    out.push((h, flow.hdr.window, bytes.to_vec()));
                }
            }
            _ => {
                let Some(refill) = &mut flow.refill else {
                    return Ok(out);
                };
                for (seq, bytes) in refill.due(now) {
                    let h = flow.hdr.next(local_ip, dst, seq, 0, ACK | PSH, 0);
                    out.push((h, flow.hdr.window, bytes.to_vec()));
                }
                if out.is_empty() && refill.ack_due(now) {
                    let h = flow.hdr.next(local_ip, dst, flow.snd_nxt, 0, ACK, 0);
                    out.push((h, flow.hdr.window, Vec::new()));
                }
                flow.acknowledge(&mut out);
            }
        }
        Ok(out)
    }

    fn on_incoming_segment(&self, seg: Inbound) -> io::Result<Vec<(Header, u16, Vec<u8>)>> {
        let src = canonical(seg.src);
        let Some(tcp) = seg.tcp.filter(|_| src == self.server) else {
            return Ok(Vec::new());
        };
        let mut flow_guard = self.flow.lock().unwrap();
        let flow = &mut *flow_guard;
        let local_ip = self.ensure_local_ip(flow)?;
        let now = Instant::now();
        let mut out = Vec::new();

        match &mut flow.phase {
            FlowPhase::Idle | FlowPhase::Closed => {}
            FlowPhase::SynSent { syn_len, .. } => {
                // Of the data in the SYN, the server acknowledges what it took.
                let acked = tcp.ack.wrapping_sub(flow.isn.wrapping_add(1));
                if tcp.flags & RST != 0 {
                    if acked <= *syn_len {
                        flow.phase = FlowPhase::Closed;
                        return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                    }
                    return Ok(out);
                }
                if tcp.flags & (SYN | ACK) != (SYN | ACK) || acked > *syn_len {
                    return Ok(out);
                }

                let FlowPhase::SynSent {
                    first_adtp_pkt,
                    hs,
                    mut tx_stream,
                    tfo,
                    syn_len,
                    plain,
                    ..
                } = std::mem::replace(&mut flow.phase, FlowPhase::Idle)
                else {
                    unreachable!()
                };

                flow.irs = tcp.seq;
                flow.rcv_nxt = tcp.seq.wrapping_add(1);
                flow.snd_una = tcp.ack;
                if tfo != Tfo::None {
                    let taken = syn_len != 0 && acked == syn_len;
                    if taken {
                        PATHS.learn(src, Outcome::Taken, now);
                    }
                    match tcp.tfo {
                        Tfo::Cookie(cookie) => {
                            let mss = tcp.mss.unwrap_or(MIN_TCP_MSS as u16);
                            PATHS.learn(src, Outcome::Cookie(cookie, mss), now);
                        }
                        _ if taken => {}
                        _ if plain => PATHS.learn(src, Outcome::Lost, now),
                        _ => PATHS.learn(src, Outcome::Refused, now),
                    }
                }

                if let Some(peer_mss) = tcp.mss.filter(|&m| m > 0) {
                    let clamped = usize::from(peer_mss).max(MIN_TCP_MSS);
                    let prev = self.peer_mss_cap.fetch_min(clamped, Ordering::Relaxed);
                    if clamped < prev {
                        self.mtu_gen.fetch_add(1, Ordering::Relaxed);
                    }
                    if usize::from(peer_mss) < tx_stream.mss() {
                        // Re-slice existing ciphertext bytes to smaller peer MSS without re-encrypting!
                        let existing_bytes = tx_stream.unacked_segments(0);
                        let mut combined = Vec::with_capacity(tx_stream.total_len() as usize);
                        for (_, chunk) in existing_bytes {
                            combined.extend_from_slice(&chunk);
                        }
                        tx_stream = TxHandshakeStream::new(&combined, peer_mss);
                    }
                }

                let base_seq = flow.isn.wrapping_add(1);
                let ack = flow.rcv_nxt;
                // 3WHS completion bare ACK followed immediately by segmented ClientHello (+ 0-RTT).
                let ack_hdr = flow.hdr.next(local_ip, src, tcp.ack, ack, ACK, 0);
                out.push((ack_hdr, flow.hdr.window, Vec::new()));

                let segs = tx_stream.unacked_segments(acked);
                flow.snd_nxt = base_seq.wrapping_add(tx_stream.total_len());
                let count = segs.len();
                for (i, (off, bytes)) in segs.into_iter().enumerate() {
                    let flags = if i + 1 == count { ACK | PSH } else { ACK };
                    let h = flow
                        .hdr
                        .next(local_ip, src, base_seq.wrapping_add(off), ack, flags, 0);
                    out.push((h, flow.hdr.window, bytes.to_vec()));
                }

                flow.phase = FlowPhase::Handshaking {
                    first_adtp_pkt,
                    hs,
                    tx_stream,
                    rx_asm: RxByteAssembler::new(),
                    last_tx_at: now,
                    rto: INITIAL_RTO,
                    dup_acks: 0,
                };
            }
            FlowPhase::Handshaking {
                hs,
                tx_stream,
                rx_asm,
                last_tx_at,
                dup_acks,
                ..
            } => {
                if tcp.flags & RST != 0 {
                    if seq_in_window(tcp.seq, flow.rcv_nxt, 65_536) {
                        flow.phase = FlowPhase::Closed;
                        return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                    }
                    return Ok(out);
                }
                if tcp.flags & SYN != 0 {
                    // Our ACK got lost. With everything in the SYN, no data brings it.
                    let (seq, ack) = (flow.snd_nxt, flow.rcv_nxt);
                    let h = flow.hdr.next(local_ip, src, seq, ack, ACK, 0);
                    out.push((h, flow.hdr.window, Vec::new()));
                    return Ok(out);
                }

                let base_seq = flow.isn.wrapping_add(1);
                if tcp.flags & ACK != 0 {
                    if seq_gt(tcp.ack, flow.snd_una) && seq_le(tcp.ack, flow.snd_nxt) {
                        flow.snd_una = tcp.ack;
                        *dup_acks = 0;
                    } else if tcp.ack == flow.snd_una
                        && seg.payload.is_empty()
                        && seq_lt(flow.snd_una, flow.snd_nxt)
                    {
                        *dup_acks = dup_acks.saturating_add(1);
                        if *dup_acks == 3 {
                            let acked_off = flow.snd_una.wrapping_sub(base_seq);
                            if let Some((off, bytes)) =
                                tx_stream.unacked_segments(acked_off).into_iter().next()
                            {
                                *last_tx_at = now;
                                let ack = flow.rcv_nxt;
                                let h = flow.hdr.next(
                                    local_ip,
                                    src,
                                    base_seq.wrapping_add(off),
                                    ack,
                                    ACK | PSH,
                                    0,
                                );
                                out.push((h, flow.hdr.window, bytes.to_vec()));
                            }
                        }
                    }
                }

                if !seg.payload.is_empty() {
                    let irs_plus_1 = flow.irs.wrapping_add(1);
                    let seq_off = tcp.seq.wrapping_sub(irs_plus_1);
                    let contiguous = rx_asm
                        .push(seq_off, &seg.payload)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    flow.rcv_nxt = irs_plus_1.wrapping_add(rx_asm.contiguous_offset());

                    let done_opt = if !contiguous.is_empty() {
                        hs.on_rx_bytes(&contiguous).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?
                    } else {
                        None
                    };

                    if let Some(done) = done_opt {
                        *self.hybrid_secret.lock().unwrap() = Some(done.hybrid_secret);
                        let flight3 = Veil::encode_client_finished_flight(
                            &self.psk,
                            hs.client_random(),
                            &done.server_random,
                        );
                        let flight3_bytes = Bytes::from(flight3);
                        let flight3_seq = base_seq.wrapping_add(tx_stream.total_len());
                        flow.snd_nxt = flight3_seq.wrapping_add(flight3_bytes.len() as u32);
                        if done.refill {
                            let mut refill = Refill::new(flow.snd_una, flow.rcv_nxt, now);
                            let acked = flow.snd_una.wrapping_sub(base_seq);
                            for (offset, bytes) in tx_stream.unacked_segments(acked) {
                                refill.sent(base_seq.wrapping_add(offset), bytes, now);
                            }
                            refill.sent(flight3_seq, flight3_bytes.clone(), now);
                            flow.refill = Some(refill);
                        } else if self.fill_holes {
                            tracing::warn!(
                                server = %self.server,
                                "the server does not support fill-holes, lost segments stay lost"
                            );
                        }
                        let ack = flow.rcv_nxt;
                        let fin_hdr = flow.hdr.next(local_ip, src, flight3_seq, ack, ACK | PSH, 0);
                        out.push((fin_hdr, flow.hdr.window, flight3_bytes.to_vec()));

                        if !done.reply_adtp_pkt.is_empty() {
                            flow.ready_rx
                                .push_back((Bytes::from(done.reply_adtp_pkt), src));
                        }
                        let mut trailing = hs.take_trailing_app_bodies();
                        let mut peer_closed = false;
                        for body in &mut trailing {
                            match self.veil.decode_app_body(body, None) {
                                Some(DecodedApp::Packet(pkt)) => {
                                    flow.ready_rx.push_back((Bytes::copy_from_slice(pkt), src));
                                }
                                Some(DecodedApp::CloseNotify) => peer_closed = true,
                                _ => {}
                            }
                        }
                        let hs_end = flow.rcv_nxt;
                        flow.phase = FlowPhase::Established {
                            handshake_end_rcv_nxt: hs_end,
                            flight3_seq,
                            flight3_bytes,
                            last_rx_end: hs_end,
                            deframer: hs.take_deframer(),
                            local_closed: false,
                            peer_closed,
                        };
                    } else {
                        // Promptly ACK contiguous handshake progress (or duplicate-ACK a hole so
                        // the server's kernel TCP fast-retransmits lost ServerFlight segments).
                        let snd_nxt = flow.snd_nxt;
                        let ack = flow.rcv_nxt;
                        let ack_hdr = flow.hdr.next(local_ip, src, snd_nxt, ack, ACK, 0);
                        out.push((ack_hdr, flow.hdr.window, Vec::new()));
                    }
                }
            }
            FlowPhase::Established {
                handshake_end_rcv_nxt,
                flight3_seq,
                flight3_bytes,
                last_rx_end,
                deframer,
                local_closed,
                peer_closed,
            } => {
                if tcp.flags & RST != 0 {
                    if seq_in_window(tcp.seq, flow.rcv_nxt, 1 << 20) {
                        flow.phase = FlowPhase::Closed;
                        return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                    }
                    return Ok(out);
                }
                if tcp.flags & ACK != 0 && seq_gt(tcp.ack, flow.snd_una) {
                    flow.snd_una = tcp.ack;
                }
                if let Some(refill) = flow.refill.as_mut().filter(|_| tcp.flags & ACK != 0) {
                    refill.acked(tcp.ack, tcp.sack, now);
                }

                let seg_end = tcp.seq.wrapping_add(seg.payload.len() as u32);
                // If the server kernel retransmitted part of `ServerFlight` before takeover
                // because our ACK + Flight 3 was lost, re-emit the exact Flight 3 at `flight3_seq`.
                if !seg.payload.is_empty() && seq_lt(tcp.seq, *handshake_end_rcv_nxt) {
                    let f3_seq = *flight3_seq;
                    let f3_payload = flight3_bytes.to_vec();
                    let ack = flow.rcv_nxt;
                    let h = flow.hdr.next(local_ip, src, f3_seq, ack, ACK | PSH, 0);
                    out.push((h, flow.hdr.window, f3_payload));
                    // Answers of the server may share a segment with the end of the flight.
                    if seq_le(seg_end, *handshake_end_rcv_nxt) {
                        flow.acknowledge(&mut out);
                        return Ok(out);
                    }
                }
                let len = seg.payload.len() + usize::from(tcp.flags & FIN != 0);
                let wanted =
                    (flow.refill.as_mut()).is_none_or(|refill| refill.received(tcp.seq, len, now));

                let mut need_bare_ack = false;
                if !seg.payload.is_empty() && wanted {
                    let mut slice = &seg.payload[..];
                    if seq_lt(tcp.seq, *handshake_end_rcv_nxt) {
                        let trim = handshake_end_rcv_nxt.wrapping_sub(tcp.seq) as usize;
                        slice = &slice[trim.min(slice.len())..];
                    }
                    let eff_seq = seg_end.wrapping_sub(slice.len() as u32);
                    // No steady-state TCP hole backfill: if a prior segment was lost, clear any
                    // partial leftover bytes so the new segment's TLS record header resyncs cleanly.
                    if eff_seq != *last_rx_end {
                        deframer.clear();
                    }
                    *last_rx_end = seg_end;
                    if seq_gt(seg_end, flow.rcv_nxt) {
                        flow.rcv_nxt = seg_end;
                    }

                    for chunk in slice.chunks(16 * 1024) {
                        if deframer.push(chunk).is_err() {
                            deframer.clear();
                            break;
                        }
                        loop {
                            match deframer.pop_record() {
                                PoppedRecord::NeedMore => break,
                                PoppedRecord::Invalid => {
                                    deframer.clear();
                                    break;
                                }
                                PoppedRecord::Record { mut body, .. } => {
                                    match self.veil.decode_app_body(&mut body, None) {
                                        Some(DecodedApp::Packet(pkt)) => {
                                            let pkt_bytes = Bytes::copy_from_slice(pkt);
                                            flow.ready_rx.push_back((pkt_bytes, src));
                                        }
                                        Some(DecodedApp::CloseNotify) => {
                                            *peer_closed = true;
                                            need_bare_ack = true;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }

                if tcp.flags & FIN != 0 {
                    let fin_end = seg_end.wrapping_add(1);
                    if seq_gt(fin_end, flow.rcv_nxt) {
                        flow.rcv_nxt = fin_end;
                    }
                    *peer_closed = true;
                    need_bare_ack = true;
                }

                let peer_done = *peer_closed;
                let already_closed = *local_closed;
                if peer_done && !already_closed {
                    *local_closed = true;
                    let alert = self.veil.encode_close_notify();
                    let alert_seq = flow.snd_nxt;
                    let fin_seq = alert_seq.wrapping_add(alert.len() as u32);
                    flow.snd_nxt = fin_seq.wrapping_add(1);
                    let ack = flow.rcv_nxt;
                    let h1 = flow.hdr.next(local_ip, src, alert_seq, ack, ACK | PSH, 0);
                    let h2 = flow.hdr.next(local_ip, src, fin_seq, ack, FIN | ACK, 0);
                    out.push((h1, flow.hdr.window, alert.to_vec()));
                    out.push((h2, flow.hdr.window, Vec::new()));
                } else if need_bare_ack || flow.refill.as_ref().is_some_and(Refill::ack_full) {
                    let snd = flow.snd_nxt;
                    let ack = flow.rcv_nxt;
                    let h = flow.hdr.next(local_ip, src, snd, ack, ACK, 0);
                    out.push((h, flow.hdr.window, Vec::new()));
                }
                flow.acknowledge(&mut out);
            }
        }
        Ok(out)
    }

    async fn transmit_list(&self, list: Vec<(Header, u16, Vec<u8>)>) -> io::Result<()> {
        self.inner.send(&outbound(&list)).await
    }

    fn initiate_close(&self) {
        let (segs, drain_ctx) = {
            let mut flow_guard = self.flow.lock().unwrap();
            let flow = &mut *flow_guard;
            let Some(local_ip) = flow.local_ip else {
                return;
            };
            let dst = self.server;
            let mut segs = Vec::new();
            if let FlowPhase::Established { local_closed, .. } = &mut flow.phase
                && !*local_closed
            {
                *local_closed = true;
                let alert = self.veil.encode_close_notify();
                let alert_seq = flow.snd_nxt;
                let fin_seq = alert_seq.wrapping_add(alert.len() as u32);
                flow.snd_nxt = fin_seq.wrapping_add(1);
                let ack = flow.rcv_nxt;
                let h1 = flow.hdr.next(local_ip, dst, alert_seq, ack, ACK | PSH, 0);
                let h2 = flow.hdr.next(local_ip, dst, fin_seq, ack, FIN | ACK, 0);
                segs = vec![
                    (h1, flow.hdr.window, alert.to_vec()),
                    (h2, flow.hdr.window, Vec::new()),
                ];
                flow.acknowledge(&mut segs);
            }
            let ack = match &mut flow.refill {
                Some(refill) => refill.acknowledge(0).0,
                None => flow.rcv_nxt,
            };
            let ctx = (local_ip, dst, flow.snd_nxt, ack, flow.hdr);
            (segs, ctx)
        };

        let mut sent = 0usize;
        if !segs.is_empty()
            && let Ok(n) = self.inner.try_send(&outbound(&segs))
        {
            sent = n;
        }
        let remaining: Vec<(Header, u16, Vec<u8>)> = segs.into_iter().skip(sent).collect();

        if !self.close_drain_started.swap(true, Ordering::AcqRel)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let inner = Arc::clone(&self.inner);
            let (local_ip, server, snd_nxt, mut rcv_nxt, mut hdr) = drain_ctx;
            handle.spawn(async move {
                let _ = inner.send(&outbound(&remaining)).await;
                let deadline = tokio::time::Instant::now() + CLOSING_DRAIN_WAIT;
                while tokio::time::Instant::now() < deadline {
                    let Ok(res) = tokio::time::timeout_at(deadline, inner.recv()).await else {
                        break;
                    };
                    let Ok(seg) = res else {
                        break;
                    };
                    let Some(tcp) = seg.tcp.filter(|_| canonical(seg.src) == server) else {
                        continue;
                    };
                    if tcp.flags & RST != 0 {
                        break;
                    }
                    let seg_end = tcp.seq.wrapping_add(seg.payload.len() as u32);
                    let mut need_ack = false;
                    if !seg.payload.is_empty() && seq_gt(seg_end, rcv_nxt) {
                        rcv_nxt = seg_end;
                        need_ack = true;
                    }
                    if tcp.flags & FIN != 0 {
                        let fin_end = seg_end.wrapping_add(1);
                        if seq_gt(fin_end, rcv_nxt) {
                            rcv_nxt = fin_end;
                        }
                        need_ack = true;
                    }
                    if need_ack {
                        let ack_hdr = hdr.next(local_ip, server, snd_nxt, rcv_nxt, ACK, 0);
                        let _ = inner
                            .send(&[Outbound::stream(ack_hdr, hdr.window, &[])])
                            .await;
                    }
                }
            });
        }
    }
}

impl Drop for FtcpTlsClientCarrier {
    fn drop(&mut self) {
        self.initiate_close();
    }
}

impl PacketCarrier for FtcpTlsClientCarrier {
    fn mtu_generation(&self) -> u64 {
        self.mtu_gen.load(Ordering::Relaxed)
    }

    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.effective_tcp_mss(link_mtu, is_ipv6)
            .saturating_sub(TLS_RECORD_HDR_LEN)
    }

    fn max_early_payload(&self, link_mtu: usize, dst: SocketAddr) -> Option<usize> {
        self.zero_rtt
            .then(|| self.max_inner_payload(link_mtu, dst.is_ipv6()))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.inner.local_addr())
    }

    fn handshake_secret(&self, _peer: SocketAddr) -> Option<[u8; 64]> {
        *self.hybrid_secret.lock().unwrap()
    }

    fn notify_close(&self, _peer: SocketAddr) {
        self.initiate_close();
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
        let one_by_one = || io::Error::from(io::ErrorKind::WouldBlock);
        let seg_len = usize::from(segment);
        if seg_len == 0 || data.is_empty() {
            return Ok(0);
        }
        let dst = canonical(dst);
        if dst != self.server {
            return Err(one_by_one());
        }
        let chunks: Vec<&[u8]> = data.chunks(seg_len).collect();
        let count = chunks.len();
        let mut built: Vec<(Header, u16, Vec<u8>)> = {
            let mut flow_guard = self.flow.lock().unwrap();
            let flow = &mut *flow_guard;
            if !matches!(
                flow.phase,
                FlowPhase::Established {
                    local_closed: false,
                    ..
                }
            ) {
                return Err(one_by_one());
            }
            let Ok(local_ip) = self.ensure_local_ip(flow) else {
                return Err(one_by_one());
            };
            let ack = flow.rcv_nxt;
            let mut records = Vec::with_capacity(count);
            for (i, pkt) in chunks.into_iter().enumerate() {
                let Ok(rec) = self.veil.encode_record(pkt) else {
                    return Err(one_by_one());
                };
                let seq = flow.snd_nxt;
                flow.snd_nxt = seq.wrapping_add(rec.len() as u32);
                let flags = if i + 1 == count { ACK | PSH } else { ACK };
                let h = flow.hdr.next(local_ip, dst, seq, ack, flags, 0);
                records.push((h, flow.hdr.window, rec));
            }
            flow.acknowledge(&mut records);
            records
        };
        match self.inner.try_send(&outbound(&built)) {
            Ok(sent) => {
                if sent < count {
                    let unsent: u32 = built[sent..].iter().map(|(_, _, r)| r.len() as u32).sum();
                    let mut flow = self.flow.lock().unwrap();
                    flow.snd_nxt = flow.snd_nxt.wrapping_sub(unsent);
                }
                if self.fill_holes {
                    built.truncate(sent);
                    self.flow.lock().unwrap().sent(built, &self.timers);
                }
                Ok(sent)
            }
            Err(_) => {
                let unsent: u32 = built.iter().map(|(_, _, r)| r.len() as u32).sum();
                let mut flow = self.flow.lock().unwrap();
                flow.snd_nxt = flow.snd_nxt.wrapping_sub(unsent);
                Err(one_by_one())
            }
        }
    }

    fn syn_room(&self, dst: SocketAddr) -> Option<usize> {
        if !self.fast_open || !self.zero_rtt {
            return None;
        }
        let dst = canonical(dst);
        let mss = self.inner.max_payload(1500, dst.is_ipv6());
        let mss = mss.clamp(MIN_TCP_MSS, usize::from(u16::MAX)) as u16;
        // The packet that the hello hides counts twice here, for what frames the others.
        Some(dial::room(dst, mss, Instant::now())?.saturating_sub(HELLO_LEN + self.sni.len()))
    }

    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let segs = self.prepare_send_batch(dst, packets)?;
            self.transmit_list(segs).await
        })
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let segs = self.prepare_send_batch(dst, &[packet])?;
            self.transmit_list(segs).await
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.flow.lock().unwrap().ready_rx.pop_front()
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (pkt, src) = self.recv_packet_bytes(buf).await?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(async move {
            let _guard = self.rx_gate.lock().await;
            loop {
                {
                    let mut flow = self.flow.lock().unwrap();
                    if let Some(item) = flow.ready_rx.pop_front() {
                        return Ok(item);
                    }
                    if matches!(
                        flow.phase,
                        FlowPhase::Closed
                            | FlowPhase::Established {
                                peer_closed: true,
                                ..
                            }
                    ) {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                }

                let timer = self.next_timer_deadline();
                tokio::select! {
                    biased;
                    seg_res = self.inner.recv() => {
                        let seg = seg_res?;
                        let out = self.on_incoming_segment(seg)?;
                        self.transmit_list(out).await?;
                    }
                    () = self.timers.notified() => {}
                    () = async {
                        match timer {
                            Some(dl) => tokio::time::sleep_until(dl.into()).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let out = self.on_timer_expired()?;
                        self.transmit_list(out).await?;
                    }
                }
            }
        })
    }
}

fn outbound(segments: &[(Header, u16, Vec<u8>)]) -> Vec<Outbound<'_>> {
    let segments = segments.iter();
    segments
        .map(|(h, window, payload)| Outbound::stream(*h, *window, payload))
        .collect()
}

#[inline]
fn is_early_data_pkt(pkt: &[u8]) -> bool {
    PacketHeader::decode(pkt).is_ok_and(|h| h.pkt_type == PacketType::EarlyData)
}

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
const fn seq_in_window(seq: u32, base: u32, window: u32) -> bool {
    seq.wrapping_sub(base) <= window
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::ftcp::fastopen::Tfo;
    use crate::carrier::ftcp::segment::Tcp;
    use crate::carrier::ftcp_tls::handshake::{
        EchKeyRing, PeekVerdict, TlsReplayCache, build_server_flight,
    };
    use crate::carrier::ftcp_tls::veil::TLS_CLOSE_NOTIFY_RECORD_LEN;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    struct MockDevice {
        client_addr: SocketAddr,
        tx: mpsc::UnboundedSender<(Header, u16, Vec<u8>)>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Inbound>>,
    }

    impl Device for MockDevice {
        fn local_addr(&self) -> SocketAddr {
            self.client_addr
        }
        fn mtu(&self, _v6: bool) -> u16 {
            1500
        }
        fn source_to(&self, _dst: SocketAddr) -> io::Result<IpAddr> {
            Ok(self.client_addr.ip())
        }
        fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
            for s in segments {
                assert!(!s.framed);
                let _ = self.tx.send((s.header, s.window, s.payload.to_vec()));
            }
            Ok(segments.len())
        }
        fn writable(&self, _dst: SocketAddr) -> CarrierFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()> {
            Box::pin(async move {
                let next = self.rx.lock().await.recv().await;
                queue.push_back(next.ok_or(io::ErrorKind::UnexpectedEof)?);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn client_carrier_completes_handshake_and_data_under_segment_loss_and_reordering() {
        let psk = [0x6d; 32];
        let client_addr: SocketAddr = "10.0.0.2:49152".parse().unwrap();
        let server_addr: SocketAddr = "10.0.0.1:443".parse().unwrap();

        let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let transport = Arc::new(MockDevice {
            client_addr,
            tx: c2s_tx,
            rx: tokio::sync::Mutex::new(s2c_rx),
        });

        let mut opts = CarrierOptions::default();
        opts.sni = Some("www.example.com".into());
        opts.psks = vec![psk];
        let carrier =
            Arc::new(FtcpTlsClientCarrier::new(transport, Some(server_addr), &opts).unwrap());
        // 1460 TCP payload - 5B TLS record header = 1455B inner ADTP budget (+3B deduction over 1458B).
        assert_eq!(carrier.max_inner_payload(1500, false), 1455);

        let adtp_ch = vec![0x42; 154];
        let adtp_sh = vec![0x99; 108];
        let adtp_sh_expected = adtp_sh.clone();

        let server_task = tokio::spawn(async move {
            // 1) Drop the first SYN; accept the retransmitted SYN with identical ISN!
            let (syn1, _, _) = c2s_rx.recv().await.unwrap();
            assert_eq!(syn1.flags, SYN);
            let (syn2, _, _) = c2s_rx.recv().await.unwrap();
            assert_eq!(syn2.flags, SYN);
            assert_eq!(syn1.seq, syn2.seq);

            let srv_isn = 0x5000_0000u32;
            // Advertise tighter peer MSS = 900 to verify client MSS clamping & segmentation.
            s2c_tx
                .send(Inbound {
                    src: server_addr,
                    dst_ip: client_addr.ip(),
                    tcp: Some(Tcp {
                        src_port: server_addr.port(),
                        dst_port: client_addr.port(),
                        seq: srv_isn,
                        ack: syn2.seq.wrapping_add(1),
                        flags: SYN | ACK,
                        header_len: 32,
                        mss: Some(900),
                        tfo: Tfo::None,
                        sack: Default::default(),
                    }),
                    payload: Bytes::new(),
                })
                .unwrap();

            // 2) Receive bare ACK + segmented ClientHello; drop the first ClientHello data segment
            // and verify the retransmitted segment reuses the exact seq and identical ciphertext!
            let mut ch_asm = RxByteAssembler::new();
            let base_c_seq = syn2.seq.wrapping_add(1);
            let mut dropped_first: Option<(u32, Vec<u8>)> = None;
            let ring = EchKeyRing::new(&[psk]);
            let mut replay = TlsReplayCache::new(30_000, 128, engine_now_ms_fallback());
            let mut ch_buf = Vec::new();
            let verified = loop {
                let (hdr, _, payload) = c2s_rx.recv().await.unwrap();
                if payload.is_empty() {
                    continue;
                }
                if dropped_first.is_none() && hdr.seq == base_c_seq {
                    dropped_first = Some((hdr.seq, payload));
                    continue;
                }
                if let Some((orig_seq, ref orig_bytes)) = dropped_first
                    && hdr.seq == orig_seq
                {
                    assert_eq!(
                        &payload, orig_bytes,
                        "retransmission must reuse identical bytes"
                    );
                }
                let ready = ch_asm
                    .push(hdr.seq.wrapping_sub(base_c_seq), &payload)
                    .unwrap();
                ch_buf.extend_from_slice(&ready);
                match ring.authenticate_client_hello(&ch_buf, &mut replay, engine_now_ms_fallback())
                {
                    PeekVerdict::NeedMore => continue,
                    PeekVerdict::Authenticated(v) => break v,
                    PeekVerdict::Stranger => panic!("authenticated ClientHello rejected"),
                }
            };

            // 3) Build ServerFlight with multi-record target profile [27, 1380, 92] and deliver
            // out of order in 600-byte TCP chunks!
            let flight = build_server_flight(&verified, &adtp_sh, &[27, 1380, 92]).unwrap();
            let chunks: Vec<(u32, Vec<u8>)> = flight
                .wire_bytes
                .chunks(600)
                .scan(srv_isn.wrapping_add(1), |seq, c| {
                    let cur = *seq;
                    *seq = seq.wrapping_add(c.len() as u32);
                    Some((cur, c.to_vec()))
                })
                .collect();
            for (seq, bytes) in chunks.into_iter().rev() {
                s2c_tx
                    .send(Inbound {
                        src: server_addr,
                        dst_ip: client_addr.ip(),
                        tcp: Some(Tcp {
                            src_port: server_addr.port(),
                            dst_port: client_addr.port(),
                            seq,
                            ack: base_c_seq.wrapping_add(verified.record_len as u32),
                            flags: ACK | PSH,
                            header_len: 20,
                            mss: None,
                            tfo: Tfo::None,
                            sack: Default::default(),
                        }),
                        payload: Bytes::from(bytes),
                    })
                    .unwrap();
            }

            // 4) Wait for client's CCS + ClientFinished (64B) followed by steady-state Veil record.
            let srv_veil = Veil::new(&psk, true);
            let exp_fin =
                Veil::client_finished_body(&psk, &verified.client_random, &flight.server_random);
            let mut saw_fin = false;
            let mut decoded_steady = None;
            while decoded_steady.is_none() {
                let (_, _, payload) = c2s_rx.recv().await.unwrap();
                if payload.is_empty() {
                    continue;
                }
                let mut def = RecordDeframer::new();
                def.push(&payload).unwrap();
                while let PoppedRecord::Record {
                    content_type,
                    mut body,
                    ..
                } = def.pop_record()
                {
                    if content_type == 0x17 {
                        match srv_veil.decode_app_body(&mut body, Some(&exp_fin)) {
                            Some(DecodedApp::ClientFinished) => saw_fin = true,
                            Some(DecodedApp::Packet(p)) => decoded_steady = Some(p.to_vec()),
                            _ => {}
                        }
                    }
                }
            }
            assert!(saw_fin, "client must emit CCS + ClientFinished");

            // 5) Send two steady-state server records across a simulated lost TCP segment hole!
            let mut srv_seq = srv_isn
                .wrapping_add(1)
                .wrapping_add(flight.wire_bytes.len() as u32)
                .wrapping_add(1200); // 1200B simulated lost TCP segment hole
            let srv_steady_pkt = vec![0x77; 64];
            let rec = srv_veil.encode_record(&srv_steady_pkt).unwrap();
            s2c_tx
                .send(Inbound {
                    src: server_addr,
                    dst_ip: client_addr.ip(),
                    tcp: Some(Tcp {
                        src_port: server_addr.port(),
                        dst_port: client_addr.port(),
                        seq: srv_seq,
                        ack: base_c_seq,
                        flags: ACK | PSH,
                        header_len: 20,
                        mss: None,
                        tfo: Tfo::None,
                        sack: Default::default(),
                    }),
                    payload: Bytes::from(rec.clone()),
                })
                .unwrap();
            srv_seq = srv_seq.wrapping_add(rec.len() as u32);
            let _ = srv_seq;

            // 6) Verify close emits 24B close_notify + FIN|ACK.
            let mut saw_close_alert = false;
            let mut saw_fin_flag = false;
            while !(saw_close_alert && saw_fin_flag) {
                let (hdr, _, payload) = c2s_rx.recv().await.unwrap();
                if payload.len() == TLS_CLOSE_NOTIFY_RECORD_LEN
                    && payload[..3] == [0x17, 0x03, 0x03]
                {
                    assert!(srv_veil.is_close_notify(&payload[5..]));
                    saw_close_alert = true;
                }
                if hdr.flags & FIN != 0 {
                    saw_fin_flag = true;
                }
            }

            (flight.hybrid_secret, decoded_steady.unwrap())
        });

        carrier.send_inner(server_addr, &adtp_ch).await.unwrap();
        let mut rbuf = vec![0u8; 2048];
        let (n, src) = carrier.recv_inner(&mut rbuf).await.unwrap();
        assert_eq!(src, server_addr);
        assert_eq!(&rbuf[..n], adtp_sh_expected.as_slice());
        // Peer MSS 900 clamped max_inner_payload to 900 - 5 = 895.
        assert_eq!(carrier.max_inner_payload(1500, false), 895);

        let cli_data = vec![0x31; 80];
        carrier.send_inner(server_addr, &cli_data).await.unwrap();
        let (n2, _) = carrier.recv_inner(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n2], &[0x77; 64]);

        carrier.notify_close(server_addr);
        let (srv_secret, got_cli_data) = server_task.await.unwrap();
        assert_eq!(got_cli_data, cli_data);
        assert_eq!(carrier.handshake_secret(server_addr), Some(srv_secret));
    }
}
