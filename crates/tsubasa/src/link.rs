// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Tunnel link layer binding `crypto::Session`, [`WireShaper`], per-path
//! `cc::Estimator`, sizing/drop-window evasion, PQ gating, and the tsubasa v2
//! inner frame/field wire format (`PROTOCOL.md` §5).

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use parking_lot::Mutex;

use crate::cc::{Ack, Estimator};
use crate::crypto::{CAP_PQ, DATA_OVERHEAD, MAX_PATHS, Session, parse_counter};
use crate::fec::{self, Repair, SYM_LEN_HDR};
use crate::mimic::ShortHeader;
use crate::obfs::{OVERHEAD as OBFS_OVERHEAD, Obfuscator};
use crate::ports::MAX_PORTS;
use crate::pq;
use crate::sizing::{self, ProbeSpec, Window};
use crate::stream::ReserveFn;

/// Frame type bits (low 6 bits of plaintext byte 0).
const TYPE_MASK: u8 = 0x3F;
/// Bit 6: sender asks for a report of this path (`FIELD_REPORT`).
const FLAG_WANT: u8 = 0x40;
/// Bit 7: trailing TLV fields follow the frame, ending with a `u16 BE` length.
const FLAG_FIELDS: u8 = 0x80;

/// Empty carrier frame (fields only; does not trigger a return report).
pub const FRAME_NONE: u8 = 0x00;
/// Carried outer-hop datagram frame: `type(1) | seq(4 BE) | payload`.
pub const FRAME_DATA: u8 = 0x01;
/// Keepalive frame.
pub const FRAME_KEEPALIVE: u8 = 0x03;
/// Calibration probe request: `type(1) | round(4 BE) | count(1) | count*(size u16 BE | repeat u8)`.
pub const FRAME_PROBEREQ: u8 = 0x04;
/// Calibration probe datagram: `type(1) | round(4 BE) | zero padding`.
pub const FRAME_PROBE: u8 = 0x05;
/// In-session post-quantum key-exchange frame.
pub const FRAME_KEM: u8 = pq::PQ_FRAME_TYPE;
/// Reliable stream packet frame: `len u16 BE | token u32 BE | packet[len]`.
pub const FRAME_STREAM: u8 = 0x0F;

/// Fixed header length of a `FRAME_STREAM` body: `type(1) + len(2) + token(4)`.
pub const STREAM_HDR: usize = 7;
/// Fixed header length of a `FRAME_DATA` body: `type(1) + realLen(2 BE) + seq(4 BE)`.
pub const DATA_HDR: usize = 7;
/// Fixed header length of `FRAME_PROBEREQ`: `type(1) + round(4) + count(1)`.
pub const PROBEREQ_HDR: usize = 6;
/// Fixed header length of `FRAME_PROBE`: `type(1) + round(4 BE) + size(2 BE)`.
pub const PROBE_HDR: usize = 7;

/// Field tag: path reception report (`Ack`, 37 bytes).
pub const FIELD_REPORT: u8 = 0x01;
/// Field tag: list of seen declaration `(tag u8, version u16 BE)` tuples.
pub const FIELD_SEEN: u8 = 0x02;
/// Field tag (declaration): drop window and largest UDP payload (`ver u16 | low u16 | high u16 | largest u16`).
pub const FIELD_SIZES: u8 = 0x11;
/// Field tag (declaration): server port list (`ver u16 | n * port u16`).
pub const FIELD_PORTS: u8 = 0x13;
/// Field tag (declaration): report interval requested by the sender (`ver u16 BE | interval_us u32 BE`).
pub const FIELD_REPORTS_WANTED: u8 = 0x17;

/// Fixed length of a `FIELD_REPORT` value (bytes).
pub const ACK_LEN: usize = 37;
/// Wire bytes needed for one `FIELD_REPORT` TLV: `tag(1) + len(1) + ACK_LEN(37)`.
const REPORT_TLV_LEN: usize = 2 + ACK_LEN;
/// Wire bytes needed for one `FIELD_REPORTS_WANTED` declaration TLV: `tag(1) + len(1) + ver(2) + interval(4)`.
const REPORTS_WANTED_TLV_LEN: usize = 2 + 6;
/// Wire bytes needed for one `FIELD_SIZES` declaration TLV: `tag(1) + len(1) + ver(2) + lo(2) + hi(2) + largest(2)`.
const SIZES_TLV_LEN: usize = 2 + 8;
/// Wire bytes needed for one `FIELD_SEEN` TLV containing a single `(tag, ver)` pair.
const SEEN_ONE_TLV_LEN: usize = 2 + 3;
/// Total field budget reserved from `max_stream_payload()` so a report,
/// declaration, and seen TLV always fit behind a full stream packet without fragmenting.
const FIELDS_RESERVE: usize = REPORT_TLV_LEN + REPORTS_WANTED_TLV_LEN + SEEN_ONE_TLV_LEN + 2;

/// Default maximum outer UDP payload budget (fits comfortably inside PPPoE/IPv6/tunnel MTUs).
pub const DEFAULT_MAX_UDP_PAYLOAD: usize = 1320;
/// IPv4 (20) + UDP (8) header bytes used for wire-rate limiting.
const IP_UDP_HEADER: usize = 28;

/// Default interval between unsolicited reports while non-empty packets are arriving.
const DEFAULT_REPORT_EVERY: Duration = Duration::from_millis(20);
/// Default packet count between unsolicited reports while non-empty packets are arriving.
const REPORT_PACKETS: u64 = 16;
/// Default interval requested from upstream peers via `FIELD_REPORTS_WANTED`.
const WANT_REPORTS_US: u32 = 25_000;
/// Version stamped on our outgoing `FIELD_REPORTS_WANTED` declaration.
const WANT_REPORTS_VER: u16 = 1;

/// Callback invoked when a peer `FIELD_REPORT` has been applied to a path estimator.
pub type ReportCallback = Arc<dyn Fn() + Send + Sync>;

/// Outer datagram shaping layer around an authenticated `crypto::Session` packet.
#[derive(Clone)]
pub enum WireShaper {
    None,
    Obfs(Arc<Obfuscator>),
    QuicShort(Arc<ShortHeader>),
}

impl WireShaper {
    /// Constant byte overhead added by this shaper when sending.
    pub fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Obfs(_) => OBFS_OVERHEAD,
            Self::QuicShort(sh) => sh.overhead(),
        }
    }

    /// Constant byte overhead stripped by this shaper when receiving.
    pub fn recv_overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Obfs(_) => OBFS_OVERHEAD,
            // QUIC short-header is asymmetric: client sends +9/recvs +1, server sends +1/recvs +9.
            Self::QuicShort(sh) => {
                if sh.overhead() == 9 {
                    1
                } else {
                    9
                }
            }
        }
    }

    /// Wraps a sealed session packet for transmission.
    pub fn wrap(&self, plain: &[u8]) -> Vec<u8> {
        match self {
            Self::None => plain.to_vec(),
            Self::Obfs(obfs) => obfs.wrap(plain),
            Self::QuicShort(sh) => sh.wrap(plain),
        }
    }

    /// Unwraps an incoming wire datagram into the sealed session packet.
    pub fn unwrap(&self, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::None => Some(wire.to_vec()),
            Self::Obfs(obfs) => obfs.unwrap(wire),
            Self::QuicShort(sh) => sh.unwrap(wire),
        }
    }

    /// Reports whether outer AES-CTR obfuscation is active.
    pub fn is_obfs(&self) -> bool {
        matches!(self, Self::Obfs(_))
    }

    /// Returns the inner [`Obfuscator`] when `Self::Obfs` is active.
    pub fn as_obfs(&self) -> Option<&Arc<Obfuscator>> {
        match self {
            Self::Obfs(obfs) => Some(obfs),
            _ => None,
        }
    }
}

/// Decoded frame event returned by [`Link::open_packet`] and [`Link::open_unwrapped`].
#[derive(Debug)]
pub enum LinkEvent {
    Stream { token: u32, data: Vec<u8> },
    Data { seq: u32, data: Vec<u8> },
    Keepalive,
    ProbeReq { round: u32, specs: Vec<ProbeSpec> },
    Probe { round: u32, wire_size: usize },
    Kem(pq::KemFrame),
    None,
}

/// Result of opening and processing an incoming authenticated data packet.
#[derive(Debug)]
pub struct OpenOutcome {
    pub event: LinkEvent,
    /// Path number encoded in the packet's counter header.
    pub path: u8,
    /// True if this packet carried the highest counter seen so far on its path.
    pub newest: bool,
    /// True if the peer explicitly requested a report (`FLAG_WANT`), a periodic
    /// report became due, or a declaration acknowledgment needs sending.
    pub report_due: bool,
    /// Set when the peer declared a newer `FIELD_SIZES` window/MTU.
    pub declared_sizes: Option<(Window, u16)>,
    /// Set when the peer declared a newer `FIELD_PORTS` list.
    pub declared_ports: Option<Vec<u16>>,
}

struct RxState {
    epoch: Instant,
    packets: u64,
    bytes: u64,
    top_ctr: u64,
    top_at: Instant,
    told_at: Instant,
    told_packets: u64,
    report_owed: bool,
    retold: bool,
}

struct PathState {
    estimator: Arc<Estimator>,
    rx: Mutex<RxState>,
    active: AtomicBool,
}

struct Declarations {
    peer_want_ver: Option<u16>,
    peer_sizes_ver: Option<u16>,
    peer_ports_ver: Option<u16>,
    sizes_ver: u16,
    ports_ver: u16,
    pending_sizes: Option<(u16, Window, u16)>,
    pending_ports: Option<(u16, Vec<u16>)>,
    seen_queue: VecDeque<(u8, u16)>,
}

fn is_newer_ver(ver: u16, prev: Option<u16>) -> bool {
    match prev {
        None => true,
        Some(p) => (ver.wrapping_sub(p) as i16) > 0,
    }
}

fn default_sizing(max_udp_payload: usize, shaper_ov: usize) -> sizing::Params {
    sizing::Params {
        overhead: DATA_OVERHEAD + shaper_ov,
        data_hdr: STREAM_HDR,
        frag_hdr: STREAM_HDR,
        max_wire: max_udp_payload,
        win: Window::default(),
        policy: sizing::Policy::Auto,
    }
}

/// Stateful per-session tunnel link layer supporting multi-path tracking,
/// drop-window evasion, calibration probes, PQ gating, and wire shaping.
pub struct Link {
    session: Arc<Session>,
    shaper: WireShaper,
    paths: Vec<PathState>,
    sizing: Mutex<sizing::Params>,
    on_report: Mutex<Option<ReportCallback>>,
    decls: Mutex<Declarations>,
    /// Peer-declared report interval in nanoseconds (0 = default [`DEFAULT_REPORT_EVERY`]).
    peer_report_every_ns: AtomicU64,
    /// True until the peer acknowledges our `FIELD_REPORTS_WANTED` declaration.
    want_reports_unacked: AtomicBool,
}

impl Link {
    /// Creates a new link over an established `session` with optional outer obfuscation.
    pub fn new(session: Arc<Session>, obfs: Option<Arc<Obfuscator>>) -> Self {
        let shaper = match obfs {
            Some(o) => WireShaper::Obfs(o),
            None => WireShaper::None,
        };
        let params = default_sizing(DEFAULT_MAX_UDP_PAYLOAD, shaper.overhead());
        Self::new_with_shaper(session, shaper, DEFAULT_MAX_UDP_PAYLOAD, params)
    }

    /// Creates a new link with an explicit [`WireShaper`], MTU ceiling, and sizing parameters.
    pub fn new_with_shaper(
        session: Arc<Session>,
        shaper: WireShaper,
        mtu: usize,
        mut sizing_params: sizing::Params,
    ) -> Self {
        let now = Instant::now();
        let shaper_ov = shaper.overhead();
        let max_wire = mtu.clamp(DATA_OVERHEAD + shaper_ov + STREAM_HDR + 1, sizing::MAX_UDP_PAYLOAD);
        sizing_params.overhead = DATA_OVERHEAD + shaper_ov;
        sizing_params.max_wire = max_wire;

        let mss = max_wire.saturating_sub(shaper_ov);
        let mut paths = Vec::with_capacity(MAX_PATHS);
        for i in 0..MAX_PATHS {
            let est = Arc::new(Estimator::new_at(now));
            est.sizes(mss);
            paths.push(PathState {
                estimator: est,
                rx: Mutex::new(RxState {
                    epoch: now,
                    packets: 0,
                    bytes: 0,
                    top_ctr: 0,
                    top_at: now,
                    told_at: now,
                    told_packets: 0,
                    report_owed: false,
                    retold: false,
                }),
                active: AtomicBool::new(i == 0),
            });
        }

        Self {
            session,
            shaper,
            paths,
            sizing: Mutex::new(sizing_params),
            on_report: Mutex::new(None),
            decls: Mutex::new(Declarations {
                peer_want_ver: None,
                peer_sizes_ver: None,
                peer_ports_ver: None,
                sizes_ver: 0,
                ports_ver: 0,
                pending_sizes: None,
                pending_ports: None,
                seen_queue: VecDeque::new(),
            }),
            peer_report_every_ns: AtomicU64::new(0),
            want_reports_unacked: AtomicBool::new(true),
        }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    pub fn shaper(&self) -> &WireShaper {
        &self.shaper
    }

    /// Reports whether non-KEM frames are permitted on this session.
    pub fn is_ready(&self) -> bool {
        !self.session.has_cap(CAP_PQ) || self.session.is_upgraded()
    }

    /// Activates paths `0..n.clamp(1, MAX_PATHS)`.
    pub fn set_active_paths(&self, n: usize) {
        let count = n.clamp(1, MAX_PATHS);
        for (i, ps) in self.paths.iter().enumerate() {
            ps.active.store(i < count, Ordering::Release);
        }
    }

    /// Returns the estimator for `path` (clamped to `0..MAX_PATHS`).
    pub fn path_estimator(&self, path: u8) -> Arc<Estimator> {
        let idx = (path as usize).min(MAX_PATHS - 1);
        Arc::clone(&self.paths[idx].estimator)
    }

    /// Selects the active path with the lowest observed loss.
    pub fn active_path(&self) -> u8 {
        let mut best_path = 0u8;
        let mut best_loss = f64::INFINITY;
        let mut any_sampled = false;

        for (i, ps) in self.paths.iter().enumerate() {
            if !ps.active.load(Ordering::Acquire) {
                continue;
            }
            let (loss, known) = ps.estimator.loss();
            if known {
                if !any_sampled || loss < best_loss {
                    any_sampled = true;
                    best_loss = loss;
                    best_path = i as u8;
                }
            } else if !any_sampled && best_loss.is_infinite() {
                best_path = i as u8;
                best_loss = 1.0;
            }
        }
        best_path
    }

    /// Returns the estimator for the currently preferred active path.
    pub fn steady(&self) -> Arc<Estimator> {
        self.path_estimator(self.active_path())
    }

    pub fn on_report(&self, cb: ReportCallback) {
        *self.on_report.lock() = Some(cb);
    }

    /// Updates sizing parameters (drop window, policy, max wire MTU).
    pub fn set_sizing(&self, mut params: sizing::Params) {
        let shaper_ov = self.shaper.overhead();
        params.overhead = DATA_OVERHEAD + shaper_ov;
        params.max_wire = params
            .max_wire
            .clamp(DATA_OVERHEAD + shaper_ov + STREAM_HDR + 1, sizing::MAX_UDP_PAYLOAD);
        let mss = params.effective_max_wire().saturating_sub(shaper_ov);
        *self.sizing.lock() = params;
        for ps in &self.paths {
            ps.estimator.sizes(mss);
        }
    }

    /// Returns a copy of the current sizing parameters.
    pub fn sizing(&self) -> sizing::Params {
        *self.sizing.lock()
    }

    /// Updates the maximum UDP payload MTU ceiling.
    pub fn set_mtu(&self, mtu: usize) {
        let mut params = *self.sizing.lock();
        params.max_wire = mtu;
        self.set_sizing(params);
    }

    /// Queues a `FIELD_SIZES` declaration until the peer acknowledges it via `FIELD_SEEN`.
    pub fn declare_sizes(&self, win: Window, largest: u16) {
        let mut d = self.decls.lock();
        d.sizes_ver = d.sizes_ver.wrapping_add(1).max(1);
        let ver = d.sizes_ver;
        d.pending_sizes = Some((ver, win, largest));
    }

    /// Queues a `FIELD_PORTS` declaration until the peer acknowledges it via `FIELD_SEEN`.
    pub fn declare_ports(&self, ports: &[u16]) {
        let mut filtered: Vec<u16> = ports.iter().copied().filter(|&p| p != 0).collect();
        filtered.truncate(MAX_PORTS);
        if filtered.is_empty() {
            return;
        }
        let mut d = self.decls.lock();
        d.ports_ver = d.ports_ver.wrapping_add(1).max(1);
        let ver = d.ports_ver;
        d.pending_ports = Some((ver, filtered));
    }

    /// Marks a `FIELD_REPORT` owed on active paths so the next outgoing packet carries it.
    pub fn report_now(&self, again: bool) {
        for ps in &self.paths {
            if !ps.active.load(Ordering::Acquire) {
                continue;
            }
            let mut rx = ps.rx.lock();
            if rx.packets == 0 {
                continue;
            }
            let has_new = rx.packets != rx.told_packets;
            if again {
                if rx.retold || has_new {
                    rx.report_owed = true;
                }
            } else if has_new {
                rx.retold = true;
                rx.report_owed = true;
            } else {
                rx.retold = false;
            }
        }
    }

    /// Returns whether a report or declaration is currently owed on any path.
    pub fn report_owed(&self) -> bool {
        if self.paths.iter().any(|ps| ps.rx.lock().report_owed) {
            return true;
        }
        let d = self.decls.lock();
        !d.seen_queue.is_empty() || d.pending_sizes.is_some() || d.pending_ports.is_some()
    }

    /// Wire overhead added around a stream-layer packet (crypto + shaper + `FRAME_STREAM` header).
    pub fn stream_overhead(&self) -> usize {
        DATA_OVERHEAD + self.shaper.overhead() + STREAM_HDR
    }

    /// Maximum stream-layer packet size that fits inside one UDP datagram with room for fields.
    pub fn max_stream_payload(&self) -> usize {
        let max_wire = self.sizing.lock().effective_max_wire();
        max_wire.saturating_sub(self.stream_overhead() + FIELDS_RESERVE)
    }

    /// Seals one `FRAME_STREAM` packet on the currently preferred active path.
    pub fn seal_stream(
        &self,
        token: u32,
        pkt: &[u8],
        filler: bool,
        now: Instant,
    ) -> Result<Vec<u8>> {
        self.seal_stream_on(self.active_path(), token, pkt, filler, now)
    }

    /// Seals one `FRAME_STREAM` packet on an explicit `path`, applying drop-window
    /// zero padding when required and attaching pending fields if room permits.
    pub fn seal_stream_on(
        &self,
        path: u8,
        token: u32,
        pkt: &[u8],
        filler: bool,
        now: Instant,
    ) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        if pkt.len() > u16::MAX as usize {
            bail!("link: stream packet {} B exceeds 65535", pkt.len());
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let mut plain = Vec::with_capacity(STREAM_HDR + pkt.len() + FIELDS_RESERVE);
        plain.push(FRAME_STREAM);
        plain.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        plain.extend_from_slice(&token.to_be_bytes());
        plain.extend_from_slice(pkt);

        let room = self.room_behind(plain.len());
        let fields_start = plain.len();
        let has_fields = self.append_pending_fields(&mut plain, room, now, true, Some(path_idx));

        // Drop-window evasion: pad with zero bytes before trailing fields so the
        // receiver ignores them after decoding `FRAME_STREAM`'s explicit length.
        let params = *self.sizing.lock();
        let cur_wire = params.overhead + plain.len();
        if let Some(target_wire) = params.pad_wire_len(cur_wire) {
            let need = target_wire.saturating_sub(cur_wire);
            if need > 0 {
                if has_fields {
                    plain.splice(fields_start..fields_start, std::iter::repeat_n(0u8, need));
                } else {
                    plain.resize(plain.len() + need, 0);
                }
            }
        }

        self.seal_plain(path_idx as u8, &plain, filler, now)
    }

    /// Seals one `FRAME_DATA` packet matching Go `frame.BuildData`:
    /// `type(1) | realLen(2 BE) | seq(4 BE) | data[realLen]`.
    pub fn seal_data(&self, path: u8, seq: u32, data: &[u8], now: Instant) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        if data.len() > u16::MAX as usize {
            bail!("link: DATA frame payload exceeds u16::MAX");
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let mut plain = Vec::with_capacity(DATA_HDR + data.len());
        plain.push(FRAME_DATA);
        plain.extend_from_slice(&(data.len() as u16).to_be_bytes());
        plain.extend_from_slice(&seq.to_be_bytes());
        plain.extend_from_slice(data);
        self.seal_plain(path_idx as u8, &plain, false, now)
    }

    /// Seals one `FRAME_KEM` frame for the two-step in-session ML-KEM-768 upgrade.
    pub fn seal_kem(&self, frame: &pq::KemFrame, now: Instant) -> Result<Vec<u8>> {
        let plain = frame.encode();
        self.seal_plain(0, &plain, true, now)
    }

    /// Seals one `FRAME_PROBEREQ` frame requesting padded probe replies.
    pub fn seal_probe_req(&self, round: u32, specs: &[ProbeSpec], now: Instant) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        let count = specs.len().min(u8::MAX as usize);
        let mut plain = Vec::with_capacity(PROBEREQ_HDR + count * 3);
        plain.push(FRAME_PROBEREQ);
        plain.extend_from_slice(&round.to_be_bytes());
        plain.push(count as u8);
        for spec in &specs[..count] {
            plain.extend_from_slice(&spec.size.to_be_bytes());
            plain.push(spec.count);
        }
        self.seal_plain(0, &plain, true, now)
    }

    /// Seals one `FRAME_PROBE` datagram padded to `target_wire_size` wire bytes.
    pub fn seal_probe(&self, round: u32, target_wire_size: usize, now: Instant) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        let overhead = DATA_OVERHEAD + self.shaper.overhead();
        let target_plain = target_wire_size
            .min(sizing::MAX_UDP_PAYLOAD)
            .saturating_sub(overhead)
            .max(PROBE_HDR);
        let mut plain = vec![0u8; target_plain];
        plain[0] = FRAME_PROBE;
        plain[1..5].copy_from_slice(&round.to_be_bytes());
        plain[5..7].copy_from_slice(&(target_wire_size.min(u16::MAX as usize) as u16).to_be_bytes());
        self.seal_plain(0, &plain, true, now)
    }

    /// Builds and seals a standalone `FRAME_NONE` report packet if any path owes
    /// a report or any declaration/seen reply is pending.
    pub fn seal_report(&self, now: Instant) -> Result<Option<Vec<u8>>> {
        if !self.is_ready() {
            return Ok(None);
        }
        let mut plain = Vec::with_capacity(1 + FIELDS_RESERVE + 140);
        plain.push(FRAME_NONE);

        let room = self.room_behind(plain.len());
        if !self.append_pending_fields(&mut plain, room, now, false, None) {
            return Ok(None);
        }
        Ok(Some(self.seal_plain(0, &plain, true, now)?))
    }

    /// Seals a phase-1 `FRAME_NONE` confirmation packet on path `0` (sent after
    /// the initiator completes two-step PQ upgrade so the responder may drop
    /// cached phase-0 `KEM` replies, matching Go `link/pq.go:363`).
    pub fn seal_empty(&self, now: Instant) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        self.seal_plain(0, &[FRAME_NONE], true, now)
    }

    /// Seals a `FRAME_KEEPALIVE` packet on path `0`, optionally setting `FLAG_WANT`.
    pub fn seal_keepalive(&self, ask_report: bool, now: Instant) -> Result<Vec<u8>> {
        self.seal_keepalive_on(0, ask_report, now)
    }

    /// Seals a `FRAME_KEEPALIVE` packet on an explicit `path`, optionally setting `FLAG_WANT`.
    pub fn seal_keepalive_on(&self, path: u8, ask_report: bool, now: Instant) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let mut plain = Vec::with_capacity(1 + FIELDS_RESERVE);
        plain.push(if ask_report {
            FRAME_KEEPALIVE | FLAG_WANT
        } else {
            FRAME_KEEPALIVE
        });

        let room = self.room_behind(plain.len());
        self.append_pending_fields(&mut plain, room, now, false, Some(path_idx));

        self.seal_plain(path_idx as u8, &plain, true, now)
    }

    /// Unwraps the outer [`WireShaper`], opens the AEAD session packet, updates reception
    /// state and path estimator, and returns the decoded [`LinkEvent`].
    pub fn open_packet(&self, wire: &[u8], now: Instant) -> Result<LinkEvent> {
        Ok(self.open_packet_outcome(wire, now)?.event)
    }

    /// Like [`Link::open_packet`], also returning path, counter recency, report status,
    /// and any newly declared sizes or ports.
    pub fn open_packet_outcome(&self, wire: &[u8], now: Instant) -> Result<OpenOutcome> {
        let wire_size = wire.len();
        let inner = self
            .shaper
            .unwrap(wire)
            .ok_or_else(|| anyhow::anyhow!("link: shaped packet too short"))?;
        self.open_inner(&inner, wire_size, now)
    }

    /// Opens an already-unwrapped data packet (useful on multi-user servers that
    /// already unwrapped the packet to identify the session).
    pub fn open_unwrapped(&self, inner: &[u8], now: Instant) -> Result<OpenOutcome> {
        let wire_size = self.shaper.recv_overhead() + inner.len();
        self.open_inner(inner, wire_size, now)
    }

    fn open_inner(&self, inner: &[u8], wire_size: usize, now: Instant) -> Result<OpenOutcome> {
        let _inner_len = inner.len();
        let (path, ctr, pt) = self.session.open(inner)?;
        if pt.is_empty() {
            bail!("link: empty plaintext");
        }

        let (upgraded, _, _) = parse_counter(ctr);
        let first = pt[0];
        let frame_type = first & TYPE_MASK;
        let want = (first & FLAG_WANT) != 0;
        let has_fields = (first & FLAG_FIELDS) != 0;

        // Enforce strict PQ phase separation matching Go `link/link.go`:
        // phase-0 accepts only KEM frames; phase-1 rejects KEM frames.
        if self.session.has_cap(CAP_PQ) && ((frame_type == FRAME_KEM) == upgraded) {
            bail!("link: frame {frame_type:#x} under wrong key phase (upgraded={upgraded})");
        }

        let (body, fields) = if has_fields {
            if pt.len() < 3 {
                bail!("link: truncated fields trailer");
            }
            let flen = u16::from_be_bytes([pt[pt.len() - 2], pt[pt.len() - 1]]) as usize;
            if flen > pt.len() - 3 {
                bail!("link: fields length out of bounds");
            }
            let split = pt.len() - 2 - flen;
            (&pt[..split], &pt[split..pt.len() - 2])
        } else {
            (&pt[..], &[][..])
        };

        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let ps = &self.paths[path_idx];
        ps.active.store(true, Ordering::Release);

        // Record every authenticated packet (including FRAME_NONE) so peer packet-number
        // spans in cc::Estimator::span() never miscount report-only packets as lost.
        let (newest, report_due) = {
            let mut rx = ps.rx.lock();
            let newest = if rx.packets == 0 || ctr > rx.top_ctr {
                rx.top_ctr = ctr;
                rx.top_at = now;
                true
            } else {
                false
            };
            rx.packets += 1;
            rx.bytes += wire_size as u64;

            let interval = self.effective_report_interval();
            let periodic_due = frame_type != FRAME_NONE
                && frame_type != FRAME_KEM
                && (now.saturating_duration_since(rx.told_at) >= interval
                    || rx.packets.saturating_sub(rx.told_packets) >= REPORT_PACKETS);

            if want || periodic_due {
                rx.report_owed = true;
            }
            (newest, want || (rx.report_owed && periodic_due))
        };

        let mut got_report = false;
        let mut seen_reply_needed = false;
        let mut declared_sizes: Option<(Window, u16)> = None;
        let mut declared_ports: Option<Vec<u16>> = None;

        if !fields.is_empty() {
            let mut cur = fields;
            while cur.len() >= 2 {
                let tag = cur[0];
                let len = cur[1] as usize;
                if cur.len() < 2 + len {
                    break;
                }
                let val = &cur[2..2 + len];
                cur = &cur[2 + len..];

                match tag {
                    FIELD_REPORT if val.len() >= ACK_LEN => {
                        let rep_path = (val[0] as usize).min(MAX_PATHS - 1);
                        let ack_ctr = u64::from_be_bytes(val[1..9].try_into().unwrap());
                        let packets = u64::from_be_bytes(val[9..17].try_into().unwrap());
                        let bytes = u64::from_be_bytes(val[17..25].try_into().unwrap());
                        let recv_at_us = u64::from_be_bytes(val[25..33].try_into().unwrap());
                        let hold_us = u32::from_be_bytes(val[33..37].try_into().unwrap());
                        let (_, _, number) = parse_counter(ack_ctr);
                        self.paths[rep_path].estimator.on_ack(
                            Ack {
                                ctr: ack_ctr,
                                number,
                                packets,
                                bytes,
                                recv_at: Duration::from_micros(recv_at_us),
                                hold: Duration::from_micros(hold_us as u64),
                            },
                            now,
                        );
                        got_report = true;
                    }
                    FIELD_SEEN => {
                        let mut s = val;
                        let mut d = self.decls.lock();
                        while s.len() >= 3 {
                            let dtag = s[0];
                            let dver = u16::from_be_bytes([s[1], s[2]]);
                            match dtag {
                                FIELD_REPORTS_WANTED if dver == WANT_REPORTS_VER => {
                                    self.want_reports_unacked.store(false, Ordering::Release);
                                }
                                FIELD_SIZES => {
                                    if let Some((pv, _, _)) = d.pending_sizes
                                        && pv == dver
                                    {
                                        d.pending_sizes = None;
                                    }
                                }
                                FIELD_PORTS => {
                                    if let Some((pv, _)) = &d.pending_ports
                                        && *pv == dver
                                    {
                                        d.pending_ports = None;
                                    }
                                }
                                _ => {}
                            }
                            s = &s[3..];
                        }
                    }
                    FIELD_SIZES if val.len() >= 8 => {
                        let ver = u16::from_be_bytes([val[0], val[1]]);
                        let low = u16::from_be_bytes([val[2], val[3]]);
                        let high = u16::from_be_bytes([val[4], val[5]]);
                        let largest = u16::from_be_bytes([val[6], val[7]]);
                        let mut d = self.decls.lock();
                        if is_newer_ver(ver, d.peer_sizes_ver) {
                            d.peer_sizes_ver = Some(ver);
                            declared_sizes = Some((
                                Window {
                                    lo: low as usize,
                                    hi: high as usize,
                                },
                                largest,
                            ));
                        }
                        let ack_ver = d.peer_sizes_ver.unwrap_or(ver);
                        d.seen_queue.push_back((FIELD_SIZES, ack_ver));
                        seen_reply_needed = true;
                    }
                    FIELD_PORTS if val.len() >= 2 && (val.len() - 2).is_multiple_of(2) => {
                        let ver = u16::from_be_bytes([val[0], val[1]]);
                        let mut ports = Vec::with_capacity((val.len() - 2) / 2);
                        for chunk in val[2..].chunks_exact(2) {
                            let p = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if p != 0 && ports.len() < MAX_PORTS {
                                ports.push(p);
                            }
                        }
                        let mut d = self.decls.lock();
                        if is_newer_ver(ver, d.peer_ports_ver) {
                            d.peer_ports_ver = Some(ver);
                            if !ports.is_empty() {
                                declared_ports = Some(ports);
                            }
                        }
                        let ack_ver = d.peer_ports_ver.unwrap_or(ver);
                        d.seen_queue.push_back((FIELD_PORTS, ack_ver));
                        seen_reply_needed = true;
                    }
                    FIELD_REPORTS_WANTED if val.len() >= 6 => {
                        let ver = u16::from_be_bytes([val[0], val[1]]);
                        let interval_us = u32::from_be_bytes(val[2..6].try_into().unwrap());
                        let mut d = self.decls.lock();
                        if is_newer_ver(ver, d.peer_want_ver) {
                            d.peer_want_ver = Some(ver);
                            if interval_us > 0 {
                                let clamped_ns = (interval_us as u64)
                                    .saturating_mul(1_000)
                                    .clamp(1_000_000, 250_000_000);
                                self.peer_report_every_ns
                                    .store(clamped_ns, Ordering::Release);
                            }
                        }
                        let ack_ver = d.peer_want_ver.unwrap_or(ver);
                        d.seen_queue.push_back((FIELD_REPORTS_WANTED, ack_ver));
                        seen_reply_needed = true;
                    }
                    _ => {}
                }
            }
        }

        if got_report {
            let cb = self.on_report.lock().clone();
            if let Some(cb) = cb {
                cb();
            }
        }

        let event = match frame_type {
            FRAME_STREAM => {
                if body.len() < STREAM_HDR {
                    bail!("link: truncated STREAM frame");
                }
                let n = u16::from_be_bytes([body[1], body[2]]) as usize;
                let token = u32::from_be_bytes([body[3], body[4], body[5], body[6]]);
                if STREAM_HDR + n > body.len() {
                    bail!("link: STREAM frame length out of bounds");
                }
                LinkEvent::Stream {
                    token,
                    data: body[STREAM_HDR..STREAM_HDR + n].to_vec(),
                }
            }
            FRAME_DATA => {
                if body.len() < DATA_HDR {
                    bail!("link: truncated DATA frame");
                }
                let n = u16::from_be_bytes([body[1], body[2]]) as usize;
                let seq = u32::from_be_bytes(body[3..DATA_HDR].try_into().unwrap());
                if DATA_HDR + n > body.len() {
                    bail!("link: DATA frame length out of bounds");
                }
                LinkEvent::Data {
                    seq,
                    data: body[DATA_HDR..DATA_HDR + n].to_vec(),
                }
            }
            FRAME_PROBEREQ => {
                if body.len() < PROBEREQ_HDR {
                    bail!("link: truncated PROBEREQ frame");
                }
                let round = u32::from_be_bytes(body[1..5].try_into().unwrap());
                let count = body[5] as usize;
                if PROBEREQ_HDR + count * 3 > body.len() {
                    bail!("link: PROBEREQ specs out of bounds");
                }
                let mut specs = Vec::with_capacity(count);
                let mut off = PROBEREQ_HDR;
                for _ in 0..count {
                    let size = u16::from_be_bytes([body[off], body[off + 1]]);
                    let repeat = body[off + 2];
                    specs.push(ProbeSpec {
                        size,
                        count: repeat,
                    });
                    off += 3;
                }
                LinkEvent::ProbeReq { round, specs }
            }
            FRAME_PROBE => {
                if body.len() < PROBE_HDR {
                    bail!("link: truncated PROBE frame");
                }
                let round = u32::from_be_bytes(body[1..5].try_into().unwrap());
                let size = u16::from_be_bytes([body[5], body[6]]) as usize;
                LinkEvent::Probe {
                    round,
                    wire_size: if size > 0 { size } else { wire_size },
                }
            }
            FRAME_KEM => match pq::KemFrame::decode(body) {
                Some(kf) => LinkEvent::Kem(kf),
                None => bail!("link: malformed KEM frame"),
            },
            FRAME_KEEPALIVE => LinkEvent::Keepalive,
            _ => LinkEvent::None,
        };

        Ok(OpenOutcome {
            event,
            path,
            newest,
            report_due: report_due || seen_reply_needed,
            declared_sizes,
            declared_ports,
        })
    }

    fn effective_report_interval(&self) -> Duration {
        let peer_ns = self.peer_report_every_ns.load(Ordering::Acquire);
        if peer_ns > 0 {
            Duration::from_nanos(peer_ns).min(DEFAULT_REPORT_EVERY)
        } else {
            DEFAULT_REPORT_EVERY
        }
    }

    fn room_behind(&self, plain_len: usize) -> usize {
        let overhead = DATA_OVERHEAD + self.shaper.overhead();
        let max_wire = self.sizing.lock().max_wire;
        max_wire.saturating_sub(overhead + plain_len + 2)
    }

    fn append_pending_fields(
        &self,
        plain: &mut Vec<u8>,
        room: usize,
        now: Instant,
        allow_periodic: bool,
        preferred_path: Option<usize>,
    ) -> bool {
        let mut fields_start = None;
        let mut appended = 0usize;

        let ensure_started = |plain: &mut Vec<u8>, fs: &mut Option<usize>| {
            if fs.is_none() {
                *fs = Some(plain.len());
            }
        };

        // 1. Acknowledge peer declarations via FIELD_SEEN.
        let mut seen_batch = Vec::new();
        {
            let mut d = self.decls.lock();
            while let Some(item) = d.seen_queue.front().copied() {
                let need = if seen_batch.is_empty() {
                    SEEN_ONE_TLV_LEN
                } else {
                    3
                };
                if appended + need <= room && (seen_batch.len() * 3 + 3) <= u8::MAX as usize {
                    d.seen_queue.pop_front();
                    seen_batch.push(item);
                    appended += need;
                } else {
                    break;
                }
            }
        }
        if !seen_batch.is_empty() {
            ensure_started(plain, &mut fields_start);
            plain.push(FIELD_SEEN);
            plain.push((seen_batch.len() * 3) as u8);
            for (tag, ver) in seen_batch {
                plain.push(tag);
                plain.extend_from_slice(&ver.to_be_bytes());
            }
        }

        // 2. Send our own FIELD_REPORTS_WANTED until peer acknowledges it.
        if self.want_reports_unacked.load(Ordering::Acquire)
            && appended + REPORTS_WANTED_TLV_LEN <= room
        {
            ensure_started(plain, &mut fields_start);
            plain.push(FIELD_REPORTS_WANTED);
            plain.push(6);
            plain.extend_from_slice(&WANT_REPORTS_VER.to_be_bytes());
            plain.extend_from_slice(&WANT_REPORTS_US.to_be_bytes());
            appended += REPORTS_WANTED_TLV_LEN;
        }

        // 3. Send pending FIELD_SIZES declaration if room permits.
        let pending_sizes = {
            let d = self.decls.lock();
            d.pending_sizes
        };
        if let Some((ver, win, largest)) = pending_sizes
            && appended + SIZES_TLV_LEN <= room
        {
            ensure_started(plain, &mut fields_start);
            plain.push(FIELD_SIZES);
            plain.push(8);
            plain.extend_from_slice(&ver.to_be_bytes());
            plain.extend_from_slice(&(win.lo.min(u16::MAX as usize) as u16).to_be_bytes());
            plain.extend_from_slice(&(win.hi.min(u16::MAX as usize) as u16).to_be_bytes());
            plain.extend_from_slice(&largest.to_be_bytes());
            appended += SIZES_TLV_LEN;
        }

        // 4. Send pending FIELD_PORTS declaration if room permits.
        let pending_ports = {
            let d = self.decls.lock();
            d.pending_ports.clone()
        };
        if let Some((ver, ports)) = pending_ports {
            let val_len = 2 + ports.len() * 2;
            let tlv_len = 2 + val_len;
            if val_len <= u8::MAX as usize && appended + tlv_len <= room {
                ensure_started(plain, &mut fields_start);
                plain.push(FIELD_PORTS);
                plain.push(val_len as u8);
                plain.extend_from_slice(&ver.to_be_bytes());
                for p in ports {
                    plain.extend_from_slice(&p.to_be_bytes());
                }
                appended += tlv_len;
            }
        }

        // 5. Attach FIELD_REPORT if owed (or periodically due on outgoing traffic).
        if appended + REPORT_TLV_LEN <= room {
            let interval = self.effective_report_interval();
            let mut chosen: Option<(u8, u64, u64, u64, u64, u32)> = None;
            let check_path = |idx: usize| -> Option<(u8, u64, u64, u64, u64, u32)> {
                let mut rx = self.paths[idx].rx.lock();
                let periodic = allow_periodic
                    && rx.packets != rx.told_packets
                    && (now.saturating_duration_since(rx.told_at) >= interval
                        || rx.packets.saturating_sub(rx.told_packets) >= REPORT_PACKETS);
                if (rx.report_owed || periodic) && rx.packets > 0 {
                    rx.report_owed = false;
                    rx.told_at = now;
                    rx.told_packets = rx.packets;
                    let recv_at_us = rx
                        .top_at
                        .saturating_duration_since(rx.epoch)
                        .as_micros()
                        .min(u64::MAX as u128) as u64;
                    let hold_us = now
                        .saturating_duration_since(rx.top_at)
                        .as_micros()
                        .min(u32::MAX as u128) as u32;
                    Some((
                        idx as u8,
                        rx.top_ctr,
                        rx.packets,
                        rx.bytes,
                        recv_at_us,
                        hold_us,
                    ))
                } else {
                    None
                }
            };

            if let Some(pref) = preferred_path {
                chosen = check_path(pref);
            }
            if chosen.is_none() {
                for idx in 0..MAX_PATHS {
                    if preferred_path == Some(idx) {
                        continue;
                    }
                    if let Some(rep) = check_path(idx) {
                        chosen = Some(rep);
                        break;
                    }
                }
            }

            if let Some((rep_path, ctr, packets, bytes, recv_at_us, hold_us)) = chosen {
                ensure_started(plain, &mut fields_start);
                plain.push(FIELD_REPORT);
                plain.push(ACK_LEN as u8);
                plain.push(rep_path);
                plain.extend_from_slice(&ctr.to_be_bytes());
                plain.extend_from_slice(&packets.to_be_bytes());
                plain.extend_from_slice(&bytes.to_be_bytes());
                plain.extend_from_slice(&recv_at_us.to_be_bytes());
                plain.extend_from_slice(&hold_us.to_be_bytes());
                appended += REPORT_TLV_LEN;
            }
        }

        if fields_start.is_some() && appended > 0 {
            plain[0] |= FLAG_FIELDS;
            plain.extend_from_slice(&(appended as u16).to_be_bytes());
            true
        } else {
            false
        }
    }

    fn seal_plain(&self, path: u8, plain: &[u8], filler: bool, now: Instant) -> Result<Vec<u8>> {
        let (ctr, sealed) = self.session.seal(path, plain)?;
        let idx = (path as usize).min(MAX_PATHS - 1);
        let wire = self.shaper.wrap(&sealed);
        self.paths[idx].estimator.on_send(ctr, wire.len(), filler, now);
        Ok(wire)
    }
}

/// Server-side two-step ML-KEM-768 upgrade handler that pre-seals all ciphertext
/// reply frames under phase-0 keys *before* calling `Session::upgrade()`, avoiding
/// encrypting the KEM ciphertext under phase-1 keys the initiator does not yet hold.
pub struct PqServerExchange {
    n: usize,
    got: Vec<Option<Vec<u8>>>,
    repairs: Vec<Repair>,
    seen_seeds: HashSet<u32>,
    sealed_replies: Vec<Vec<u8>>,
    next_reply: usize,
    answered: HashSet<u8>,
    done: bool,
}

impl Default for PqServerExchange {
    fn default() -> Self {
        Self::new()
    }
}

impl PqServerExchange {
    pub fn new() -> Self {
        let n = pq::HYBRID_KEM_KEY_SIZE.div_ceil(pq::PQ_SYMBOL);
        Self {
            n,
            got: vec![None; n],
            repairs: Vec::new(),
            seen_seeds: HashSet::new(),
            sealed_replies: Vec::new(),
            next_reply: 0,
            answered: HashSet::new(),
            done: false,
        }
    }

    fn got_count(&self) -> usize {
        self.got.iter().filter(|s| s.is_some()).count()
    }

    fn add_symbol(&mut self, f: &pq::KemFrame) -> bool {
        if f.n as usize != self.n || self.done {
            return self.done;
        }
        let coded_len = pq::PQ_SYMBOL + SYM_LEN_HDR;
        if f.kind == pq::KEM_KEY_SOURCE {
            let idx = f.index as usize;
            if f.data.len() != pq::PQ_SYMBOL || idx >= self.n {
                return false;
            }
            if self.got[idx].is_none() {
                self.got[idx] = Some(f.data.clone());
            }
        } else if f.kind == pq::KEM_KEY_REPAIR {
            if f.data.len() != coded_len {
                return false;
            }
            if self.seen_seeds.insert(f.seed) {
                self.repairs.push(Repair {
                    seed: f.seed,
                    coded: f.data.clone(),
                });
            }
        } else {
            return false;
        }

        let count = self.got_count();
        if count == self.n {
            self.done = true;
            return true;
        }
        if count + self.repairs.len() >= self.n {
            let have: Vec<Option<&[u8]>> = self.got.iter().map(|s| s.as_deref()).collect();
            if let Some(recovered) = fec::rebuild_xorshift(&have, &self.repairs, coded_len) {
                for (idx, payload) in recovered {
                    if idx < self.n && payload.len() == pq::PQ_SYMBOL {
                        self.got[idx] = Some(payload);
                    }
                }
                if self.got_count() == self.n {
                    self.done = true;
                }
            }
        }
        self.done
    }

    /// Processes an incoming `KEM` frame from the initiator and returns pre-sealed
    /// wire datagrams (encrypted under phase-0 keys) to transmit immediately.
    pub fn on_frame(
        &mut self,
        link: &Link,
        f: &pq::KemFrame,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>> {
        match f.kind {
            pq::KEM_KEY_SOURCE | pq::KEM_KEY_REPAIR => {
                if self.done || !self.add_symbol(f) {
                    return Ok(Vec::new());
                }
                let mut key = Vec::with_capacity(self.n * pq::PQ_SYMBOL);
                for sym in self.got.iter().flatten() {
                    key.extend_from_slice(sym);
                }
                key.truncate(pq::HYBRID_KEM_KEY_SIZE);

                let ek = EncapsulationKey::new(&ML_KEM_768, &key)
                    .map_err(|_| anyhow!("pq: invalid ML-KEM-768 encapsulation key"))?;
                let (ct, shared) = ek
                    .encapsulate()
                    .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulate failed"))?;
                let ct_bytes = ct.as_ref();

                // Build and pre-seal ALL ciphertext source + repair frames under phase-0 keys.
                let cn = ct_bytes.len().div_ceil(pq::PQ_SYMBOL);
                let mut padded = vec![0u8; cn * pq::PQ_SYMBOL];
                padded[..ct_bytes.len()].copy_from_slice(ct_bytes);
                let src_slices: Vec<&[u8]> = (0..cn)
                    .map(|i| &padded[i * pq::PQ_SYMBOL..(i + 1) * pq::PQ_SYMBOL])
                    .collect();

                let mut raw_frames = Vec::with_capacity(2 * cn + pq::PQ_EXTRA);
                for (i, &src) in src_slices.iter().enumerate() {
                    raw_frames.push(pq::KemFrame {
                        kind: pq::KEM_CIPHER_SOURCE,
                        n: cn as u8,
                        index: i as u8,
                        seed: 0,
                        data: src.to_vec(),
                    });
                }
                for rep in fec::encode_symbols_xorshift(&src_slices, cn + pq::PQ_EXTRA) {
                    raw_frames.push(pq::KemFrame {
                        kind: pq::KEM_CIPHER_REPAIR,
                        n: cn as u8,
                        index: 0,
                        seed: rep.seed,
                        data: rep.coded,
                    });
                }

                let mut sealed = Vec::with_capacity(raw_frames.len());
                for rf in &raw_frames {
                    sealed.push(link.seal_kem(rf, now)?);
                }

                // Now upgrade the session to phase-1 ML-KEM-768 keys.
                let mut transcript = Vec::with_capacity(key.len() + ct_bytes.len());
                transcript.extend_from_slice(&key);
                transcript.extend_from_slice(ct_bytes);
                link.session().upgrade(shared.as_ref(), &transcript)?;

                let initial_count = (2 * cn).min(sealed.len());
                self.next_reply = initial_count;
                let initial = sealed[..initial_count].to_vec();
                self.sealed_replies = sealed;
                Ok(initial)
            }
            pq::KEM_HAVE => {
                if !self.done || !self.answered.insert(f.index) {
                    return Ok(Vec::new());
                }
                let cn = pq::HYBRID_KEM_CIPHER_SIZE.div_ceil(pq::PQ_SYMBOL);
                let missing = cn.saturating_sub(f.n as usize);
                if missing == 0 || self.sealed_replies.is_empty() {
                    return Ok(Vec::new());
                }
                let want = (missing + 2).min(self.sealed_replies.len());
                let mut out = Vec::with_capacity(want);
                for _ in 0..want {
                    let idx = self.next_reply % self.sealed_replies.len();
                    self.next_reply = self.next_reply.wrapping_add(1);
                    out.push(self.sealed_replies[idx].clone());
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }

    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// Formats `(host, port)` as `host:port`, bracketing IPv6 literals.
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Parses `host:port` (including bracketed IPv6 `[::1]:443` and domain names).
pub fn parse_host_port(addr: &str) -> Result<(String, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 address: {addr}"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in address: {addr}"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in address: {addr}"))?;
        if host.is_empty() || port == 0 {
            bail!("invalid host:port address: {addr}");
        }
        return Ok((host.to_owned(), port));
    }
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("missing port in address: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port in address: {addr}"))?;
    if host.is_empty() || host.contains(':') || port == 0 {
        bail!("invalid host:port address: {addr}");
    }
    Ok((host.to_owned(), port))
}

/// Builds a shared wire-rate reservation limiter matching `relay/maxrate.go`.
///
/// `max_rate_bps` is expressed in **bytes per second**.
pub fn make_rate_reserve(max_rate_bps: f64, overhead: usize) -> ReserveFn {
    let next = Arc::new(Mutex::new(Instant::now()));
    Arc::new(move |n: usize| {
        let now = Instant::now();
        let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
        let mut guard = next.lock();
        if *guard < floor {
            *guard = floor;
        }
        let wire_bytes = (n + overhead + IP_UDP_HEADER) as f64;
        let step = Duration::from_secs_f64((wire_bytes / max_rate_bps).max(0.0));
        *guard += step;
        *guard
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM, Psk, ReplayCache, client_hello};

    fn make_pair_with_caps(with_obfs: bool, caps: u64) -> (Link, Link) {
        let psk = Psk::from_raw([0x33; 32]);
        let init = client_hello(&psk, caps).unwrap();
        let cache = ReplayCache::new();
        let (resp, srv_sess) = cache.accept_init(&psk, &init.bytes, caps).unwrap();
        let cli_sess = init.state.finish(&resp).unwrap();
        let obfs = with_obfs.then(|| Arc::new(Obfuscator::new(&psk)));
        (
            Link::new(Arc::new(cli_sess), obfs.clone()),
            Link::new(Arc::new(srv_sess), obfs),
        )
    }

    fn make_pair(with_obfs: bool) -> (Link, Link) {
        make_pair_with_caps(with_obfs, CAP_STREAM | CAP_DATAGRAM)
    }

    #[test]
    fn stream_and_report_round_trip() {
        let (client, server) = make_pair(true);
        let t0 = Instant::now();

        let pkt = client.seal_stream(0x1234_5678, b"hello", false, t0).unwrap();
        let out = server
            .open_packet_outcome(&pkt, t0 + Duration::from_millis(10))
            .unwrap();
        match out.event {
            LinkEvent::Stream { token, data } => {
                assert_eq!(token, 0x1234_5678);
                assert_eq!(data, b"hello");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(out.newest);

        // Trigger a report and send it back standalone.
        server.report_now(false);
        let report = server
            .seal_report(t0 + Duration::from_millis(12))
            .unwrap()
            .expect("report should be emitted");
        let rep_out = client
            .open_packet_outcome(&report, t0 + Duration::from_millis(22))
            .unwrap();
        assert!(matches!(rep_out.event, LinkEvent::None));
        let view = client.steady().view();
        assert!(view.srtt > Duration::ZERO);
        assert!(view.delivered > 0);
    }

    #[test]
    fn field_sizes_and_ports_round_trip() {
        let (client, server) = make_pair(false);
        let t0 = Instant::now();

        let win = Window { lo: 300, hi: 500 };
        client.declare_sizes(win, 1400);
        server.declare_ports(&[15300, 15301, 15302]);

        let c_rep = client.seal_report(t0).unwrap().expect("sizes report");
        let s_out = server.open_packet_outcome(&c_rep, t0).unwrap();
        assert_eq!(s_out.declared_sizes, Some((win, 1400)));
        assert!(s_out.report_due);

        let s_rep = server.seal_report(t0).unwrap().expect("seen + ports report");
        let c_out = client.open_packet_outcome(&s_rep, t0).unwrap();
        assert_eq!(c_out.declared_ports, Some(vec![15300, 15301, 15302]));
        assert!(client.decls.lock().pending_sizes.is_none());
    }

    #[test]
    fn probereq_probe_and_data_round_trip() {
        let (client, server) = make_pair(true);
        let t0 = Instant::now();
        let specs = [
            ProbeSpec {
                size: 256,
                count: 2,
            },
            ProbeSpec {
                size: 1024,
                count: 1,
            },
        ];

        let req = client.seal_probe_req(7, &specs, t0).unwrap();
        match server.open_packet(&req, t0).unwrap() {
            LinkEvent::ProbeReq {
                round,
                specs: got,
            } => {
                assert_eq!(round, 7);
                assert_eq!(got, specs);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let probe = server.seal_probe(7, 1024, t0).unwrap();
        assert_eq!(probe.len(), 1024);
        match client.open_packet(&probe, t0).unwrap() {
            LinkEvent::Probe { round, wire_size } => {
                assert_eq!(round, 7);
                assert_eq!(wire_size, 1024);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let carried = client.seal_data(0, 42, b"outer-carry", t0).unwrap();
        match server.open_packet(&carried, t0).unwrap() {
            LinkEvent::Data { seq, data } => {
                assert_eq!(seq, 42);
                assert_eq!(data, b"outer-carry");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn kem_upgrade_gates_stream_frames() {
        let (client, server) = make_pair_with_caps(false, CAP_PQ | CAP_STREAM | CAP_DATAGRAM);
        let t0 = Instant::now();
        assert!(!client.is_ready());
        assert!(client.seal_stream(1, b"blocked", false, t0).is_err());

        let mut init = pq::PqInitiator::new(Arc::clone(client.session())).unwrap();
        let mut resp = PqServerExchange::new();

        for f in init.initial_frames() {
            if init.is_done() && resp.is_done() {
                break;
            }
            let wire = client.seal_kem(&f, t0).unwrap();
            let ev = server.open_packet(&wire, t0).unwrap();
            let LinkEvent::Kem(kf) = ev else {
                panic!("expected KEM frame");
            };
            let replies = resp.on_frame(&server, &kf, t0).unwrap();
            for rwire in replies {
                let rev = client.open_packet(&rwire, t0).unwrap();
                let LinkEvent::Kem(rkf) = rev else {
                    panic!("expected KEM reply");
                };
                init.on_frame(&rkf).unwrap();
            }
        }
        assert!(client.is_ready());
        assert!(server.is_ready());

        let wire = client.seal_stream(1, b"after-pq", false, t0).unwrap();
        match server.open_packet(&wire, t0).unwrap() {
            LinkEvent::Stream { token, data } => {
                assert_eq!(token, 1);
                assert_eq!(data, b"after-pq");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn drop_window_padding_lifts_stream_packet() {
        let (client, server) = make_pair(false);
        let t0 = Instant::now();
        let mut params = client.sizing();
        params.win = Window { lo: 100, hi: 300 };
        params.policy = sizing::Policy::PadUp;
        client.set_sizing(params);

        let payload = vec![0xAB; 120];
        let wire = client.seal_stream(9, &payload, false, t0).unwrap();
        assert_eq!(wire.len(), 301);

        match server.open_packet(&wire, t0).unwrap() {
            LinkEvent::Stream { token, data } => {
                assert_eq!(token, 9);
                assert_eq!(data, payload);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn host_port_helpers() {
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
        assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
        assert_eq!(
            parse_host_port("example.com:443").unwrap(),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_host_port("[::1]:8443").unwrap(),
            ("::1".to_owned(), 8443)
        );
        assert!(parse_host_port("badaddr").is_err());
        assert!(parse_host_port("example.com:0").is_err());
    }
}
