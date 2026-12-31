// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Tunnel link layer binding `crypto::Session`, [`WireShaper`], per-path
//! `cc::Estimator`, sizing/drop-window evasion, PQ gating, and the tsubasa v2
//! inner frame/field wire format (`PROTOCOL.md` §5).

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::cc::{Ack, Estimator};
use crate::crypto::{
    CAP_BRIEF, CAP_PQ, DATA_OVERHEAD, HEADER_SIZE, MAX_PATHS, Session, parse_counter,
};
use crate::fec::{self, Repair, SYM_LEN_HDR};
use crate::mimic::{RECORD_OVERHEAD, RecordShaper, ShortHeader};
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
/// Field tag: a reception report with the last bytes of each number (`CAP_BRIEF`).
pub const FIELD_BRIEF: u8 = 0x05;
/// Lowest declaration field tag (`0x10..=0x19` are all versioned declarations).
pub const FIELD_DECL_LO: u8 = 0x10;
/// Highest declaration field tag.
pub const FIELD_DECL_HI: u8 = 0x19;
const N_DECL: usize = (FIELD_DECL_HI - FIELD_DECL_LO + 1) as usize;
/// Field tag (declaration): drop window and largest UDP payload (`ver u16 | low u16 | high u16 | largest u16`).
pub const FIELD_SIZES: u8 = 0x11;
/// Field tag (declaration): client carry path count and flags (`ver u16 | carry u8`).
pub const FIELD_CARRY: u8 = 0x12;
/// Field tag (declaration): server port list (`ver u16 | n * port u16`).
pub const FIELD_PORTS: u8 = 0x13;
/// Field tag (declaration): report interval requested by the sender (`ver u16 BE | interval_us u32 BE`).
pub const FIELD_REPORTS_WANTED: u8 = 0x17;

/// Bit in [`FIELD_CARRY`] requesting server traffic on the FakeTCP path standing apart.
pub const CARRY_ALONE: u8 = 0x80;
/// Bit in [`FIELD_CARRY`] indicating path exploration with a single server port.
pub const CARRY_FEW: u8 = 0x40;

/// Fixed length of a `FIELD_REPORT` value (bytes).
pub const ACK_LEN: usize = 37;
/// Wire bytes needed for one `FIELD_REPORT` TLV: `tag(1) + len(1) + ACK_LEN(37)`.
const REPORT_TLV_LEN: usize = 2 + ACK_LEN;
/// Value length of a `FIELD_BRIEF`.
pub const BRIEF_LEN: usize = 17;
/// Wire bytes needed for one `FIELD_REPORTS_WANTED` declaration TLV: `tag(1) + len(1) + ver(2) + interval(4)`.
const REPORTS_WANTED_TLV_LEN: usize = 2 + 6;
/// Wire bytes needed for one `FIELD_SIZES` declaration TLV: `tag(1) + len(1) + ver(2) + lo(2) + hi(2) + largest(2)`.
const SIZES_TLV_LEN: usize = 2 + 8;
/// Wire bytes needed for one `FIELD_CARRY` declaration TLV: `tag(1) + len(1) + ver(2) + carry(1)`.
const CARRY_TLV_LEN: usize = 2 + 3;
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
/// Under the QUIC look a server's first datagrams of a flow are as short as a
/// browser's: this many of [`LOOK_LONG`] bytes and more, and up to as many again.
const LOOK_GROWS_AFTER: u32 = 90;
const LOOK_LONG: usize = 1000;

/// Callback invoked when a peer `FIELD_REPORT` has been applied to a path estimator.
pub type ReportCallback = Arc<dyn Fn() + Send + Sync>;

/// Outer datagram shaping layer around an authenticated `crypto::Session` packet.
#[derive(Clone)]
pub enum WireShaper {
    None,
    Obfs(Arc<Obfuscator>),
    QuicShort(Arc<ShortHeader>),
    TlsRecord(Arc<RecordShaper>),
}

impl WireShaper {
    /// Constant byte overhead added by this shaper when sending.
    pub fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Obfs(_) => OBFS_OVERHEAD,
            Self::QuicShort(sh) => sh.overhead(),
            Self::TlsRecord(_) => RECORD_OVERHEAD,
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
            Self::TlsRecord(_) => RECORD_OVERHEAD,
        }
    }

    /// Wraps a sealed session packet for transmission.
    pub fn wrap(&self, plain: &[u8]) -> Vec<u8> {
        match self {
            Self::None => plain.to_vec(),
            Self::Obfs(obfs) => obfs.wrap(plain),
            Self::QuicShort(sh) => sh.wrap(plain),
            Self::TlsRecord(rs) => rs.wrap(plain),
        }
    }

    /// Unwraps an incoming wire datagram into the sealed session packet.
    pub fn unwrap(&self, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::None => Some(wire.to_vec()),
            Self::Obfs(obfs) => obfs.unwrap(wire),
            Self::QuicShort(sh) => sh.unwrap(wire),
            Self::TlsRecord(rs) => rs.unwrap(wire),
        }
    }

    /// Unwraps a wire datagram and passes on what was in it, without another copy where the
    /// shaping allows it.
    fn unwrap_with<'a>(&self, wire: &'a mut [u8], own: &'a mut Vec<u8>) -> Option<&'a mut [u8]> {
        match self {
            Self::None => Some(wire),
            Self::QuicShort(sh) => sh.unwrap_in_place(wire),
            Self::Obfs(_) | Self::TlsRecord(_) => {
                *own = self.unwrap(wire)?;
                Some(own)
            }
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
pub enum LinkEvent<'a> {
    Stream { token: u32, data: &'a [u8] },
    Data { seq: u32, data: &'a [u8] },
    Keepalive,
    ProbeReq { round: u32, specs: Vec<ProbeSpec> },
    Probe { round: u32, wire_size: usize },
    Kem(pq::KemFrame),
    None,
}

/// Result of opening and processing an incoming authenticated data packet.
#[derive(Debug)]
pub struct OpenOutcome<'a> {
    pub event: LinkEvent<'a>,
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
    /// Set when the peer declared a newer `FIELD_CARRY` `(carry_count, alone)`.
    pub declared_carry: Option<(u8, bool)>,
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
    unanswered_since: Option<Instant>,
}

struct PathState {
    estimator: Arc<Estimator>,
    rx: Mutex<RxState>,
    active: AtomicBool,
    /// How many more datagrams of this path's flow are to be short ([`Link::grows_from`]).
    young: AtomicU32,
}

/// What tells the rest of the numbers of a [`FIELD_BRIEF`].
#[derive(Default)]
struct BriefState {
    /// The peer's clock as it last said it, and when that was.
    clock: Option<(u64, Instant)>,
    missing: [u64; MAX_PATHS],
    reached: [u64; MAX_PATHS],
}

struct Declarations {
    peer_decl_vers: [Option<u16>; N_DECL],
    sizes_ver: u16,
    ports_ver: u16,
    carry_ver: u16,
    pending_sizes: Option<(u16, Window, u16)>,
    pending_ports: Option<(u16, Vec<u16>)>,
    pending_carry: Option<(u16, u8)>,
    seen_queue: VecDeque<(u8, u16)>,
}

impl Declarations {
    fn queue_seen(&mut self, tag: u8, ver: u16) {
        if let Some(existing) = self.seen_queue.iter_mut().find(|(t, _)| *t == tag) {
            existing.1 = ver;
        } else {
            self.seen_queue.push_back((tag, ver));
        }
    }
}

/// The number nearest to `by` whose last `bits` bits are those of `low`.
fn nearest(by: u64, low: u64, bits: u32) -> u64 {
    let half = 1u64 << (bits - 1);
    let from = by.wrapping_sub(half);
    from.wrapping_add(low.wrapping_sub(from) & (2 * half - 1))
}

fn is_newer_ver(ver: u16, prev: Option<u16>) -> bool {
    match prev {
        None => true,
        Some(p) => (ver.wrapping_sub(p) as i16) > 0,
    }
}

pub(crate) fn default_sizing(max_udp_payload: usize, shaper_ov: usize) -> sizing::Params {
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
    path_shapers: Vec<RwLock<WireShaper>>,
    paths: Vec<PathState>,
    sizing: Mutex<sizing::Params>,
    on_report: Mutex<Option<ReportCallback>>,
    decls: Mutex<Declarations>,
    /// Peer-declared report interval in nanoseconds (0 = default [`DEFAULT_REPORT_EVERY`]).
    peer_report_every_ns: AtomicU64,
    /// True until the peer acknowledges our `FIELD_REPORTS_WANTED` declaration.
    want_reports_unacked: AtomicBool,
    /// Minimum wire length for the first standalone packet on each path (`PadWords`).
    pad_words: AtomicUsize,
    /// Bitmask of paths awaiting their initial `pad_words` standalone packet.
    greet_mask: AtomicU32,
    /// `path + 1` of a FakeTCP path standing apart from UDP paths (`0` = none).
    apart_path: AtomicI32,
    /// Whether traffic should use `apart_path` exclusively (`CarryAlone`).
    alone: AtomicBool,
    brief: Mutex<BriefState>,
    /// Longest datagram under the QUIC look (`0` = no limit), and whether that is
    /// for good and not only for the first of a flow.
    look_most: AtomicUsize,
    look_always: AtomicBool,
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
        let max_wire = mtu.clamp(
            DATA_OVERHEAD + shaper_ov + STREAM_HDR + 1,
            sizing::MAX_UDP_PAYLOAD,
        );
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
                    unanswered_since: None,
                }),
                active: AtomicBool::new(i == 0),
                young: AtomicU32::new(0),
            });
        }

        let mut path_shapers = Vec::with_capacity(MAX_PATHS);
        for _ in 0..MAX_PATHS {
            path_shapers.push(RwLock::new(shaper.clone()));
        }

        Self {
            session,
            shaper,
            path_shapers,
            paths,
            sizing: Mutex::new(sizing_params),
            on_report: Mutex::new(None),
            decls: Mutex::new(Declarations {
                peer_decl_vers: [None; N_DECL],
                sizes_ver: 0,
                ports_ver: 0,
                carry_ver: 0,
                pending_sizes: None,
                pending_ports: None,
                pending_carry: None,
                seen_queue: VecDeque::new(),
            }),
            peer_report_every_ns: AtomicU64::new(0),
            want_reports_unacked: AtomicBool::new(true),
            pad_words: AtomicUsize::new(0),
            greet_mask: AtomicU32::new(0),
            apart_path: AtomicI32::new(0),
            alone: AtomicBool::new(false),
            brief: Mutex::new(BriefState::default()),
            look_most: AtomicUsize::new(0),
            look_always: AtomicBool::new(false),
        }
    }

    /// Under the QUIC look, sends no datagram longer than `most` bytes, as a browser does.
    pub fn never_longer(&self, most: usize) {
        self.look_always.store(true, Ordering::Release);
        self.look_most.store(most, Ordering::Release);
    }

    /// Under the QUIC look, begins each flow with a hundred or so datagrams of at most
    /// `most` bytes, as a site that finds out how long they may be.
    pub fn grows_from(&self, most: usize) {
        self.look_most.store(most, Ordering::Release);
        self.flow_begins(0);
    }

    /// `path` goes on by another flow from now on.
    pub fn flow_begins(&self, path: u8) {
        let idx = (path as usize).min(MAX_PATHS - 1);
        let n = LOOK_GROWS_AFTER + OsRng.next_u32() % LOOK_GROWS_AFTER;
        self.paths[idx].young.store(n, Ordering::Release);
    }

    /// The longest datagram that may go on a path now, of `max_wire` that it takes.
    fn wire_limit(&self, path_idx: usize, max_wire: usize) -> usize {
        let most = self.look_most.load(Ordering::Acquire);
        if most == 0
            || !matches!(
                *self.path_shapers[path_idx].read(),
                WireShaper::QuicShort(_)
            )
            || (!self.look_always.load(Ordering::Acquire)
                && self.paths[path_idx].young.load(Ordering::Acquire) == 0)
        {
            return max_wire;
        }
        max_wire.min(most)
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    pub fn shaper(&self) -> &WireShaper {
        &self.shaper
    }

    /// Overrides the [`WireShaper`] used on `path` (for multi-wire sessions mixing UDP and FakeTCP).
    pub fn set_path_shaper(&self, path: u8, shaper: WireShaper) {
        let idx = (path as usize).min(MAX_PATHS - 1);
        *self.path_shapers[idx].write() = shaper;
        let params = *self.sizing.lock();
        self.set_sizing(params);
    }

    /// Returns a clone of the [`WireShaper`] configured for `path`.
    pub fn path_shaper(&self, path: u8) -> WireShaper {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.path_shapers[idx].read().clone()
    }

    fn max_shaper_overhead(&self) -> usize {
        let mut max_ov = self.shaper.overhead();
        for ps in &self.path_shapers {
            max_ov = max_ov.max(ps.read().overhead());
        }
        max_ov
    }

    fn path_overhead(&self, path_idx: usize) -> usize {
        DATA_OVERHEAD
            + self.path_shapers[path_idx.min(MAX_PATHS - 1)]
                .read()
                .overhead()
    }

    /// Enables or disables `path` individually without touching other path slots.
    pub fn set_path_active(&self, path: u8, active: bool) {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.paths[idx].active.store(active, Ordering::Release);
        if active
            && self.pad_words.load(Ordering::Acquire) > 0
            && matches!(*self.path_shapers[idx].read(), WireShaper::QuicShort(_))
        {
            self.greet_mask
                .fetch_or(1u32 << (idx.min(31)), Ordering::AcqRel);
        }
    }

    /// Total wire bytes authenticated across all paths of this session.
    pub fn total_rx_bytes(&self) -> u64 {
        self.paths.iter().map(|ps| ps.rx.lock().bytes).sum()
    }

    /// Total authenticated packet count received on `path`.
    pub fn path_rx_packets(&self, path: u8) -> u64 {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.paths[idx].rx.lock().packets
    }

    /// Reports whether non-KEM frames are permitted on this session.
    pub fn is_ready(&self) -> bool {
        !self.session.has_cap(CAP_PQ) || self.session.is_upgraded()
    }

    /// Activates paths `0..n.clamp(1, MAX_PATHS)`.
    pub fn set_active_paths(&self, n: usize) {
        let count = n.clamp(1, MAX_PATHS);
        let mut greet = 0u32;
        for (i, ps) in self.paths.iter().enumerate() {
            let open = i < count;
            ps.active.store(open, Ordering::Release);
            if open && i > 0 {
                greet |= 1u32 << i;
            }
        }
        if self.pad_words.load(Ordering::Acquire) > 0 && greet != 0 {
            self.greet_mask.fetch_or(greet, Ordering::AcqRel);
        }
    }

    /// Configures minimum wire size for the first standalone control packet on each path
    /// (`73` bytes on client / `250..=500` bytes on server under QUIC mimicry).
    pub fn set_pad_words(&self, n: usize) {
        self.pad_words.store(n, Ordering::Release);
        if n > 0 {
            self.greet_mask.fetch_or(1, Ordering::AcqRel);
        }
    }

    fn take_greeting(&self, path: u8) -> usize {
        let bit = 1u32 << (path.min(31));
        if (self.greet_mask.fetch_and(!bit, Ordering::AcqRel) & bit) != 0 {
            self.pad_words.load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// Marks `path` (typically a FakeTCP flow on a dual-wire `auto` server) as standing apart
    /// from UDP paths, carrying traffic only when `alone` is true or no other path is active.
    pub fn set_apart(&self, path: Option<u8>, alone: bool) {
        let encoded = path.map_or(0, |p| i32::from(p) + 1);
        self.apart_path.store(encoded, Ordering::Release);
        self.alone.store(alone, Ordering::Release);
    }

    /// Switches whether traffic prefers the path standing apart (`true`) or normal paths (`false`).
    pub fn set_alone(&self, alone: bool) {
        self.alone.store(alone, Ordering::Release);
    }

    /// Reports whether `path` is currently marked as standing apart.
    pub fn is_apart(&self, path: u8) -> bool {
        self.apart_path.load(Ordering::Acquire) == i32::from(path) + 1
    }

    /// Returns the path currently standing apart, if any.
    pub fn apart_path(&self) -> Option<u8> {
        let enc = self.apart_path.load(Ordering::Acquire);
        (enc > 0).then(|| (enc - 1) as u8)
    }

    /// Reports whether `path` is active.
    pub fn is_path_active(&self, path: u8) -> bool {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.paths[idx].active.load(Ordering::Acquire)
    }

    /// Since when nothing was heard of what went on `path`; `None` if something was.
    pub fn quiet_since(&self, path: u8) -> Option<Instant> {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.paths[idx].rx.lock().unanswered_since
    }

    /// Reports whether traffic sent on `path` has gone unanswered for at least `threshold`.
    pub fn path_silent(&self, path: u8, now: Instant, threshold: Duration) -> bool {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.paths[idx]
            .rx
            .lock()
            .unanswered_since
            .is_some_and(|since| now.saturating_duration_since(since) >= threshold)
    }

    /// Returns the estimator for `path` (clamped to `0..MAX_PATHS`).
    pub fn path_estimator(&self, path: u8) -> Arc<Estimator> {
        let idx = (path as usize).min(MAX_PATHS - 1);
        Arc::clone(&self.paths[idx].estimator)
    }

    /// Selects the active path with the lowest observed loss, honoring `apart` / `alone`.
    pub fn active_path(&self) -> u8 {
        let apart_enc = self.apart_path.load(Ordering::Acquire);
        let apart_idx = (apart_enc > 0).then(|| (apart_enc - 1) as usize);
        if let Some(ap) = apart_idx
            && ap < self.paths.len()
            && self.paths[ap].active.load(Ordering::Acquire)
            && self.alone.load(Ordering::Acquire)
        {
            return ap as u8;
        }

        let mut best_path: Option<u8> = None;
        let mut best_loss = f64::INFINITY;
        let mut any_sampled = false;

        for (i, ps) in self.paths.iter().enumerate() {
            if !ps.active.load(Ordering::Acquire) || apart_idx == Some(i) {
                continue;
            }
            let (loss, known) = ps.estimator.loss();
            if known {
                if !any_sampled || loss < best_loss {
                    any_sampled = true;
                    best_loss = loss;
                    best_path = Some(i as u8);
                }
            } else if !any_sampled && best_loss.is_infinite() {
                best_path = Some(i as u8);
                best_loss = 1.0;
            }
        }
        if let Some(p) = best_path {
            return p;
        }
        apart_idx.map_or(0, |ap| ap as u8)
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
        let shaper_ov = self.max_shaper_overhead();
        params.overhead = DATA_OVERHEAD + shaper_ov;
        params.max_wire = params.max_wire.clamp(
            DATA_OVERHEAD + shaper_ov + STREAM_HDR + 1,
            sizing::MAX_UDP_PAYLOAD,
        );
        let eff_max = params.effective_max_wire();
        *self.sizing.lock() = params;
        for (idx, ps) in self.paths.iter().enumerate() {
            let path_ov = self.path_shapers[idx].read().overhead();
            ps.estimator.sizes(eff_max.saturating_sub(path_ov));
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

    /// Queues a `FIELD_CARRY` declaration (`carry_count | flags`) until acknowledged via `FIELD_SEEN`.
    pub fn declare_carry(&self, carry: u8) {
        let mut d = self.decls.lock();
        if let Some((_, prev)) = d.pending_carry
            && prev == carry
        {
            return;
        }
        d.carry_ver = d.carry_ver.wrapping_add(1).max(1);
        let ver = d.carry_ver;
        d.pending_carry = Some((ver, carry));
    }

    /// Returns whether a report or declaration is currently owed on any path.
    pub fn report_owed(&self) -> bool {
        if self.paths.iter().any(|ps| ps.rx.lock().report_owed) {
            return true;
        }
        let d = self.decls.lock();
        !d.seen_queue.is_empty()
            || d.pending_sizes.is_some()
            || d.pending_ports.is_some()
            || d.pending_carry.is_some()
    }

    /// Wire overhead added around a stream-layer packet (crypto + shaper + `FRAME_STREAM` header).
    pub fn stream_overhead(&self) -> usize {
        DATA_OVERHEAD + self.max_shaper_overhead() + STREAM_HDR
    }

    /// Maximum stream-layer packet size that fits inside one UDP datagram with room for fields.
    pub fn max_stream_payload(&self) -> usize {
        let max_wire = self.sizing.lock().effective_max_wire();
        let path_idx = (self.active_path() as usize).min(MAX_PATHS - 1);
        self.wire_limit(path_idx, max_wire)
            .saturating_sub(self.stream_overhead() + FIELDS_RESERVE)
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

        let room = self.room_behind_on(path_idx, plain.len());
        let fields_start = plain.len();
        let has_fields = self.append_pending_fields(&mut plain, room, now, true, Some(path_idx));

        // Drop-window evasion: pad with zero bytes before trailing fields so the
        // receiver ignores them after decoding `FRAME_STREAM`'s explicit length.
        let params = *self.sizing.lock();
        let cur_wire = self.path_overhead(path_idx) + plain.len();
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

    /// Seals one `FRAME_PROBEREQ` frame requesting padded probe replies on the active path.
    pub fn seal_probe_req(&self, round: u32, specs: &[ProbeSpec], now: Instant) -> Result<Vec<u8>> {
        self.seal_probe_req_on(self.active_path(), round, specs, now)
    }

    /// Seals one `FRAME_PROBEREQ` frame on an explicit `path`.
    pub fn seal_probe_req_on(
        &self,
        path: u8,
        round: u32,
        specs: &[ProbeSpec],
        now: Instant,
    ) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let count = specs.len().min(u8::MAX as usize);
        let mut plain = Vec::with_capacity(PROBEREQ_HDR + count * 3);
        plain.push(FRAME_PROBEREQ);
        plain.extend_from_slice(&round.to_be_bytes());
        plain.push(count as u8);
        for spec in &specs[..count] {
            plain.extend_from_slice(&spec.size.to_be_bytes());
            plain.push(spec.count);
        }
        self.seal_plain(path_idx as u8, &plain, true, now)
    }

    /// Seals one `FRAME_PROBE` datagram padded to `target_wire_size` wire bytes on the active path.
    pub fn seal_probe(&self, round: u32, target_wire_size: usize, now: Instant) -> Result<Vec<u8>> {
        self.seal_probe_on(self.active_path(), round, target_wire_size, now)
    }

    /// Seals one `FRAME_PROBE` datagram on an explicit `path` using that path's shaper overhead.
    pub fn seal_probe_on(
        &self,
        path: u8,
        round: u32,
        target_wire_size: usize,
        now: Instant,
    ) -> Result<Vec<u8>> {
        if !self.is_ready() {
            bail!("link: session awaiting PQ upgrade");
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let overhead = self.path_overhead(path_idx);
        let target_plain = target_wire_size
            .min(sizing::MAX_UDP_PAYLOAD)
            .saturating_sub(overhead)
            .max(PROBE_HDR);
        let mut plain = vec![0u8; target_plain];
        plain[0] = FRAME_PROBE;
        plain[1..5].copy_from_slice(&round.to_be_bytes());
        plain[5..7]
            .copy_from_slice(&(target_wire_size.min(u16::MAX as usize) as u16).to_be_bytes());
        self.seal_plain(path_idx as u8, &plain, true, now)
    }

    /// Builds and seals a standalone `FRAME_NONE` report packet if any path owes
    /// a report or any declaration/seen reply is pending.
    pub fn seal_report(&self, now: Instant) -> Result<Option<Vec<u8>>> {
        self.seal_report_on(self.active_path(), now)
    }

    /// Seals standalone `FRAME_NONE` packets on every path that currently owes a report,
    /// falling back to `active_path()` when only declarations or `FIELD_SEEN` replies are pending.
    pub fn seal_owed_reports(&self, now: Instant) -> Result<Vec<(u8, Vec<u8>)>> {
        if !self.is_ready() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for idx in 0..MAX_PATHS {
            let owes = {
                let rx = self.paths[idx].rx.lock();
                rx.report_owed && rx.packets > 0
            };
            if owes && let Some(pkt) = self.seal_report_on(idx as u8, now)? {
                out.push((idx as u8, pkt));
            }
        }
        if out.is_empty() && self.report_owed() {
            let p = self.active_path();
            if let Some(pkt) = self.seal_report_on(p, now)? {
                out.push((p, pkt));
            }
        }
        Ok(out)
    }

    /// Like [`Link::seal_report`] on an explicit `path`, applying first-packet greeting padding
    /// and drop-window lifting when configured.
    pub fn seal_report_on(&self, path: u8, now: Instant) -> Result<Option<Vec<u8>>> {
        if !self.is_ready() {
            return Ok(None);
        }
        let path_idx = (path as usize).min(MAX_PATHS - 1);
        let mut plain = Vec::with_capacity(1 + FIELDS_RESERVE + 140);
        plain.push(FRAME_NONE);

        let params = *self.sizing.lock();
        let overhead = self.path_overhead(path_idx);
        let max_room = params.max_wire.saturating_sub(overhead + 3);
        let fields_start = plain.len();
        if !self.append_pending_fields(&mut plain, max_room, now, false, Some(path_idx)) {
            return Ok(None);
        }

        let least = self.take_greeting(path_idx as u8);
        let mut cur_wire = overhead + plain.len();
        let mut pad = least.saturating_sub(cur_wire);
        cur_wire += pad;
        if let Some(target_wire) = params.pad_wire_len(cur_wire) {
            pad += target_wire.saturating_sub(cur_wire);
        }
        if pad > 0 {
            plain.splice(fields_start..fields_start, std::iter::repeat_n(0u8, pad));
        }

        Ok(Some(self.seal_plain(path_idx as u8, &plain, true, now)?))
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

        let least = self.take_greeting(path_idx as u8);
        let overhead = self.path_overhead(path_idx);
        let pad = least.saturating_sub(overhead + 1);
        if pad > 0 {
            plain.resize(1 + pad, 0);
        }

        let room = self.room_behind_on(path_idx, plain.len());
        self.append_pending_fields(&mut plain, room, now, false, Some(path_idx));

        self.seal_plain(path_idx as u8, &plain, true, now)
    }

    /// Unwraps the outer [`WireShaper`], opens the AEAD session packet, updates reception
    /// state and path estimator, and returns the decoded [`LinkEvent`].
    pub fn open_packet<'a>(
        &self,
        wire: &'a mut [u8],
        own: &'a mut Vec<u8>,
        now: Instant,
    ) -> Result<OpenOutcome<'a>> {
        let wire_size = wire.len();
        let inner = self
            .shaper
            .unwrap_with(wire, own)
            .ok_or_else(|| anyhow::anyhow!("link: shaped packet too short"))?;
        self.open_inner(inner, wire_size, now)
    }

    /// Like [`Link::open_packet`], with the [`WireShaper`] configured for `path`.
    pub fn open_packet_on_path<'a>(
        &self,
        path: u8,
        wire: &'a mut [u8],
        own: &'a mut Vec<u8>,
        now: Instant,
    ) -> Result<OpenOutcome<'a>> {
        let idx = (path as usize).min(MAX_PATHS - 1);
        let wire_size = wire.len();
        let inner = self.path_shapers[idx]
            .read()
            .unwrap_with(wire, own)
            .ok_or_else(|| anyhow::anyhow!("link: shaped packet too short"))?;
        self.open_inner(inner, wire_size, now)
    }

    /// Opens an already-unwrapped data packet (useful on multi-user servers that already
    /// unwrapped it to identify the session), with an explicit outer wire overhead
    /// (`recv_overhead`) for multi-wire servers where UDP and FakeTCP paths carry different
    /// shapers.
    pub fn open_unwrapped<'a>(
        &self,
        inner: &'a mut [u8],
        recv_overhead: usize,
        now: Instant,
    ) -> Result<OpenOutcome<'a>> {
        let wire_size = recv_overhead.saturating_add(inner.len());
        self.open_inner(inner, wire_size, now)
    }

    fn open_inner<'a>(
        &self,
        packet: &'a mut [u8],
        wire_size: usize,
        now: Instant,
    ) -> Result<OpenOutcome<'a>> {
        let (path, ctr, len) = self.session.open_in_place(packet)?;
        let packet: &'a [u8] = packet;
        let pt = &packet[HEADER_SIZE..HEADER_SIZE + len];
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
            (pt, &[][..])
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
            rx.unanswered_since = None;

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
        let mut declared_carry: Option<(u8, bool)> = None;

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

                if (FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag) && val.len() >= 2 {
                    let ver = u16::from_be_bytes([val[0], val[1]]);
                    let slot = (tag - FIELD_DECL_LO) as usize;
                    let is_new = {
                        let mut d = self.decls.lock();
                        let newer = is_newer_ver(ver, d.peer_decl_vers[slot]);
                        if newer {
                            d.peer_decl_vers[slot] = Some(ver);
                        }
                        let ack_ver = d.peer_decl_vers[slot].unwrap_or(ver);
                        d.queue_seen(tag, ack_ver);
                        newer
                    };
                    if is_new || frame_type == FRAME_NONE {
                        seen_reply_needed = true;
                    }
                    if is_new {
                        let body_val = &val[2..];
                        match tag {
                            FIELD_SIZES if body_val.len() >= 6 => {
                                let low = u16::from_be_bytes([body_val[0], body_val[1]]);
                                let high = u16::from_be_bytes([body_val[2], body_val[3]]);
                                let largest = u16::from_be_bytes([body_val[4], body_val[5]]);
                                declared_sizes = Some((
                                    Window {
                                        lo: low as usize,
                                        hi: high as usize,
                                    },
                                    largest,
                                ));
                            }
                            FIELD_CARRY if !body_val.is_empty() => {
                                let raw = body_val[0];
                                let count = raw & !(CARRY_ALONE | CARRY_FEW);
                                let alone = (raw & CARRY_ALONE) != 0;
                                declared_carry = Some((count, alone));
                            }
                            FIELD_PORTS if body_val.len().is_multiple_of(2) => {
                                let mut ports = Vec::with_capacity(body_val.len() / 2);
                                for chunk in body_val.chunks_exact(2) {
                                    let p = u16::from_be_bytes([chunk[0], chunk[1]]);
                                    if p != 0 && ports.len() < MAX_PORTS {
                                        ports.push(p);
                                    }
                                }
                                if !ports.is_empty() {
                                    declared_ports = Some(ports);
                                }
                            }
                            FIELD_REPORTS_WANTED if body_val.len() >= 4 => {
                                let interval_us =
                                    u32::from_be_bytes(body_val[..4].try_into().unwrap());
                                if interval_us > 0 {
                                    let clamped_ns = (interval_us as u64)
                                        .saturating_mul(1_000)
                                        .clamp(1_000_000, 250_000_000);
                                    self.peer_report_every_ns
                                        .store(clamped_ns, Ordering::Release);
                                }
                            }
                            _ => {}
                        }
                    }
                    continue;
                }

                match tag {
                    FIELD_REPORT if val.len() >= ACK_LEN => {
                        let rep_path = (val[0] as usize).min(MAX_PATHS - 1);
                        let ack_ctr = u64::from_be_bytes(val[1..9].try_into().unwrap());
                        let packets = u64::from_be_bytes(val[9..17].try_into().unwrap());
                        let bytes = u64::from_be_bytes(val[17..25].try_into().unwrap());
                        let recv_at_us = u64::from_be_bytes(val[25..33].try_into().unwrap());
                        let hold_us = u32::from_be_bytes(val[33..37].try_into().unwrap());
                        self.on_peer_report(
                            rep_path, ack_ctr, packets, bytes, recv_at_us, hold_us, now,
                        );
                        got_report = true;
                    }
                    FIELD_BRIEF if val.len() >= BRIEF_LEN => {
                        got_report |= self.on_brief_report(val, now);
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
                                FIELD_CARRY => {
                                    if let Some((pv, _)) = d.pending_carry
                                        && pv == dver
                                    {
                                        d.pending_carry = None;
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
                    data: &body[STREAM_HDR..STREAM_HDR + n],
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
                    data: &body[DATA_HDR..DATA_HDR + n],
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
            declared_carry,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn on_peer_report(
        &self,
        path: usize,
        ctr: u64,
        packets: u64,
        bytes: u64,
        recv_at_us: u64,
        hold_us: u32,
        now: Instant,
    ) {
        if path >= MAX_PATHS || !self.session.was_sent(path as u8, ctr) {
            return;
        }
        let (_, _, number) = parse_counter(ctr);
        self.paths[path].estimator.on_ack(
            Ack {
                ctr,
                number,
                packets,
                bytes,
                recv_at: Duration::from_micros(recv_at_us),
                hold: Duration::from_micros(u64::from(hold_us)),
            },
            now,
        );
    }

    /// Takes a report in its short form: the counter's rest is known by what went on
    /// the path, that of the packets by how many were missing by the report before,
    /// of the bytes by that report, and of the peer's clock by the time since.
    fn on_brief_report(&self, val: &[u8], now: Instant) -> bool {
        let u24 = |i: usize| u32::from_be_bytes([0, val[i], val[i + 1], val[i + 2]]);
        let path = val[0] as usize;
        if path >= MAX_PATHS {
            return false;
        }
        let Some(ctr) = self.session.sent_counter(path as u8, u24(1)) else {
            return false;
        };
        let (_, _, number) = parse_counter(ctr);
        let bytes_low = u32::from_be_bytes([val[7], val[8], val[9], val[10]]);
        // At its most it is for longer than it can say, and nothing is measured by it.
        let hold = match u24(14) {
            0xff_ffff => u32::MAX,
            hold => hold,
        };
        let (packets, bytes, recv_at) = {
            let mut b = self.brief.lock();
            let packets = nearest(number.wrapping_sub(b.missing[path]), u24(4).into(), 24);
            let bytes = nearest(b.reached[path], bytes_low.into(), 32);
            b.missing[path] = number.wrapping_sub(packets);
            b.reached[path] = b.reached[path].max(bytes);
            // Where the peer's zero is does not matter.
            let (said, at) = b.clock.unwrap_or((1 << 32, now));
            let then = said.saturating_add(now.saturating_duration_since(at).as_micros() as u64);
            if hold == u32::MAX {
                b.clock.get_or_insert((said, at));
                (packets, bytes, nearest(then, u24(11).into(), 24))
            } else {
                let held = u64::from(hold);
                let recv_at = nearest(then.wrapping_sub(held), u24(11).into(), 24);
                b.clock = Some((recv_at.wrapping_add(held), now));
                (packets, bytes, recv_at)
            }
        };
        self.on_peer_report(path, ctr, packets, bytes, recv_at, hold, now);
        true
    }

    fn effective_report_interval(&self) -> Duration {
        let peer_ns = self.peer_report_every_ns.load(Ordering::Acquire);
        if peer_ns > 0 {
            Duration::from_nanos(peer_ns).min(DEFAULT_REPORT_EVERY)
        } else {
            DEFAULT_REPORT_EVERY
        }
    }

    fn room_behind_on(&self, path_idx: usize, plain_len: usize) -> usize {
        let params = *self.sizing.lock();
        let overhead = self.path_overhead(path_idx);
        let mut room = self
            .wire_limit(path_idx, params.max_wire)
            .saturating_sub(overhead + plain_len + 2);
        if params.win.is_active() && overhead + plain_len < params.win.lo {
            room = room.min(params.win.lo.saturating_sub(overhead + plain_len + 3));
        }
        room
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

        // 3.5. Send pending FIELD_CARRY declaration if room permits.
        let pending_carry = {
            let d = self.decls.lock();
            d.pending_carry
        };
        if let Some((ver, carry)) = pending_carry
            && appended + CARRY_TLV_LEN <= room
        {
            ensure_started(plain, &mut fields_start);
            plain.push(FIELD_CARRY);
            plain.push(3);
            plain.extend_from_slice(&ver.to_be_bytes());
            plain.push(carry);
            appended += CARRY_TLV_LEN;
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
        let brief = self.session.has_cap(CAP_BRIEF);
        let report_len = if brief { 2 + BRIEF_LEN } else { REPORT_TLV_LEN };
        if appended + report_len <= room {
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
                        idx as u8, rx.top_ctr, rx.packets, rx.bytes, recv_at_us, hold_us,
                    ))
                } else {
                    None
                }
            };

            if let Some(pref) = preferred_path {
                chosen = check_path(pref);
            } else {
                for idx in 0..MAX_PATHS {
                    if let Some(rep) = check_path(idx) {
                        chosen = Some(rep);
                        break;
                    }
                }
            }

            if let Some((rep_path, ctr, packets, bytes, recv_at_us, hold_us)) = chosen {
                ensure_started(plain, &mut fields_start);
                if brief {
                    plain.push(FIELD_BRIEF);
                    plain.push(BRIEF_LEN as u8);
                    plain.push(rep_path);
                    plain.extend_from_slice(&ctr.to_be_bytes()[5..]);
                    plain.extend_from_slice(&packets.to_be_bytes()[5..]);
                    plain.extend_from_slice(&bytes.to_be_bytes()[4..]);
                    plain.extend_from_slice(&recv_at_us.to_be_bytes()[5..]);
                    plain.extend_from_slice(&hold_us.min(0xff_ffff).to_be_bytes()[1..]);
                } else {
                    plain.push(FIELD_REPORT);
                    plain.push(ACK_LEN as u8);
                    plain.push(rep_path);
                    plain.extend_from_slice(&ctr.to_be_bytes());
                    plain.extend_from_slice(&packets.to_be_bytes());
                    plain.extend_from_slice(&bytes.to_be_bytes());
                    plain.extend_from_slice(&recv_at_us.to_be_bytes());
                    plain.extend_from_slice(&hold_us.to_be_bytes());
                }
                appended += report_len;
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
        let wire = self.path_shapers[idx].read().wrap(&sealed);
        {
            let mut rx = self.paths[idx].rx.lock();
            if rx.unanswered_since.is_none() {
                rx.unanswered_since = Some(now);
            }
        }
        if wire.len() >= LOOK_LONG {
            let _ = self.paths[idx]
                .young
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        }
        self.paths[idx]
            .estimator
            .on_send(ctr, wire.len(), filler, now);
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

    // What is opened refers to the packet: in memory that stays until the test is over.
    fn own(packet: &[u8]) -> &'static mut [u8] {
        packet.to_vec().leak()
    }

    fn own_vec() -> &'static mut Vec<u8> {
        Box::leak(Box::default())
    }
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

        let pkt = client
            .seal_stream(0x1234_5678, b"hello", false, t0)
            .unwrap();
        let out = server
            .open_packet(own(&pkt), own_vec(), t0 + Duration::from_millis(10))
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
            .open_packet(own(&report), own_vec(), t0 + Duration::from_millis(22))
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
        let s_out = server.open_packet(own(&c_rep), own_vec(), t0).unwrap();
        assert_eq!(s_out.declared_sizes, Some((win, 1400)));
        assert!(s_out.report_due);

        let s_rep = server
            .seal_report(t0)
            .unwrap()
            .expect("seen + ports report");
        let c_out = client.open_packet(own(&s_rep), own_vec(), t0).unwrap();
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
        match server.open_packet(own(&req), own_vec(), t0).unwrap().event {
            LinkEvent::ProbeReq { round, specs: got } => {
                assert_eq!(round, 7);
                assert_eq!(got, specs);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let probe = server.seal_probe(7, 1024, t0).unwrap();
        assert_eq!(probe.len(), 1024);
        match client
            .open_packet(own(&probe), own_vec(), t0)
            .unwrap()
            .event
        {
            LinkEvent::Probe { round, wire_size } => {
                assert_eq!(round, 7);
                assert_eq!(wire_size, 1024);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let carried = client.seal_data(0, 42, b"outer-carry", t0).unwrap();
        match server
            .open_packet(own(&carried), own_vec(), t0)
            .unwrap()
            .event
        {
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
            let ev = server.open_packet(own(&wire), own_vec(), t0).unwrap().event;
            let LinkEvent::Kem(kf) = ev else {
                panic!("expected KEM frame");
            };
            let replies = resp.on_frame(&server, &kf, t0).unwrap();
            for rwire in replies {
                let rev = client
                    .open_packet(own(&rwire), own_vec(), t0)
                    .unwrap()
                    .event;
                let LinkEvent::Kem(rkf) = rev else {
                    panic!("expected KEM reply");
                };
                init.on_frame(&rkf).unwrap();
            }
        }
        assert!(client.is_ready());
        assert!(server.is_ready());

        let wire = client.seal_stream(1, b"after-pq", false, t0).unwrap();
        match server.open_packet(own(&wire), own_vec(), t0).unwrap().event {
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

        match server.open_packet(own(&wire), own_vec(), t0).unwrap().event {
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

    #[test]
    fn reports_stay_on_requesting_path_under_apart_and_alone() {
        let (client, server) = make_pair(false);
        let t0 = Instant::now();

        // Acknowledge initial declarations on path 0 first so only path-specific reports remain.
        let init0 = client.seal_keepalive_on(0, true, t0).unwrap();
        let _ = server
            .open_packet_on_path(0, own(&init0), own_vec(), t0)
            .unwrap();
        let rep0 = server.seal_report_on(0, t0).unwrap().unwrap();
        let _ = client
            .open_packet_on_path(0, own(&rep0), own_vec(), t0)
            .unwrap();

        // Scenario A: server has FakeTCP path 0 apart + alone (`active_path() == 0`), client probes path 1.
        server.set_apart(Some(0), true);
        assert_eq!(server.active_path(), 0);
        let ka1 = client
            .seal_keepalive_on(1, true, t0 + Duration::from_millis(20))
            .unwrap();
        let out1 = server
            .open_packet_on_path(1, own(&ka1), own_vec(), t0 + Duration::from_millis(25))
            .unwrap();
        assert_eq!(out1.path, 1);
        assert!(out1.report_due);

        // Concurrent stream traffic on path 0 must NOT steal path 1's owed report.
        let _stream0 = server
            .seal_stream_on(
                0,
                77,
                b"traffic-on-0",
                false,
                t0 + Duration::from_millis(26),
            )
            .unwrap();

        let owed = server
            .seal_owed_reports(t0 + Duration::from_millis(27))
            .unwrap();
        assert_eq!(owed.len(), 1);
        assert_eq!(owed[0].0, 1);
        let cli_out = client
            .open_packet_on_path(
                1,
                own(&owed[0].1),
                own_vec(),
                t0 + Duration::from_millis(30),
            )
            .unwrap();
        assert_eq!(cli_out.path, 1);
        assert_eq!(client.path_rx_packets(1), 1);

        // Scenario B: server has UDP path 0 active and FakeTCP path 1 apart (`alone = false`, `active_path() == 0`).
        server.set_apart(Some(1), false);
        assert_eq!(server.active_path(), 0);
        let ka_tcp = client
            .seal_keepalive_on(1, true, t0 + Duration::from_millis(50))
            .unwrap();
        let out_tcp = server
            .open_packet_on_path(1, own(&ka_tcp), own_vec(), t0 + Duration::from_millis(55))
            .unwrap();
        assert_eq!(out_tcp.path, 1);
        assert!(out_tcp.report_due);
        let rep_tcp = server
            .seal_report_on(out_tcp.path, t0 + Duration::from_millis(56))
            .unwrap()
            .expect("path 1 report must be sealed on path 1");
        let cli_tcp = client
            .open_packet_on_path(1, own(&rep_tcp), own_vec(), t0 + Duration::from_millis(60))
            .unwrap();
        assert_eq!(cli_tcp.path, 1);
        assert_eq!(client.path_rx_packets(1), 2);
    }

    #[test]
    fn probereq_and_probe_use_explicit_path_and_heterogeneous_shaper_overhead() {
        let psk = Psk::from_raw([0x66; 32]);
        let caps = CAP_STREAM | CAP_DATAGRAM;
        let init = client_hello(&psk, caps).unwrap();
        let cache = ReplayCache::new();
        let (resp, srv_sess) = cache.accept_init(&psk, &init.bytes, caps).unwrap();
        let cli_sess = init.state.finish(&resp).unwrap();

        let cli_quic = WireShaper::QuicShort(Arc::new(ShortHeader::new(&psk, true)));
        let srv_quic = WireShaper::QuicShort(Arc::new(ShortHeader::new(&psk, false)));
        let tls_shaper = WireShaper::TlsRecord(Arc::new(RecordShaper::new(&psk)));
        let params = default_sizing(1400, 0);

        let client = Link::new_with_shaper(Arc::new(cli_sess), cli_quic, 1400, params);
        let server = Link::new_with_shaper(Arc::new(srv_sess), srv_quic, 1400, params);
        client.set_path_shaper(1, tls_shaper.clone());
        server.set_path_shaper(1, tls_shaper);

        let t0 = Instant::now();
        let specs = [ProbeSpec {
            size: 900,
            count: 1,
        }];
        let req = client.seal_probe_req_on(1, 12, &specs, t0).unwrap();
        assert_eq!(&req[..3], &[0x17, 0x03, 0x03]);
        let req_out = server
            .open_packet_on_path(1, own(&req), own_vec(), t0)
            .unwrap();
        assert_eq!(req_out.path, 1);
        assert!(matches!(
            req_out.event,
            LinkEvent::ProbeReq { round: 12, .. }
        ));

        let probe = server.seal_probe_on(req_out.path, 12, 900, t0).unwrap();
        assert_eq!(probe.len(), 900);
        assert_eq!(&probe[..3], &[0x17, 0x03, 0x03]);
        let probe_out = client
            .open_packet_on_path(1, own(&probe), own_vec(), t0)
            .unwrap();
        assert_eq!(probe_out.path, 1);
        assert!(matches!(
            probe_out.event,
            LinkEvent::Probe {
                round: 12,
                wire_size: 900
            }
        ));
    }

    #[test]
    fn short_reports_say_what_long_ones_do() {
        let (client, server) = make_pair_with_caps(false, CAP_STREAM | CAP_BRIEF);
        let mut now = Instant::now();
        let mut arrived = 0u64;
        for n in 0..400u32 {
            now += Duration::from_millis(1);
            let wire = client.seal_stream(7, &[1; 900], false, now).unwrap();
            if n % 10 == 3 {
                continue; // lost
            }
            arrived += 1;
            let seen = server
                .open_packet(own(&wire), own_vec(), now + Duration::from_millis(20))
                .unwrap()
                .event;
            assert!(matches!(seen, LinkEvent::Stream { .. }));
            if n % 16 == 0 {
                server.report_now(false);
                let held = now + Duration::from_millis(23);
                let report = server.seal_report_on(0, held).unwrap().unwrap();
                assert!(report.len() < DATA_OVERHEAD + 1 + REPORT_TLV_LEN + 2);
                let back = held + Duration::from_millis(17);
                client
                    .open_packet(own(&report), own_vec(), back)
                    .unwrap()
                    .event;
                let est = client.path_estimator(0);
                assert_eq!(est.last_rtt(), Duration::from_millis(37));
                assert_eq!(est.view().delivered, server.total_rx_bytes());
            }
        }
        assert_eq!(server.path_rx_packets(0), arrived);
        let (loss, known) = client.path_estimator(0).loss();
        assert!(known && (0.08..0.12).contains(&loss), "{loss}");
    }

    #[test]
    fn numbers_are_told_by_their_last_bytes() {
        for by in [0u64, 5, 1 << 24, (1 << 40) + 3, u64::MAX - 9] {
            for off in [-(1i64 << 22), -1, 0, 1, 1 << 22] {
                let n = by.wrapping_add_signed(off);
                assert_eq!(nearest(by, n & 0xff_ffff, 24), n);
            }
        }
    }

    #[test]
    fn a_report_of_any_numbers_harms_nothing() {
        let (client, _) = make_pair(false);
        let now = Instant::now();
        for _ in 0..3 {
            client.seal_stream(7, &[1; 900], false, now).unwrap();
        }
        let at = now + Duration::from_millis(30);
        for n in [1, u64::MAX / 2, u64::MAX] {
            for ctr in [0, 1, u64::MAX] {
                client.on_peer_report(0, ctr, n, n, n, 0, at);
                client.on_peer_report(0, ctr, n, n, n, u32::MAX, at);
                let est = client.steady();
                est.offer(1 << 20, at);
                est.offer(-1, at);
                est.dry();
                assert!(est.view().window > 0);
                client.seal_stream(7, &[1; 900], false, at).unwrap();
            }
        }
    }

    #[test]
    fn datagrams_under_the_quic_look_are_as_long_as_those_of_a_browser() {
        let (client, server) = make_pair(false);
        let psk = Psk::from_raw([0x42; 32]);
        let now = Instant::now();
        let longest = |link: &Link| {
            let pkt = vec![0; link.max_stream_payload()];
            link.seal_stream(7, &pkt, false, now).unwrap().len()
        };
        client.set_path_shaper(
            0,
            WireShaper::QuicShort(Arc::new(ShortHeader::new(&psk, true))),
        );
        server.set_path_shaper(
            0,
            WireShaper::QuicShort(Arc::new(ShortHeader::new(&psk, false))),
        );
        client.never_longer(1250);
        server.grows_from(1250);
        for _ in 0..400 {
            assert!((1150..=1250).contains(&longest(&client)));
        }
        let short = (0..400).take_while(|_| longest(&server) <= 1250).count();
        assert!((90..180).contains(&short), "{short}");
        assert!(longest(&server) > 1250);
        server.flow_begins(0);
        assert!(longest(&server) <= 1250);
    }

    #[test]
    fn report_counter_must_match_sent_path() {
        let (client, _) = make_pair(false);
        let now = Instant::now();
        client.seal_stream(1, &[0x42; 500], false, now).unwrap();
        client.seal_stream(1, &[0x42; 500], false, now).unwrap();

        let at = now + Duration::from_millis(20);
        client.on_peer_report(0, 99, 1, 500, 20_000, 0, at);
        client.on_peer_report(0, u64::MAX, 1, 500, 20_000, 0, at);
        assert_eq!(client.path_estimator(0).view().fated, 0);

        let valid_ctr = client.session().sent_counter(0, 1).unwrap();
        client.on_peer_report(0, valid_ctr, 2, 1000, 20_000, 0, at);
        assert_eq!(client.path_estimator(0).view().delivered, 1000);
    }
}
