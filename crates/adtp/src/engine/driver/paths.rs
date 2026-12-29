//! One path of a connection: a 5-tuple with everything that depends on the route it takes.
//!
//! Every path numbers, acknowledges, paces and repairs its own packets, as a connection of its
//! own would. The streams above are shared: what a path loses may be sent again on any other.
//! A path can move to a new 5-tuple (port hopping, a dead route) and keeps its number space.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use crate::arq::{AckReceiver, ArqSender};
use crate::carrier::PacketCarrier;
use crate::cc::{CappedPacer, RateCap, RetxPath};
use crate::clock::Instant;
use crate::config::{
    AdtpMode, AdtpPerf, CcAlgo, CongestionConfig, FecConfig, FecPolicy, MtuConfig, Startup,
    StartupOverrides,
};
use crate::crypto::{BASE_HDR_LEN, PacketReplayWindow, path_pn, seq_of_wire_pn};
use crate::fec::FecRepair;
use crate::optimizer::PathProfileCache;
use crate::wire::Frame;

use super::super::controller::{ModeController, RxSampler};
use super::super::types::PathStats;
use super::shared::DelayTrace;

const PROBE_RETRIES: u8 = 4;
/// What a server may send to an address before it has answered, per byte received from it.
const ANTI_AMP_FACTOR: u64 = 3;
/// How long packets still in flight on a replaced 5-tuple are accepted.
const DRAIN: Duration = Duration::from_secs(6);
/// First and longest wait before the client opens another socket for a path without a route.
const REDIAL_MIN: Duration = Duration::from_secs(2);
const REDIAL_MAX: Duration = Duration::from_secs(60);
/// How long a path stays silent, while the connection is in use, before it is pinged.
const QUIET_MIN: Duration = Duration::from_secs(1);

/// Ends the reader task of a client socket with the last 5-tuple that uses it.
pub(super) struct StopReader(pub(super) watch::Sender<bool>);

impl Drop for StopReader {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// A 5-tuple.
#[derive(Clone)]
pub(super) struct Link {
    /// Which client socket. Always 0 on the server, which has one for everything.
    pub(super) local_id: u16,
    pub(super) peer: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    pub(super) _reader: Option<Arc<StopReader>>,
}

impl Link {
    fn is(&self, local_id: u16, peer: SocketAddr) -> bool {
        self.local_id == local_id && self.peer == peer
    }
}

/// A 5-tuple that has yet to prove that it works in both directions.
struct Probe {
    link: Link,
    challenge: [u8; 8],
    sent_at: Instant,
    retries: u8,
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Settings every path of a connection starts from.
pub(super) struct PathConfig {
    pub(super) epoch: Instant,
    pub(super) is_client: bool,
    /// Several paths were negotiated, so packet numbers name theirs.
    pub(super) multi: bool,
    pub(super) mode: AdtpMode,
    pub(super) dial: i8,
    pub(super) tag_len: usize,
    pub(super) fec: FecConfig,
    pub(super) startup: Startup,
    pub(super) startup_overrides: StartupOverrides,
    pub(super) cc: CongestionConfig,
    pub(super) mtu: MtuConfig,
    pub(super) perf: AdtpPerf,
    pub(super) rate_cap: Option<Arc<RateCap>>,
}

impl PathConfig {
    fn controller(&self, mtu: u16, now: Instant) -> ModeController {
        let max_payload = usize::from(mtu).saturating_sub(BASE_HDR_LEN + self.tag_len);
        let mut ctrl = match self.mode {
            AdtpMode::Fec => ModeController::new_fec(
                self.dial,
                max_payload,
                self.fec.policy,
                self.fec.max_window.min(self.perf.fec_max_window),
                self.fec.fixed_redundancy_bps,
                (
                    self.fec.recovery,
                    f64::from(self.fec.overhead_price_milli) / 1000.0,
                    self.fec.exogenous_delay_filter,
                ),
                self.perf.gf256_fec,
                self.perf.conn_window,
                now,
            ),
            AdtpMode::Retransmit => ModeController::new_retransmit(
                self.cc.algo,
                self.cc.up_bps,
                self.cc.guard_delay_ms,
                self.cc.ml_startup,
            ),
        };
        // Set the local policy before either controller consumes path history.
        match &mut ctrl {
            ModeController::Fec { optimizer, .. } => {
                optimizer.lab_is_client = self.is_client;
                optimizer.configure_startup(self.startup, self.startup_overrides);
            }
            ModeController::Retransmit { cc, .. } => {
                cc.configure_startup(self.startup, self.startup_overrides);
            }
        }
        ctrl
    }
}

pub(super) struct Path {
    pub(super) id: u8,
    multi: bool,
    pub(super) link: Link,
    /// `link` works in both directions. Before that a path carries no data.
    pub(super) validated: bool,
    /// Nothing comes back although packets are in flight. Others take over its data.
    pub(super) stalled: Option<Instant>,
    /// Silent since then, and pinged. It gets no more data until it answers.
    pub(super) doubt: Option<Instant>,
    probe: Option<Probe>,
    replaced: Vec<(Link, Instant)>,
    /// When `link` became the 5-tuple of this path.
    pub(super) link_since: Instant,
    pub(super) redial_at: Instant,
    redial_wait: Duration,
    pub(super) ping_at: Instant,
    ping_wait: Duration,
    /// Path frames bound to a 5-tuple.
    pub(super) link_queue: VecDeque<(Link, Frame)>,
    /// How many bytes must wait before this path helps the faster ones (0: it is the fastest).
    pub(super) hold: usize,

    pub(super) delays: DelayTrace,
    /// Leaves the data to others, see [`super::shared`].
    pub(super) resting: bool,
    pub(super) arq: ArqSender,
    pub(super) ack_rx: AckReceiver,
    pub(super) replay_win: PacketReplayWindow,
    pub(super) largest_rx_pn: u64,
    pub(super) pacer: CappedPacer,
    pub(super) pacer_deadline: Option<Instant>,
    pub(super) ctrl: ModeController,
    pub(super) ctrl_queue: VecDeque<Frame>,
    pub(super) pending_repairs: VecDeque<FecRepair>,
    /// Largest packet number acknowledged together with a report on stripes.
    pub(super) last_report: u64,
    /// When a packet was last added to a stripe.
    pub(super) last_piece: Instant,
    pub(super) repair_stagger_at: Option<Instant>,
    pub(super) batch_enabled: bool,
    pub(super) current_mtu: u16,
    pub(super) max_mtu: u16,
    mtu_generation: Option<u64>,
    pub(super) probe_ceiling: u16,
    /// Base MTU the path started with; PMTUD falls back to it on a suspected blackhole.
    pub(super) initial_mtu: u16,
    pub(super) mtu_blackhole_losses: u32,
    pub(super) last_pmtud_probe: Instant,
    pub(super) pmtud_probe_pn: Option<(u64, u16)>,
    pub(super) last_send: Instant,
    pub(super) spin_bit: bool,
    pub(super) peer_spin: bool,
    pub(super) ack_echo_left: u8,
    pub(super) last_rx_ack_eliciting_at: Option<Instant>,
    pub(super) packets_recv: u64,
    pub(super) fec_recovered: u64,
    /// The first packet with data on this route.
    pub(super) data_from: Option<u64>,

    /// Only the path of the handshake learns from and adds to the history of the peer's address.
    pub(super) path_cache: Option<Arc<PathProfileCache>>,
    pub(super) path_cache_hit: bool,
    pub(super) retx_generation: Option<u64>,
    pub(super) rx_sampler: Option<RxSampler>,
    /// Active Warm-Start Resume lease (`Arc::strong_count == 2` while resuming); released
    /// immediately once `!cc.is_resuming()` so concurrent pool connections can Warm-Start.
    pub(super) retx_peak: Option<Arc<RetxPath>>,
    /// ABA-safe identity token for the resumed peak (does NOT bump `strong_count`); kept
    /// alive after `retx_peak` release so `PeakProbe` decline confirmation 2+ RTTs later
    /// can still downgrade the stale peak in `PathProfileCache`.
    pub(super) retx_peak_weak: Option<Weak<RetxPath>>,
    pub(super) retx_resumed_rate: u64,
    pub(super) retx_resumed_reverse: bool,
    pub(super) retx_rtt_window_start: Instant,
    pub(super) retx_rtt_count: u64,
    pub(super) last_retx_save_rtt: u64,
    pub(super) last_cache_save_rtt: u64,
    pub(super) last_saved_samples_rtts: u64,
}

impl Path {
    pub(super) fn new(
        cfg: &PathConfig,
        id: u8,
        link: Link,
        path_cache: Option<Arc<PathProfileCache>>,
        now: Instant,
    ) -> Box<Self> {
        let mtu_generation = link.carrier.mtu_generation();
        let (initial_mtu, max_mtu) = mtu_range(cfg, &link);
        let mut ctrl = cfg.controller(initial_mtu, now);
        // Each mode uses its own history within the shared cache capacity.
        let mut path_cache_hit = false;
        let mut retx_generation = None;
        let mut retx_peak = None;
        let mut retx_peak_weak = None;
        let mut retx_resumed_rate = 0u64;
        let mut retx_resumed_reverse = false;
        if let ModeController::Retransmit {
            cc,
            cc_algo: CcAlgo::Bbr3,
        } = &mut ctrl
            && cfg.cc.warm_start
            && let Some(cache) = &path_cache
            && cache.capacity() > 0
        {
            let generation = calibox_transport::net::network_generation();
            retx_generation = Some(generation);
            if let Some(path) = cache.borrow_retx(link.peer.ip(), generation)
                && (!path.reverse || cfg.cc.rx_warm_start)
                && cc.resume(*path)
            {
                path_cache_hit = true;
                retx_peak_weak = Some(Arc::downgrade(&path));
                retx_resumed_rate = path.rate;
                retx_resumed_reverse = path.reverse;
                retx_peak = Some(path);
            }
        }
        if let ModeController::Fec {
            ref mut optimizer,
            ref mut fec_enc,
            fec_policy,
            ref mut last_redundancy_bps,
            ..
        } = ctrl
            && let Some(ref cache) = path_cache
            && cache.resume_fec(link.peer.ip(), optimizer)
        {
            path_cache_hit = true;
            if fec_policy == FecPolicy::Auto && optimizer.y() > 0.0 {
                let target_bps = (optimizer.y() * 10_000.0).round().clamp(0.0, 6500.0) as u16;
                if target_bps > 0 {
                    *last_redundancy_bps = target_bps;
                    fec_enc.set_redundancy(target_bps);
                }
            }
        }
        Box::new(Self {
            id,
            multi: cfg.multi,
            batch_enabled: link.carrier.supports_segments(),
            link,
            validated: false,
            stalled: None,
            doubt: None,
            probe: None,
            replaced: Vec::new(),
            link_since: now,
            redial_at: now + REDIAL_MIN,
            redial_wait: REDIAL_MIN,
            ping_at: now + QUIET_MIN,
            ping_wait: QUIET_MIN,
            link_queue: VecDeque::new(),
            hold: 0,
            delays: DelayTrace::new(cfg.epoch),
            resting: false,
            // The grace starts at 0 on a clean link and is raised once loss is seen.
            arq: ArqSender::new(Duration::ZERO),
            ack_rx: AckReceiver::new(cfg.perf.replay_window_packets),
            replay_win: PacketReplayWindow::new(cfg.perf.replay_window_packets),
            largest_rx_pn: 0,
            pacer: CappedPacer::new(24 * 1024, cfg.rate_cap.clone()),
            pacer_deadline: None,
            ctrl,
            ctrl_queue: VecDeque::new(),
            pending_repairs: VecDeque::new(),
            last_report: 0,
            last_piece: now,
            repair_stagger_at: None,
            current_mtu: initial_mtu,
            max_mtu,
            mtu_generation: Some(mtu_generation),
            probe_ceiling: u16::MAX,
            initial_mtu,
            mtu_blackhole_losses: 0,
            last_pmtud_probe: now,
            pmtud_probe_pn: None,
            last_send: now,
            spin_bit: false,
            peer_spin: false,
            ack_echo_left: 0,
            last_rx_ack_eliciting_at: None,
            packets_recv: 0,
            fec_recovered: 0,
            data_from: None,
            rx_sampler: (retx_generation.is_some() && cfg.cc.rx_warm_start)
                .then(RxSampler::default),
            path_cache,
            path_cache_hit,
            retx_generation,
            retx_peak,
            retx_peak_weak,
            retx_resumed_rate,
            retx_resumed_reverse,
            retx_rtt_window_start: now,
            retx_rtt_count: 0,
            last_retx_save_rtt: 0,
            last_cache_save_rtt: 0,
            last_saved_samples_rtts: 0,
        })
    }

    /// The number packet `seq` of this path is sealed with.
    #[inline]
    pub(super) fn full_pn(&self, seq: u64) -> u64 {
        if self.multi {
            path_pn(self.id, seq)
        } else {
            seq
        }
    }

    #[inline]
    pub(super) fn seq_of(&self, wire_pn: u32) -> u64 {
        seq_of_wire_pn(self.largest_rx_pn, wire_pn)
    }

    #[inline]
    pub(super) fn usable(&self) -> bool {
        self.validated && self.stalled.is_none()
    }

    /// How fit the path is to carry data. Only the fittest ones do. A path that rests has the
    /// same bottleneck as a working one, so it takes over only if that one is dead.
    fn fitness(&self) -> u8 {
        match (self.usable(), self.resting, self.doubt.is_some()) {
            (false, ..) => 0,
            (_, true, _) => 1,
            (.., true) => 2,
            _ => 3,
        }
    }

    /// Look for signs that the route died. Silence alone may be a lost burst or a busy peer, so
    /// the path is pinged first. Returns whether that stayed without an answer too.
    pub(super) fn is_dead(&mut self, now: Instant) -> bool {
        let silent = self.arq.is_silent(now);
        let timeouts = self.arq.unanswered_timeouts();
        if !self.usable() || self.resting || !(silent || timeouts > 0) {
            self.doubt = None;
            return false;
        }
        let Some(since) = self.doubt else {
            self.doubt = Some(now);
            self.ctrl_queue.push_back(Frame::Ping);
            return false;
        };
        let rtt = Duration::from_micros(self.arq.rtt.srtt_us);
        // One timeout is enough to use another path, but full queues drop a few packets in a row.
        (silent || timeouts > 2)
            && now.saturating_duration_since(since)
                >= rtt + (rtt / 2).max(Duration::from_millis(50))
    }

    pub(super) fn is_answering(&self) -> bool {
        self.usable() && self.doubt.is_none() && self.arq.unanswered_timeouts() == 0
    }

    pub(super) fn is_probing(&self) -> bool {
        self.probe.is_some()
    }

    /// The 5-tuple of this path a packet came in on.
    pub(super) fn link_of(&self, local_id: u16, src: SocketAddr) -> Option<&Link> {
        std::iter::once(&self.link)
            .chain(self.probe.as_ref().map(|p| &p.link))
            .chain(self.replaced.iter().map(|(l, _)| l))
            .find(|l| l.is(local_id, src))
    }

    /// Whether `link` may become the 5-tuple of this path: a probe that is getting nowhere may
    /// be replaced, a fresh one not.
    pub(super) fn may_probe(&self, now: Instant) -> bool {
        self.probe
            .as_ref()
            .is_none_or(|p| now.saturating_duration_since(p.sent_at) >= Duration::from_secs(1))
    }

    /// Ask for proof that `link` works, and move there once it is given.
    pub(super) fn start_probe(&mut self, link: Link, challenge: [u8; 8], now: Instant) {
        self.link_queue
            .push_back((link.clone(), Frame::PathChallenge { data: challenge }));
        self.probe = Some(Probe {
            link,
            challenge,
            sent_at: now,
            retries: 0,
            rx_bytes: 0,
            tx_bytes: 0,
        });
    }

    pub(super) fn note_rx(&mut self, link: &Link, bytes: usize, now: Instant) {
        if let Some(p) = &mut self.probe
            && p.link.is(link.local_id, link.peer)
        {
            p.rx_bytes = p.rx_bytes.saturating_add(bytes as u64);
        }
        self.ping_wait = QUIET_MIN;
        self.ping_at = now + QUIET_MIN;
    }

    /// Account for `bytes` about to go to `link`. A server must not flood an unproven address.
    pub(super) fn may_send_to(&mut self, link: &Link, bytes: usize, is_client: bool) -> bool {
        let Some(p) = &mut self.probe else {
            return true;
        };
        if is_client || !p.link.is(link.local_id, link.peer) {
            return true;
        }
        let total = p.tx_bytes.saturating_add(bytes as u64);
        if total > p.rx_bytes.saturating_mul(ANTI_AMP_FACTOR) {
            return false;
        }
        p.tx_bytes = total;
        true
    }

    /// The peer answered a challenge. Returns whether the path moved to the proven 5-tuple.
    pub(super) fn on_path_response(
        &mut self,
        data: [u8; 8],
        cfg: &PathConfig,
        now: Instant,
    ) -> bool {
        let Some(probe) = self.probe.take_if(|p| p.challenge == data) else {
            return false;
        };
        let rtt = now.saturating_duration_since(probe.sent_at);
        let new_route = self.validated && self.stalled.is_some();
        let old = std::mem::replace(&mut self.link, probe.link);
        if self.validated {
            self.replaced.push((old, now + DRAIN));
        }
        self.probe_ceiling = u16::MAX;
        self.mtu_generation = Some(self.link.carrier.mtu_generation());
        if new_route {
            self.reset_route(cfg, now);
        } else {
            self.refresh_mtu(cfg);
        }
        if (!self.validated || new_route) && probe.retries == 0 {
            self.arq.rtt.update_at(rtt.as_micros() as u64, 0, now);
        }
        self.batch_enabled = self.link.carrier.supports_segments();
        self.validated = true;
        self.stalled = None;
        self.resting = false;
        self.delays = DelayTrace::new(cfg.epoch);
        self.link_since = now;
        self.redial_wait = REDIAL_MIN;
        true
    }

    /// Forget what was learned about a route that died. The number spaces and the repair code go
    /// on, the peer keeps its half of them.
    fn reset_route(&mut self, cfg: &PathConfig, now: Instant) {
        let (initial_mtu, max_mtu) = mtu_range(cfg, &self.link);
        (self.initial_mtu, self.current_mtu) = (initial_mtu, initial_mtu);
        self.max_mtu = max_mtu;
        self.mtu_blackhole_losses = 0;
        self.pmtud_probe_pn = None;
        let mut fresh = cfg.controller(initial_mtu, now);
        if let (
            ModeController::Fec {
                fec_enc: new_enc,
                fec_dec: new_dec,
                last_redundancy_bps,
                ..
            },
            ModeController::Fec {
                fec_enc, fec_dec, ..
            },
        ) = (&mut fresh, &mut self.ctrl)
        {
            std::mem::swap(new_enc, fec_enc);
            std::mem::swap(new_dec, fec_dec);
            new_enc.set_redundancy(*last_redundancy_bps);
        }
        self.ctrl = fresh;
        self.arq.reset_route();
        self.data_from = None;
        self.pacer = CappedPacer::new(24 * 1024, cfg.rate_cap.clone());
        self.path_cache = None;
        self.rx_sampler = None;
        self.retx_generation = None;
        self.retx_peak = None;
        self.retx_peak_weak = None;
    }

    /// Repeat or give up the probe and let go of replaced 5-tuples.
    pub(super) fn on_probe_timer(&mut self, now: Instant) {
        self.replaced.retain(|(_, until)| now < *until);
        let retry = Duration::from_micros(self.arq.rtt.srtt_us.saturating_mul(2))
            .max(Duration::from_millis(250));
        let Some(p) = &mut self.probe else {
            return;
        };
        if now.saturating_duration_since(p.sent_at) < retry {
            return;
        }
        if p.retries >= PROBE_RETRIES {
            self.probe = None;
            return;
        }
        p.retries += 1;
        p.sent_at = now;
        self.link_queue
            .push_back((p.link.clone(), Frame::PathChallenge { data: p.challenge }));
    }

    /// Whether the client should open another socket for this path now.
    pub(super) fn wants_redial(&mut self, now: Instant) -> bool {
        let broken = !self.validated
            || self
                .stalled
                .is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_millis(500));
        if !broken || self.probe.is_some() || now < self.redial_at {
            return false;
        }
        self.redial_at = now + self.redial_wait;
        self.redial_wait = (self.redial_wait * 2).min(REDIAL_MAX);
        true
    }

    /// Whether to ping now: a stalled path until it answers, a quiet one ever more rarely.
    pub(super) fn wants_ping(&mut self, in_use: bool, keepalive: Duration, now: Instant) -> bool {
        if now < self.ping_at || !self.validated {
            return false;
        }
        if self.stalled.is_none() && !in_use {
            return false;
        }
        self.ping_at = now + self.ping_wait;
        self.ping_wait = (self.ping_wait * 2).min(keepalive);
        true
    }

    pub(super) fn set_stalled(&mut self, now: Instant) {
        self.stalled = Some(now);
        self.doubt = None;
        self.ping_at = now;
        self.ping_wait = Duration::from_millis(200);
        self.pending_repairs.clear();
        self.repair_stagger_at = None;
        self.pacer_deadline = None;
    }

    pub(super) fn fec_tail_at(&self) -> Option<Instant> {
        let tail = match &self.ctrl {
            ModeController::Fec { fec_enc, .. } => fec_enc.tail_at(),
            ModeController::Retransmit { .. } => None,
        };
        let stagger = (!self.pending_repairs.is_empty())
            .then_some(self.repair_stagger_at)
            .flatten();
        [tail, stagger, self.stripe_closes_at()]
            .into_iter()
            .flatten()
            .min()
    }

    /// When to stop waiting for more packets for the open stripe. This delays the repairs for its
    /// last ones by a small part of the time an answer to them would take.
    pub(super) fn stripe_closes_at(&self) -> Option<Instant> {
        match &self.ctrl {
            ModeController::Fec { stripes_tx, .. } if stripes_tx.is_open() => {
                Some(self.last_piece + Duration::from_micros(self.arq.rtt.srtt_us / 8))
            }
            _ => None,
        }
    }

    /// Bytes per second the path carries with a full window.
    pub(super) fn capacity(&self) -> u64 {
        self.ctrl.cwnd_bytes().saturating_mul(1_000_000) / self.arq.rtt.srtt_us.max(1)
    }

    pub(super) fn move_peer(&mut self, peer: SocketAddr) {
        self.link.peer = peer;
        self.probe_ceiling = u16::MAX;
        self.pmtud_probe_pn = None;
        self.mtu_generation = None;
    }

    pub(super) fn sync_mtu(&mut self, cfg: &PathConfig) -> bool {
        let generation = Some(self.link.carrier.mtu_generation());
        if self.mtu_generation == generation {
            return false;
        }
        self.mtu_generation = generation;
        self.refresh_mtu(cfg)
    }

    fn refresh_mtu(&mut self, cfg: &PathConfig) -> bool {
        let (initial, max) = mtu_range(cfg, &self.link);
        let max = max.min(self.probe_ceiling);
        let initial = initial.min(max);
        if (initial, max) == (self.initial_mtu, self.max_mtu) {
            return false;
        }
        let prev = self.current_mtu;
        self.initial_mtu = initial;
        self.max_mtu = max;
        if self.current_mtu > max {
            self.current_mtu = max;
            self.pending_repairs.clear();
        } else if self.mtu_blackhole_losses == 0 && self.current_mtu < initial {
            self.current_mtu = initial;
        }
        if self.pmtud_probe_pn.is_some_and(|(_, probe)| probe > max) {
            self.pmtud_probe_pn = None;
        }
        self.current_mtu != prev
    }

    pub(super) fn stats(&self) -> PathStats {
        PathStats {
            id: self.id,
            peer_addr: self.link.peer,
            usable: self.usable(),
            resting: self.resting,
            srtt_us: self.arq.rtt.srtt_us,
            min_rtt_us: self.arq.rtt.min_rtt_us,
            cwnd_bytes: self.ctrl.cwnd_bytes(),
            pacing_rate_bps: self.pacer.rate(self.ctrl.pacing_rate_bps()),
            packets_acked: self.arq.total_phys_acked,
            packets_lost: self.arq.total_lost,
        }
    }
}

fn mtu_range(cfg: &PathConfig, link: &Link) -> (u16, u16) {
    let assumed_link_mtu = if cfg.mtu.max <= 1500 {
        1500
    } else {
        usize::from(cfg.mtu.max) + 64
    };
    let floor = if link.carrier.max_datagram_payload_for(link.peer).is_some() {
        512
    } else {
        1200
    };
    let carrier_max = link
        .carrier
        .max_inner_payload_for(assumed_link_mtu, link.peer)
        .clamp(floor, usize::from(u16::MAX)) as u16;
    let max = cfg.mtu.max.min(carrier_max);
    (cfg.mtu.initial.min(max), max)
}

/// Which paths may send data, fastest first, each with the backlog it needs before it helps.
///
/// Data sent on a slow path arrives later than data sent on a fast one at the same time. It is
/// worth it only if the fast paths need longer than that difference for what is waiting.
pub(super) fn schedule<'a>(paths: impl Iterator<Item = &'a Path>) -> Vec<(u8, usize)> {
    let mut all: Vec<(u64, u8, u64, u8)> = paths
        .filter(|p| p.validated)
        .map(|p| (p.arq.rtt.srtt_us, p.id, p.capacity(), p.fitness()))
        .collect();
    let fittest = all.iter().map(|p| p.3).max().unwrap_or_default();
    all.retain(|p| p.3 == fittest);
    all.sort_unstable();
    let mut rate = 0u64;
    let fastest = all.first().map_or(0, |p| p.0);
    all.iter()
        .map(|&(srtt, id, capacity, _)| {
            let later_us = (srtt - fastest) / 2;
            let hold = (u128::from(rate) * u128::from(later_us) / 1_000_000) as usize;
            rate = rate.saturating_add(capacity);
            (id, hold)
        })
        .collect()
}
