//! ADTP v1 ARQ & Loss Detection:
//! - Monotonic Packet Numbers
//! - Retransmit Mode (`cid & 1 == 1`): zero `T_fec_grace`, minimal `RETX_ACK`, RACK-TLP
//! - FEC Mode (`cid & 1 == 0`): unified 3-in-1 `FEC_ACK` (RFC 9265 `recv_ranges` + `fec_ranges`
//!   + receiver `d_avg_us`/`d_p95_us`/`rank_deficit`), conservative stream ARQ fallback

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::Instant;

use crate::wire::Frame;

/// Initial RTT estimate before first physical ACK sample (100ms).
pub const INITIAL_RTT_US: u64 = 100_000;
/// Default packet reordering threshold (3 packets, RFC 9002 / RFC 8985).
pub const PACKET_THRESHOLD: u64 = 3;
/// BBRv3 min_rtt filter expiration window (10s): prevents stale pre-route-change `min_rtt`
/// from permanently inflating `queueing_delay_us` on long-lived connections.
pub const MIN_RTT_FILTER_WINDOW: Duration = Duration::from_secs(10);

/// RTT estimator (RFC 9002 §5) updated ONLY from physically received (`Received`) packets,
/// with zero-alloc sliding window `d_avg_us` and `d_p95_us` for `UtilityOptimizer` / `FEC_ACK`,
/// plus 10-second `min_rtt` expiration for route-shift resilience.
#[derive(Debug)]
pub struct RttEstimator {
    pub min_rtt_us: u64,
    pub srtt_us: u64,
    pub rttvar_us: u64,
    pub latest_rtt_us: u64,
    has_sample: bool,
    min_rtt_stamp: Option<Instant>,
    window: [u64; 64],
    window_len: u8,
    window_idx: u8,
    /// Packed `((avg_us as u64) << 32) | (p95_us as u64)`, or `u64::MAX` when dirty.
    cached_avg_p95: AtomicU64,
}

impl Clone for RttEstimator {
    fn clone(&self) -> Self {
        Self {
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            rttvar_us: self.rttvar_us,
            latest_rtt_us: self.latest_rtt_us,
            has_sample: self.has_sample,
            min_rtt_stamp: self.min_rtt_stamp,
            window: self.window,
            window_len: self.window_len,
            window_idx: self.window_idx,
            cached_avg_p95: AtomicU64::new(self.cached_avg_p95.load(Ordering::Relaxed)),
        }
    }
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            min_rtt_us: INITIAL_RTT_US,
            srtt_us: INITIAL_RTT_US,
            rttvar_us: INITIAL_RTT_US / 2,
            latest_rtt_us: INITIAL_RTT_US,
            has_sample: false,
            min_rtt_stamp: None,
            window: [0u64; 64],
            window_len: 0,
            window_idx: 0,
            cached_avg_p95: AtomicU64::new(u64::MAX),
        }
    }
}

impl RttEstimator {
    #[inline]
    pub fn has_sample(&self) -> bool {
        self.has_sample
    }

    /// True if `min_rtt_us` has not been refreshed within `MIN_RTT_FILTER_WINDOW` (10s).
    #[inline]
    pub fn min_rtt_expired(&self, now: Instant) -> bool {
        self.has_sample
            && self
                .min_rtt_stamp
                .is_some_and(|st| now.saturating_duration_since(st) >= MIN_RTT_FILTER_WINDOW)
    }

    pub fn update(&mut self, latest_rtt_us: u64, ack_delay_us: u64) {
        self.update_at(latest_rtt_us, ack_delay_us, Instant::now());
    }

    pub fn update_at(&mut self, latest_rtt_us: u64, ack_delay_us: u64, now: Instant) {
        let rtt = latest_rtt_us.max(100);
        self.latest_rtt_us = rtt;
        self.window[usize::from(self.window_idx)] = rtt;
        self.window_idx = (self.window_idx + 1) & 63;
        if self.window_len < 64 {
            self.window_len += 1;
        }
        self.cached_avg_p95.store(u64::MAX, Ordering::Relaxed);

        if !self.has_sample {
            self.has_sample = true;
            self.min_rtt_us = rtt;
            self.min_rtt_stamp = Some(now);
            self.srtt_us = rtt;
            self.rttvar_us = rtt / 2;
            return;
        }
        if rtt <= self.min_rtt_us
            || self
                .min_rtt_stamp
                .is_some_and(|st| now.saturating_duration_since(st) >= MIN_RTT_FILTER_WINDOW)
        {
            self.min_rtt_us = rtt;
            self.min_rtt_stamp = Some(now);
        }
        let adjusted = if rtt >= self.min_rtt_us.saturating_add(ack_delay_us) {
            rtt - ack_delay_us
        } else {
            rtt
        };
        let diff = self.srtt_us.abs_diff(adjusted);
        self.rttvar_us = (3 * self.rttvar_us + diff) / 4;
        self.srtt_us = (7 * self.srtt_us + adjusted) / 8;
    }

    /// Sliding window `(d_avg_us, d_p95_us)` with zero heap allocation and O(1) clean cache hits.
    pub fn window_avg_p95_us(&self) -> (u32, u32) {
        let len = usize::from(self.window_len);
        if len == 0 {
            let v = self.srtt_us.min(u32::MAX as u64) as u32;
            return (v, v);
        }
        let cached = self.cached_avg_p95.load(Ordering::Relaxed);
        if cached != u64::MAX {
            return ((cached >> 32) as u32, (cached & 0xFFFF_FFFF) as u32);
        }
        let mut sorted = [0u64; 64];
        sorted[..len].copy_from_slice(&self.window[..len]);
        sorted[..len].sort_unstable();
        let sum: u128 = sorted[..len].iter().map(|&v| u128::from(v)).sum();
        // Clamp avg to u32::MAX - 1 so packed u64 can never collide with dirty sentinel u64::MAX.
        let avg = (sum / len as u128).min(u128::from(u32::MAX - 1)) as u32;
        let idx = ((len as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(len - 1);
        let p95 = sorted[idx].min(u64::from(u32::MAX)) as u32;
        let packed = (u64::from(avg) << 32) | u64::from(p95);
        self.cached_avg_p95.store(packed, Ordering::Relaxed);
        (avg, p95)
    }

    /// Measured sliding window `(d_avg_us, d_p95_us)`, returning `(0, 0)` if no physical
    /// RTT sample has been observed yet.
    pub fn measured_avg_p95_us(&self) -> (u32, u32) {
        if !self.has_sample || self.window_len == 0 {
            return (0, 0);
        }
        self.window_avg_p95_us()
    }

    /// Current queueing delay `d_q = latest_rtt - min_rtt` (us).
    #[inline]
    pub fn queueing_delay_us(&self) -> u64 {
        self.latest_rtt_us.saturating_sub(self.min_rtt_us)
    }

    /// Probe Timeout (PTO / TLP) duration.
    #[inline]
    pub fn pto(&self) -> Duration {
        let pto_us = (self.srtt_us + (4 * self.rttvar_us).max(10_000)).clamp(20_000, 1_000_000);
        Duration::from_micros(pto_us)
    }

    /// RACK reordering time window (`srtt / 4`, clamped).
    #[inline]
    pub fn rack_reo_window(&self) -> Duration {
        let us = (self.srtt_us / 4).clamp(5_000, 150_000);
        Duration::from_micros(us)
    }
}

/// Metadata for a single transmitted in-flight packet.
#[derive(Clone, Debug)]
pub struct SentPacket {
    pub pn: u64,
    pub sent_at: Instant,
    pub bytes: usize,
    pub ack_eliciting: bool,
    /// True for PMTUD probes (`PING + PADDING`, losses excluded from CC & FEC per RFC 8899).
    pub is_pmtud_probe: bool,
    /// True for FEC repair packets (not retransmitted by ARQ).
    pub is_fec_repair: bool,
    /// Retransmission generation (`0` = original transmission, incremented on each recovery).
    pub retx_gen: u8,
    /// Logical path identifier used for per-path RACK loss detection in multi-socket mode.
    pub path_id: u16,
    /// Retransmittable frames carried in this packet.
    pub frames: Vec<Frame>,
}

#[derive(Clone, Debug)]
struct PathArqState {
    path_id: u16,
    largest_acked: Option<u64>,
    largest_phys_acked: Option<u64>,
    srtt_us: u64,
    has_rtt: bool,
    acked_pkts: u64,
    lost_pkts: u64,
    loss_ema: f64,
}

impl PathArqState {
    fn new(path_id: u16) -> Self {
        Self {
            path_id,
            largest_acked: None,
            largest_phys_acked: None,
            srtt_us: INITIAL_RTT_US,
            has_rtt: false,
            acked_pkts: 0,
            lost_pkts: 0,
            loss_ema: 0.0,
        }
    }

    fn note_acked(&mut self, pn: u64, is_phys: bool, rtt_us: Option<u64>) {
        self.largest_acked = Some(self.largest_acked.map_or(pn, |cur| cur.max(pn)));
        if is_phys {
            self.largest_phys_acked = Some(self.largest_phys_acked.map_or(pn, |cur| cur.max(pn)));
        }
        if let Some(rtt) = rtt_us {
            let r = rtt.max(100);
            if !self.has_rtt {
                self.has_rtt = true;
                self.srtt_us = r;
            } else {
                self.srtt_us = (7 * self.srtt_us + r) / 8;
            }
        }
        self.acked_pkts = self.acked_pkts.saturating_add(1);
        self.loss_ema *= 0.96;
    }

    fn note_lost(&mut self) {
        self.lost_pkts = self.lost_pkts.saturating_add(1);
        self.loss_ema = 0.96 * self.loss_ema + 0.04;
    }
}

/// Packet-level delivery rate sample (IETF `draft-cheng-iccrg-delivery-rate-estimation`).
#[derive(Clone, Copy, Debug, Default)]
pub struct DeliveryRateSample {
    /// Measured physical delivery rate in bytes/sec (0 if no valid sample).
    pub delivery_rate_bps: u64,
    /// True if the flight that produced this sample was application-limited.
    pub is_app_limited: bool,
    /// Physical bytes delivered across the sample interval.
    pub delivered: u64,
    /// Sample interval `max(send_elapsed, ack_elapsed)` in microseconds.
    pub interval_us: u64,
}

/// Outcome of processing an incoming `RETX_ACK` or `FEC_ACK` frame (RFC 9265 split).
#[derive(Clone, Debug, Default)]
pub struct AckOutcome {
    /// Physically received data/control bytes (excludes FEC repair packets; for application goodput).
    pub physical_acked_bytes: u64,
    /// Physically received wire bytes including FEC repair packets (for total link delivery rate).
    pub physical_acked_wire_bytes: u64,
    /// Bytes recovered via FEC (delivered for ARQ, counted as physical link loss per RFC 9265).
    pub fec_recovered_bytes: u64,
    /// Packets physically received (count).
    pub physical_acked_packets: u64,
    /// Largest wire size among the packets newly acknowledged as physically received
    /// (PMTU blackhole detection: proof that packets of this size still get through).
    pub max_acked_wire_bytes: usize,
    /// Packets recovered via FEC (count).
    pub fec_recovered_packets: u64,
    /// Packets newly declared lost (for ARQ retransmission & CC / optimizer loss signal).
    pub lost_packets: Vec<SentPacket>,
    /// Packets previously declared lost or FEC-recovered that subsequently arrived physically
    /// (confirmed reordering / spurious loss, NOT physical drop).
    pub spurious_losses: u64,
    /// True if a new RTT sample was recorded from a physically received packet.
    pub rtt_updated: bool,
    /// Estimated average consecutive burst length from physical gaps in this ACK.
    pub burst_len_sample: f64,
    /// Packet-level delivery rate sample with `app_limited` metadata for BBRv3.
    pub rate_sample: DeliveryRateSample,
}

#[derive(Clone, Debug)]
struct InFlightEntry {
    pkt: SentPacket,
    delivered_at_send: u64,
    delivered_time_at_send: Instant,
    first_sent_time: Instant,
    is_app_limited: bool,
}

/// Sender-side ARQ tracker implementing monotonic PN, RACK-TLP, RFC 9265 ACK processing,
/// and IETF packet-level delivery rate sampling (`app_limited` aware).
pub struct ArqSender {
    next_pn: u64,
    pub rtt: RttEstimator,
    in_flight: BTreeMap<u64, InFlightEntry>,
    /// Recently declared-lost or FEC-recovered PNs `(pn -> marked_at)` for spurious-loss detection.
    recently_lost: BTreeMap<u64, Instant>,
    largest_acked: Option<u64>,
    largest_phys_acked: Option<u64>,
    /// Grace time added to RACK reordering window in FEC mode (strictly `Duration::ZERO` in Retransmit mode).
    fec_grace: Duration,
    /// Dynamic reorder grace learned from out-of-order arrivals and confirmed spurious losses.
    reo_extra_grace: Duration,
    /// Timestamp of most recent observed packet reordering or spurious loss (gates time-based decay).
    last_reo_at: Option<Instant>,
    /// Last time an ack-eliciting packet was sent (for TLP).
    last_ack_eliciting_sent: Option<Instant>,
    /// Count of consecutive PTO/TLP probes fired without ACK progress.
    pto_count: u32,
    /// Packet-level delivery rate sampler state (IETF draft §3).
    delivered: u64,
    delivered_time: Instant,
    first_sent_time: Instant,
    idle_anchor_delivered: u64,
    idle_first_ack: Option<(Instant, u64)>,
    app_limited_until: u64,
    app_limited_end_pn: u64,
    /// Reusable PN scratch buffer avoiding per-ACK `Vec<u64>` allocations.
    scratch_pns: Vec<u64>,
    /// Cumulative telemetry counters.
    pub total_phys_acked: u64,
    pub total_fec_recovered: u64,
    pub total_lost: u64,
    pub total_spurious_losses: u64,
    pub bytes_in_flight: u64,
    /// Consecutive lost packet run tracking across ACKs so Gilbert-Elliott bursts
    /// peeled off 1–2 packets per ACK still report their true burst length.
    cur_loss_last_pn: Option<u64>,
    cur_loss_run: u32,
    last_detect_max_run: u32,
    /// Per-path RACK & loss tracking for multi-socket / port-hopping connections.
    paths: Vec<PathArqState>,
}

impl ArqSender {
    pub fn new(fec_grace: Duration) -> Self {
        let now = Instant::now();
        Self {
            next_pn: 1,
            rtt: RttEstimator::default(),
            in_flight: BTreeMap::new(),
            recently_lost: BTreeMap::new(),
            largest_acked: None,
            largest_phys_acked: None,
            fec_grace,
            reo_extra_grace: Duration::ZERO,
            last_reo_at: None,
            last_ack_eliciting_sent: None,
            pto_count: 0,
            delivered: 0,
            delivered_time: now,
            first_sent_time: now,
            idle_anchor_delivered: 0,
            idle_first_ack: None,
            app_limited_until: 0,
            app_limited_end_pn: 0,
            scratch_pns: Vec::with_capacity(64),
            total_phys_acked: 0,
            total_fec_recovered: 0,
            total_lost: 0,
            total_spurious_losses: 0,
            bytes_in_flight: 0,
            cur_loss_last_pn: None,
            cur_loss_run: 0,
            last_detect_max_run: 0,
            paths: Vec::new(),
        }
    }

    #[inline]
    fn path_mut(&mut self, path_id: u16) -> &mut PathArqState {
        if let Some(pos) = self.paths.iter().position(|p| p.path_id == path_id) {
            &mut self.paths[pos]
        } else {
            self.paths.push(PathArqState::new(path_id));
            self.paths.last_mut().unwrap()
        }
    }

    #[inline]
    fn path_get(&self, path_id: u16) -> Option<&PathArqState> {
        self.paths.iter().find(|p| p.path_id == path_id)
    }

    /// Return `(loss_ema, total_outcomes)` tracked for `path_id`.
    pub fn path_loss_info(&self, path_id: u16) -> (f64, u64) {
        self.path_get(path_id).map_or((0.0, 0), |p| {
            (p.loss_ema, p.acked_pkts.saturating_add(p.lost_pkts))
        })
    }

    /// Forget retired `path_id` state once its packets have drained.
    pub fn forget_path(&mut self, path_id: u16) {
        self.paths.retain(|p| p.path_id != path_id);
    }

    #[inline]
    fn note_lost_pn(&mut self, pn: u64) -> u32 {
        if self.cur_loss_last_pn.is_some_and(|prev| pn == prev + 1) {
            self.cur_loss_run = self.cur_loss_run.saturating_add(1);
        } else {
            self.cur_loss_run = 1;
        }
        self.cur_loss_last_pn = Some(pn);
        self.cur_loss_run
    }

    /// Mark the sender as application-limited until all currently in-flight bytes are delivered.
    #[inline]
    pub fn mark_app_limited(&mut self) {
        self.app_limited_until = self.delivered.saturating_add(self.bytes_in_flight.max(1));
        self.app_limited_end_pn = self.next_pn;
    }

    #[inline]
    fn on_inflight_bytes_lost(&mut self, pkt_bytes: u64, pn: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt_bytes);
        if self.app_limited_until > 0 && pn < self.app_limited_end_pn {
            self.app_limited_until = self.app_limited_until.saturating_sub(pkt_bytes);
        }
        if self.app_limited_until > 0
            && (self.delivered >= self.app_limited_until || self.bytes_in_flight == 0)
        {
            self.app_limited_until = 0;
            self.app_limited_end_pn = 0;
        }
    }

    #[inline]
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_until > 0
    }

    pub fn set_fec_grace(&mut self, grace: Duration) {
        self.fec_grace = grace;
    }

    pub fn reo_extra_grace(&self) -> Duration {
        self.reo_extra_grace
    }

    pub fn alloc_pn(&mut self) -> u64 {
        let pn = self.next_pn;
        self.next_pn += 1;
        pn
    }

    /// Continue the numbers of packets that were sent before this sender existed.
    pub fn start_at_pn(&mut self, pn: u64) {
        self.next_pn = pn;
    }

    /// Wait for the answer from `now` on, not from when the last packet was sent.
    pub fn restart_tlp(&mut self, now: Instant) {
        if self.last_ack_eliciting_sent.is_some() {
            self.last_ack_eliciting_sent = Some(now);
        }
    }

    pub fn next_pn(&self) -> u64 {
        self.next_pn
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Whether an acknowledgement is missing, other than of an MTU probe, which may not arrive.
    pub fn awaits_ack(&self) -> bool {
        let mut sent = self.in_flight.values();
        sent.any(|e| e.pkt.ack_eliciting && !e.pkt.is_pmtud_probe)
    }

    pub fn on_packet_sent(&mut self, pkt: SentPacket) {
        if pkt.ack_eliciting {
            self.last_ack_eliciting_sent = Some(pkt.sent_at);
        }
        if !pkt.ack_eliciting && !pkt.is_pmtud_probe && !pkt.is_fec_repair {
            return;
        }
        let was_idle = self.bytes_in_flight == 0;
        if was_idle {
            self.first_sent_time = pkt.sent_at;
            self.delivered_time = pkt.sent_at;
            self.idle_anchor_delivered = self.delivered;
            self.idle_first_ack = None;
        }
        let entry = InFlightEntry {
            delivered_at_send: self.delivered,
            delivered_time_at_send: self.delivered_time,
            first_sent_time: self.first_sent_time,
            is_app_limited: self.app_limited_until > 0,
            pkt,
        };
        if !entry.pkt.is_pmtud_probe {
            self.bytes_in_flight = self.bytes_in_flight.saturating_add(entry.pkt.bytes as u64);
        }
        let pid = entry.pkt.path_id;
        if pid != 0 || !self.paths.is_empty() {
            let _ = self.path_mut(pid);
        }
        self.in_flight.insert(entry.pkt.pn, entry);
    }

    /// Process an incoming `RETX_ACK` (`fec_ranges = &[]`) or `FEC_ACK` frame with RFC 9265 separation.
    /// Ranges are `(start, len)` inclusive pairs (`start..=start + len - 1`).
    pub fn on_ack_received(
        &mut self,
        largest_acked: u64,
        ack_delay_us: u64,
        recv_ranges: &[(u64, u64)],
        fec_ranges: &[(u64, u64)],
        now: Instant,
    ) -> AckOutcome {
        let mut outcome = AckOutcome::default();
        let mut newly_acked = false;

        let prev_largest_phys = self.largest_phys_acked;
        // Best packet-level rate sample anchor in this ACK (newest `delivered_at_send`).
        let mut best_sample: Option<(u64, Instant, Instant, Instant, bool)> = None;
        let delivered_before_ack = self.delivered;
        let mut touched_idle_flight = false;

        let mut keys = std::mem::take(&mut self.scratch_pns);

        // 1) Process physically received ranges (`Received`).
        for &(start, len) in recv_ranges {
            if len == 0 {
                continue;
            }
            let end = start.saturating_add(len - 1);
            // Check for confirmed spurious losses (reordered packets arriving physically
            // after previously being declared lost or FEC-recovered).
            if !self.recently_lost.is_empty() {
                keys.clear();
                keys.extend(self.recently_lost.range(start..=end).map(|(&pn, _)| pn));
                for &pn in &keys {
                    if let Some(marked_at) = self.recently_lost.remove(&pn) {
                        outcome.spurious_losses += 1;
                        self.total_spurious_losses += 1;
                        let late = now.saturating_duration_since(marked_at);
                        let reo_cap = if self.total_spurious_losses.saturating_mul(2)
                            >= self.total_lost.max(1)
                        {
                            Duration::from_millis(450)
                        } else {
                            Duration::from_millis(120)
                        };
                        let target_grace =
                            (self.reo_extra_grace + late + Duration::from_millis(10)).min(reo_cap);
                        if target_grace > self.reo_extra_grace {
                            self.reo_extra_grace = target_grace;
                        }
                        self.last_reo_at = Some(now);
                    }
                }
            }
            keys.clear();
            keys.extend(self.in_flight.range(start..=end).map(|(&pn, _)| pn));
            for &pn in &keys {
                if let Some(entry) = self.in_flight.remove(&pn) {
                    newly_acked = true;
                    let pkt = entry.pkt;
                    if !pkt.is_pmtud_probe {
                        self.bytes_in_flight =
                            self.bytes_in_flight.saturating_sub(pkt.bytes as u64);
                        outcome.physical_acked_wire_bytes += pkt.bytes as u64;
                        if !pkt.is_fec_repair {
                            outcome.physical_acked_bytes += pkt.bytes as u64;
                        }
                        if entry.delivered_at_send == self.idle_anchor_delivered {
                            touched_idle_flight = true;
                        }
                        let pkt_app_limited = entry.is_app_limited
                            || (self.app_limited_until > 0
                                && entry.delivered_at_send < self.app_limited_until);
                        self.delivered = self.delivered.saturating_add(pkt.bytes as u64);
                        self.delivered_time = now;
                        if pkt.sent_at > self.first_sent_time {
                            self.first_sent_time = pkt.sent_at;
                        }
                        if self.app_limited_until > 0 && self.delivered >= self.app_limited_until {
                            self.app_limited_until = 0;
                            self.app_limited_end_pn = 0;
                        }
                        let replace = match best_sample {
                            None => true,
                            Some((prev_del, prev_sent, _, _, _)) => {
                                entry.delivered_at_send > prev_del
                                    || (entry.delivered_at_send == prev_del
                                        && pkt.sent_at > prev_sent)
                            }
                        };
                        if replace {
                            best_sample = Some((
                                entry.delivered_at_send,
                                pkt.sent_at,
                                entry.first_sent_time,
                                entry.delivered_time_at_send,
                                pkt_app_limited,
                            ));
                        }
                    }
                    if !pkt.is_fec_repair {
                        outcome.physical_acked_packets += 1;
                        self.total_phys_acked += 1;
                    }
                    outcome.max_acked_wire_bytes = outcome.max_acked_wire_bytes.max(pkt.bytes);

                    // RFC 8985 RACK reordering detection: compare against the same path's
                    // largest physically acknowledged PN when multiple paths are active so
                    // cross-socket RTT skew never inflates `reo_extra_grace`.
                    let multi_path = self.paths.len() > 1;
                    let path_prev_max = if multi_path {
                        self.path_get(pkt.path_id)
                            .and_then(|p| p.largest_phys_acked)
                    } else {
                        prev_largest_phys
                    };
                    let rtt_sample_us =
                        now.saturating_duration_since(pkt.sent_at).as_micros() as u64;
                    if let Some(prev_max) = path_prev_max
                        && pn < prev_max
                        && !pkt.is_fec_repair
                    {
                        let excess_us = rtt_sample_us.saturating_sub(self.rtt.min_rtt_us);
                        let reo_cap = if self.total_spurious_losses.saturating_mul(2)
                            >= self.total_lost.max(1)
                            || self.total_lost == 0
                        {
                            Duration::from_millis(450)
                        } else {
                            Duration::from_millis(120)
                        };
                        let target_grace = Duration::from_micros(excess_us + 10_000).min(reo_cap);
                        if target_grace > self.reo_extra_grace {
                            self.reo_extra_grace = target_grace;
                        }
                        self.last_reo_at = Some(now);
                    }

                    if pn == largest_acked
                        && prev_largest_phys.is_none_or(|p| pn > p)
                        && !pkt.is_fec_repair
                    {
                        self.rtt.update_at(rtt_sample_us, ack_delay_us, now);
                        outcome.rtt_updated = true;
                    }
                    if !pkt.is_fec_repair {
                        self.largest_phys_acked =
                            Some(self.largest_phys_acked.map_or(pn, |cur| cur.max(pn)));
                        if multi_path || !self.paths.is_empty() {
                            self.path_mut(pkt.path_id).note_acked(
                                pn,
                                true,
                                Some(rtt_sample_us.saturating_sub(ack_delay_us)),
                            );
                        }
                    }
                }
            }
        }

        if touched_idle_flight
            && self.idle_first_ack.is_none()
            && self.delivered > delivered_before_ack
        {
            self.idle_first_ack = Some((now, self.delivered - self.idle_anchor_delivered));
        }

        // Compute packet-level delivery rate sample (IETF draft §3.3):
        // interval = max(send_elapsed, ack_elapsed) filters ACK compression automatically.
        // Require a multi-packet interval (`min_interval_us >= max(4ms, min_rtt/4)`) so a single
        // 2ms OS wakeup burst never produces an artificially inflated 500+ Mbps sample.
        if let Some((prior_delivered, sent_at, first_sent, prior_time, is_app_limited)) =
            best_sample
        {
            let delivered = self.delivered.saturating_sub(prior_delivered);
            let send_elapsed = sent_at.saturating_duration_since(first_sent);
            let ack_elapsed = now.saturating_duration_since(prior_time);
            let interval = send_elapsed.max(ack_elapsed);
            let min_interval_us = if self.rtt.has_sample() {
                (self.rtt.min_rtt_us / 4).clamp(2_000, 10_000)
            } else {
                2_000
            };
            let interval_us = interval.as_micros() as u64;
            if prior_delivered == self.idle_anchor_delivered
                && let Some((first_ack_at, first_ack_bytes)) = self.idle_first_ack
                && now > first_ack_at
                && delivered.saturating_sub(first_ack_bytes) >= 4_000
            {
                let post_idle_ack_us =
                    now.saturating_duration_since(first_ack_at).as_micros() as u64;
                let post_idle_bytes = delivered.saturating_sub(first_ack_bytes);
                let send_us = send_elapsed.as_micros() as u64;
                let post_idle_min_us = 2_000u64;
                if post_idle_ack_us >= post_idle_min_us && send_us >= post_idle_min_us {
                    let send_rate = (u128::from(delivered) * 1_000_000) / u128::from(send_us);
                    let ack_rate =
                        (u128::from(post_idle_bytes) * 1_000_000) / u128::from(post_idle_ack_us);
                    outcome.rate_sample = DeliveryRateSample {
                        delivery_rate_bps: send_rate.min(ack_rate) as u64,
                        is_app_limited,
                        delivered,
                        interval_us: send_us.max(post_idle_ack_us),
                    };
                } else if delivered >= 4_000 && interval_us >= min_interval_us {
                    let rate_bps =
                        ((u128::from(delivered) * 1_000_000) / u128::from(interval_us)) as u64;
                    outcome.rate_sample = DeliveryRateSample {
                        delivery_rate_bps: rate_bps,
                        is_app_limited,
                        delivered,
                        interval_us,
                    };
                }
            } else if delivered >= 4_000 && interval_us >= min_interval_us {
                let rate_bps =
                    ((u128::from(delivered) * 1_000_000) / u128::from(interval_us)) as u64;
                outcome.rate_sample = DeliveryRateSample {
                    delivery_rate_bps: rate_bps,
                    is_app_limited,
                    delivered,
                    interval_us,
                };
            }
        }

        // Time-based decay of learned reorder grace (only after quiet period >= max(400ms, 4*SRTT)
        // with zero reordering/spurious losses, never per-ACK).
        if outcome.spurious_losses == 0
            && !self.reo_extra_grace.is_zero()
            && let Some(last_reo) = self.last_reo_at
        {
            let hold = Duration::from_micros((self.rtt.srtt_us * 4).max(400_000));
            if now.saturating_duration_since(last_reo) >= hold {
                let decayed_us = (self.reo_extra_grace.as_micros() as u64 * 80) / 100;
                self.reo_extra_grace = if decayed_us < 2_000 {
                    Duration::ZERO
                } else {
                    Duration::from_micros(decayed_us)
                };
                self.last_reo_at = Some(now);
            }
        }

        // 2) Process FEC-recovered ranges (`FEC_RECOVERED`, RFC 9265).
        let mut fec_burst_sum = 0u64;
        let mut fec_burst_cnt = 0u64;
        let mut max_run = 0u32;
        for &(start, len) in fec_ranges {
            if len == 0 {
                continue;
            }
            fec_burst_sum += len;
            fec_burst_cnt += 1;
            let end = start.saturating_add(len - 1);
            keys.clear();
            keys.extend(self.in_flight.range(start..=end).map(|(&pn, _)| pn));
            for &pn in &keys {
                if let Some(entry) = self.in_flight.remove(&pn) {
                    newly_acked = true;
                    let pkt = entry.pkt;
                    if !pkt.is_pmtud_probe {
                        self.on_inflight_bytes_lost(pkt.bytes as u64, pn);
                    }
                    if !pkt.is_pmtud_probe && !pkt.is_fec_repair {
                        outcome.fec_recovered_bytes += pkt.bytes as u64;
                        self.recently_lost.insert(pn, now);
                        outcome.fec_recovered_packets += 1;
                        self.total_fec_recovered += 1;
                        max_run = max_run.max(self.note_lost_pn(pn));
                        if !self.paths.is_empty() {
                            self.path_mut(pkt.path_id).note_lost();
                        }
                    }
                }
            }
        }

        if newly_acked {
            self.pto_count = 0;
        }
        if self.in_flight.is_empty() {
            self.last_ack_eliciting_sent = None;
        }
        self.largest_acked = Some(
            self.largest_acked
                .map_or(largest_acked, |c| c.max(largest_acked)),
        );
        self.scratch_pns = keys;

        // 3) Detect losses via RACK-TLP (+ T_fec_grace in FEC mode, 0 in Retransmit mode).
        let lost = self.detect_losses(now);
        max_run = max_run.max(self.last_detect_max_run);
        let lost_burst = estimate_burst_len_from_pns(&lost);
        outcome.burst_len_sample = if fec_burst_cnt > 0 && lost.is_empty() {
            (fec_burst_sum as f64 / fec_burst_cnt as f64).max(1.0)
        } else if !lost.is_empty() {
            lost_burst
        } else {
            1.0
        };
        outcome.burst_len_sample = outcome.burst_len_sample.max(f64::from(max_run));
        outcome.lost_packets = lost;
        outcome
    }

    /// Detect lost packets using RFC 9002 / RACK time threshold (+ `T_fec_grace` when FEC active).
    pub fn detect_losses(&mut self, now: Instant) -> Vec<SentPacket> {
        self.last_detect_max_run = 0;
        let Some(largest) = self.largest_acked else {
            return Vec::new();
        };
        let Some((&first_pn, _)) = self.in_flight.first_key_value() else {
            return Vec::new();
        };
        if first_pn >= largest {
            return Vec::new();
        }
        let base_rtt_us = self.rtt.srtt_us.max(self.rtt.latest_rtt_us);
        let jitter_margin = Duration::from_micros((self.rtt.rttvar_us * 3).min(45_000));
        let effective_reo = self.fec_grace.max(self.reo_extra_grace);
        let loss_delay = Duration::from_micros(((base_rtt_us * 9) / 8).max(10_000))
            + effective_reo
            + (jitter_margin / 2);
        let pkt_age_guard = if !effective_reo.is_zero() {
            Duration::from_micros(self.rtt.srtt_us) + effective_reo
        } else {
            // RFC 9002 §6.1.1: in Retransmit mode with zero observed path reordering
            // (`fec_grace == 0 && reo_extra_grace == 0`), 3 packets acknowledged past `pn`
            // triggers immediate fast retransmit without waiting an extra RTT + jitter.
            Duration::ZERO
        };
        let mut lost_pns = std::mem::take(&mut self.scratch_pns);
        lost_pns.clear();

        let multi_path = self.paths.len() > 1;
        for (&pn, entry) in &self.in_flight {
            if pn >= largest {
                break;
            }
            let age = now.saturating_duration_since(entry.pkt.sent_at);
            let (path_largest, path_loss_delay) = if multi_path {
                if let Some(ps) = self.path_get(entry.pkt.path_id) {
                    let p_rtt = if ps.has_rtt {
                        ps.srtt_us.max(base_rtt_us)
                    } else {
                        base_rtt_us
                    };
                    let d = Duration::from_micros(((p_rtt * 9) / 8).max(10_000))
                        + effective_reo
                        + (jitter_margin / 2);
                    let stalled_d = d.max(Duration::from_micros(base_rtt_us * 2 + 25_000));
                    (
                        ps.largest_acked,
                        if ps.largest_acked.is_some_and(|l| l > pn) {
                            d
                        } else {
                            stalled_d
                        },
                    )
                } else {
                    (
                        None,
                        loss_delay.max(Duration::from_micros(base_rtt_us * 2 + 25_000)),
                    )
                }
            } else {
                (Some(largest), loss_delay)
            };
            let time_lost = age >= path_loss_delay;
            // When active path reordering is observed (`reo_extra_grace > 0`), follow RFC 8985
            // RACK and disable the 3-packet threshold shortcut so pure reordering never triggers
            // spurious retransmissions or false FEC inflation.
            let pkt_lost = self.reo_extra_grace.is_zero()
                && path_largest.is_some_and(|pl| pl > pn && pl - pn >= PACKET_THRESHOLD)
                && age >= pkt_age_guard;
            if time_lost || pkt_lost {
                lost_pns.push(pn);
            }
        }

        if lost_pns.is_empty() {
            self.scratch_pns = lost_pns;
            return Vec::new();
        }

        let mut lost = Vec::with_capacity(lost_pns.len());
        for &pn in &lost_pns {
            if let Some(entry) = self.in_flight.remove(&pn) {
                let pkt = entry.pkt;
                if !pkt.is_pmtud_probe {
                    self.on_inflight_bytes_lost(pkt.bytes as u64, pn);
                }
                if !pkt.is_pmtud_probe && !pkt.is_fec_repair {
                    self.total_lost += 1;
                    self.recently_lost.insert(pn, now);
                    let run = self.note_lost_pn(pn);
                    self.last_detect_max_run = self.last_detect_max_run.max(run);
                    if !self.paths.is_empty() {
                        self.path_mut(pkt.path_id).note_lost();
                    }
                }
                lost.push(pkt);
            }
        }
        lost_pns.clear();
        self.scratch_pns = lost_pns;
        if self.in_flight.is_empty() {
            self.last_ack_eliciting_sent = None;
        }
        while self.recently_lost.len() > 4096 {
            self.recently_lost.pop_first();
        }
        lost
    }

    /// Check if TLP / PTO probe timer has expired for tail-loss recovery.
    pub fn check_tlp_timeout(&mut self, now: Instant) -> Option<Vec<SentPacket>> {
        if self.in_flight.is_empty() {
            self.pto_count = 0;
            self.last_ack_eliciting_sent = None;
            return None;
        }
        let last_sent = self.last_ack_eliciting_sent?;
        let backoff = match self.pto_count {
            0 | 1 => 1,
            2 | 3 => 2,
            _ => 4,
        };
        let pto = self.rtt.pto() * backoff + self.fec_grace;
        if now.saturating_duration_since(last_sent) < pto {
            return None;
        }

        let base_pto = self.rtt.pto() + self.fec_grace;
        // Reap any expired non-retransmittable tail packets (`is_fec_repair` / `is_pmtud_probe`)
        // so lost tail repairs or probes never leak permanently in `in_flight` or `bytes_in_flight`.
        let mut aux_pns = std::mem::take(&mut self.scratch_pns);
        aux_pns.clear();
        aux_pns.extend(
            self.in_flight
                .iter()
                .filter(|(_, e)| {
                    let p = &e.pkt;
                    (p.is_fec_repair || p.is_pmtud_probe)
                        && now.saturating_duration_since(p.sent_at) >= base_pto
                })
                .map(|(&pn, _)| pn),
        );
        for &pn in &aux_pns {
            if let Some(entry) = self.in_flight.remove(&pn) {
                let pkt = entry.pkt;
                if !pkt.is_pmtud_probe {
                    self.on_inflight_bytes_lost(pkt.bytes as u64, pn);
                }
            }
        }
        aux_pns.clear();
        self.scratch_pns = aux_pns;
        if self.in_flight.is_empty() {
            self.pto_count = 0;
            self.last_ack_eliciting_sent = None;
            return None;
        }

        let mut probes = Vec::new();
        // Retransmit all in-flight packets that have already aged past `base_pto` (up to 16,
        // and at least the 2 oldest), preventing multi-second tail stalls when a burst drops
        // several packets at the end of a transfer.
        let mut old_pns: Vec<u64> = self
            .in_flight
            .iter()
            .filter(|(_, e)| {
                let p = &e.pkt;
                p.ack_eliciting
                    && !p.is_fec_repair
                    && !p.is_pmtud_probe
                    && now.saturating_duration_since(p.sent_at) >= base_pto
            })
            .take(16)
            .map(|(&pn, _)| pn)
            .collect();
        if old_pns.len() < 2 {
            for (&pn, e) in &self.in_flight {
                let p = &e.pkt;
                if p.ack_eliciting
                    && !p.is_fec_repair
                    && !p.is_pmtud_probe
                    && !old_pns.contains(&pn)
                {
                    old_pns.push(pn);
                    if old_pns.len() >= 2 {
                        break;
                    }
                }
            }
        }
        if old_pns.is_empty() {
            return None;
        }

        self.pto_count = self.pto_count.saturating_add(1);
        self.last_ack_eliciting_sent = Some(now);

        for pn in old_pns {
            if let Some(entry) = self.in_flight.remove(&pn) {
                let pkt = entry.pkt;
                self.on_inflight_bytes_lost(pkt.bytes as u64, pn);
                self.total_lost += 1;
                self.recently_lost.insert(pn, now);
                probes.push(pkt);
            }
        }
        while self.recently_lost.len() > 4096 {
            self.recently_lost.pop_first();
        }
        if probes.is_empty() {
            None
        } else {
            Some(probes)
        }
    }
}

fn estimate_burst_len_from_pns(lost: &[SentPacket]) -> f64 {
    if lost.is_empty() {
        return 1.0;
    }
    let mut runs = 1u64;
    for w in lost.windows(2) {
        if w[1].pn > w[0].pn + 1 {
            runs += 1;
        }
    }
    (lost.len() as f64 / runs as f64).max(1.0)
}

/// Receiver-side ACK tracker supporting both minimal `RETX_ACK` and unified `FEC_ACK`.
pub struct AckReceiver {
    phys_received: BTreeSet<u64>,
    fec_recovered: BTreeSet<u64>,
    largest_pn: Option<u64>,
    largest_recv_at: Option<Instant>,
    ack_pending: bool,
    ack_immediate: bool,
    ack_eliciting_since_ack: u32,
    max_tracked: usize,
    prev_wire_pn_seen: Option<u64>,
    last_ack_at: Option<Instant>,
    total_phys_seen: u64,
}

impl AckReceiver {
    pub fn new(max_tracked: usize) -> Self {
        Self {
            phys_received: BTreeSet::new(),
            fec_recovered: BTreeSet::new(),
            largest_pn: None,
            largest_recv_at: None,
            ack_pending: false,
            ack_immediate: false,
            ack_eliciting_since_ack: 0,
            max_tracked: max_tracked.max(256),
            prev_wire_pn_seen: None,
            last_ack_at: None,
            total_phys_seen: 0,
        }
    }

    /// True if `pn` was recovered via FEC and has not yet been physically received.
    #[inline]
    pub fn is_fec_only_recovered(&self, pn: u64) -> bool {
        self.fec_recovered.contains(&pn) && !self.phys_received.contains(&pn)
    }

    /// Record a physically received packet (`is_fec_repair`: true for `FLAG_FEC_REPAIR` packets,
    /// which are tracked in wire PN order so interleaved repairs never look like data gaps).
    pub fn on_physical_recv(
        &mut self,
        pn: u64,
        ack_eliciting: bool,
        is_fec_repair: bool,
        now: Instant,
    ) {
        self.fec_recovered.remove(&pn);
        let inserted = self.phys_received.insert(pn);
        if inserted {
            self.total_phys_seen = self.total_phys_seen.saturating_add(1);
            if !is_fec_repair
                && let Some(prev) = self.prev_wire_pn_seen
                && (pn > prev + 1 || pn < prev)
            {
                self.ack_immediate = true;
            }
            if self.prev_wire_pn_seen.is_none_or(|p| pn > p) {
                self.prev_wire_pn_seen = Some(pn);
            }
        }
        if self.largest_pn.is_none_or(|l| !is_fec_repair && pn > l) {
            self.largest_pn = Some(pn);
            self.largest_recv_at = Some(now);
        }
        if ack_eliciting {
            self.ack_pending = true;
            self.ack_eliciting_since_ack += 1;
        }
        self.prune();
    }

    /// Record a packet recovered solely via FEC (`FEC_RECOVERED`).
    pub fn on_fec_recovered(&mut self, pn: u64, now: Instant) {
        if self.phys_received.contains(&pn) {
            return;
        }
        if self.fec_recovered.insert(pn) {
            self.ack_pending = true;
            self.ack_immediate = true;
        }
        if self.largest_pn.is_none_or(|l| pn > l) {
            self.largest_pn = Some(pn);
            self.largest_recv_at = Some(now);
        }
        self.prune();
    }

    #[inline]
    pub fn ack_eliciting_since_ack(&self) -> u32 {
        self.ack_eliciting_since_ack
    }

    pub fn should_send_ack_now(&self) -> bool {
        self.should_send_ack_now_at(Instant::now())
    }

    pub fn should_send_ack_now_at(&self, now: Instant) -> bool {
        if !self.ack_pending {
            return false;
        }
        if self.total_phys_seen <= 80 {
            return self.ack_immediate || self.ack_eliciting_since_ack >= 2;
        }
        self.ack_eliciting_since_ack >= 8
            || (self.ack_immediate
                && self
                    .last_ack_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(2)))
    }

    pub fn has_pending_ack(&self) -> bool {
        self.ack_pending
    }

    /// Build a minimal `RETX_ACK` frame (Retransmit Mode: no `fec_ranges`, no telemetry).
    pub fn build_retx_ack(&mut self, now: Instant) -> Option<Frame> {
        let largest_acked = self.largest_pn?;
        let ack_delay_us = self
            .largest_recv_at
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        let recv_ranges = compress_ranges(&self.phys_received, 64);
        self.ack_pending = false;
        self.ack_immediate = false;
        self.ack_eliciting_since_ack = 0;
        self.last_ack_at = Some(now);
        Some(Frame::RetxAck {
            largest_acked,
            ack_delay_us,
            recv_ranges,
        })
    }

    /// Build a unified 3-in-1 `FEC_ACK` frame (FEC Mode: `recv_ranges` + `fec_ranges` + delay/rank).
    pub fn build_fec_ack(
        &mut self,
        d_avg_us: u32,
        d_p95_us: u32,
        rank_deficit: u16,
        now: Instant,
    ) -> Option<Frame> {
        let largest_acked = self.largest_pn?;
        let ack_delay_us = self
            .largest_recv_at
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        let recv_ranges = compress_ranges(&self.phys_received, 64);
        let fec_ranges = compress_ranges(&self.fec_recovered, 32);
        self.ack_pending = false;
        self.ack_immediate = false;
        self.ack_eliciting_since_ack = 0;
        self.last_ack_at = Some(now);
        Some(Frame::FecAck {
            largest_acked,
            ack_delay_us,
            recv_ranges,
            fec_ranges,
            d_avg_us,
            d_p95_us,
            rank_deficit,
        })
    }

    /// Build a compact repeat ACK for early or post-idle flights that went quiet,
    /// protecting against reverse burst loss swallowing the sole ACK of a small flight.
    pub fn build_echo_ack(
        &mut self,
        d_avg_us: u32,
        d_p95_us: u32,
        is_fec: bool,
        now: Instant,
    ) -> Option<Frame> {
        let largest_acked = self.largest_pn?;
        let ack_delay_us = self
            .largest_recv_at
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        let recv_ranges = compress_ranges(&self.phys_received, 16);
        self.last_ack_at = Some(now);
        if is_fec {
            let fec_ranges = compress_ranges(&self.fec_recovered, 16);
            Some(Frame::FecAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
                fec_ranges,
                d_avg_us,
                d_p95_us,
                rank_deficit: 0,
            })
        } else {
            Some(Frame::RetxAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
            })
        }
    }

    fn prune(&mut self) {
        let Some(largest) = self.largest_pn else {
            return;
        };
        let cutoff = largest.saturating_sub(self.max_tracked as u64);
        if cutoff == 0 {
            return;
        }
        while let Some(&first) = self.phys_received.first() {
            if first < cutoff {
                self.phys_received.pop_first();
            } else {
                break;
            }
        }
        while let Some(&first) = self.fec_recovered.first() {
            if first < cutoff {
                self.fec_recovered.pop_first();
            } else {
                break;
            }
        }
    }
}

/// Compress a sorted set of packet numbers into at most `max_ranges` descending `(start, len)` ranges.
pub fn compress_ranges(set: &BTreeSet<u64>, max_ranges: usize) -> Vec<(u64, u64)> {
    if set.is_empty() || max_ranges == 0 {
        return Vec::new();
    }
    // O(1) fast path when all tracked packet numbers form a single contiguous range (clean links).
    if let (Some(&min_pn), Some(&max_pn)) = (set.first(), set.last())
        && max_pn.saturating_sub(min_pn).saturating_add(1) == set.len() as u64
    {
        return vec![(min_pn, set.len() as u64)];
    }
    let mut ranges = Vec::new();
    let mut iter = set.iter().rev();
    let first = *iter.next().unwrap();
    let mut start = first;
    let mut end = first;

    for &pn in iter {
        if pn + 1 == start {
            start = pn;
        } else {
            ranges.push((start, end - start + 1));
            if ranges.len() >= max_ranges {
                return ranges;
            }
            start = pn;
            end = pn;
        }
    }
    ranges.push((start, end - start + 1));
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9265_separates_received_and_fec_recovered() {
        let now = Instant::now();
        let mut sender = ArqSender::new(Duration::from_millis(20));

        for pn in 1..=5 {
            let p = sender.alloc_pn();
            assert_eq!(p, pn);
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: now,
                bytes: 1000,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }

        // Peer received 1, 2, 4, 5 physically and recovered 3 via FEC.
        let ack_time = now + Duration::from_millis(40);
        let outcome = sender.on_ack_received(5, 1_000, &[(4, 2), (1, 2)], &[(3, 1)], ack_time);

        assert_eq!(outcome.physical_acked_packets, 4);
        assert_eq!(outcome.fec_recovered_packets, 1);
        assert_eq!(outcome.physical_acked_bytes, 4000);
        assert_eq!(outcome.fec_recovered_bytes, 1000);
        assert!(outcome.lost_packets.is_empty());
        assert!(outcome.rtt_updated);
        assert_eq!(sender.in_flight_count(), 0);
        assert_eq!(sender.bytes_in_flight, 0);
    }

    #[test]
    fn retransmit_mode_zero_grace_vs_fec_mode_grace() {
        let now = Instant::now();
        let mut sender = ArqSender::new(Duration::from_millis(30));

        for _ in 0..5 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: now,
                bytes: 1000,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }

        // At t+10ms (< fec_grace 30ms), ACK 2..=5 arrives: PN 1 must NOT be declared lost yet!
        let out_early =
            sender.on_ack_received(5, 0, &[(2, 4)], &[], now + Duration::from_millis(10));
        assert!(out_early.lost_packets.is_empty());

        // At t+40ms (>= fec_grace 30ms), detect_losses declares PN 1 lost.
        let lost = sender.detect_losses(now + Duration::from_millis(40));
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 1);
    }

    #[test]
    fn rtt_estimator_expires_min_rtt_after_10s_route_shift() {
        let t0 = Instant::now();
        let mut rtt = RttEstimator::default();
        rtt.update_at(40_000, 0, t0);
        assert_eq!(rtt.min_rtt_us, 40_000);
        assert!(!rtt.min_rtt_expired(t0 + Duration::from_secs(5)));

        // Route shifts to 120ms base RTT at t+5s: within 10s window, min_rtt stays 40ms.
        rtt.update_at(120_000, 0, t0 + Duration::from_secs(5));
        assert_eq!(rtt.min_rtt_us, 40_000);
        assert!(rtt.queueing_delay_us() > 15_000);

        // At t+11s (>= 10s since min_rtt_stamp), min_rtt expires and resets to 120ms.
        assert!(rtt.min_rtt_expired(t0 + Duration::from_secs(11)));
        rtt.update_at(120_000, 0, t0 + Duration::from_secs(11));
        assert_eq!(rtt.min_rtt_us, 120_000);
        assert!(!rtt.min_rtt_expired(t0 + Duration::from_secs(11)));
        assert_eq!(rtt.queueing_delay_us(), 0);
    }

    #[test]
    fn packet_level_delivery_rate_sampler_and_app_limited() {
        let t0 = Instant::now();
        let mut sender = ArqSender::new(Duration::ZERO);

        // Send 10 packets of 1200B spaced 1ms apart (1.2 MB/s send rate).
        for i in 0..10u64 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: t0 + Duration::from_millis(i),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }
        // App runs out of data after sending PN 10.
        sender.mark_app_limited();
        assert!(sender.is_app_limited());

        // ACK 1..=5 arrives at t0 + 40ms, ACK 6..=10 arrives at t0 + 45ms.
        let out1 = sender.on_ack_received(5, 0, &[(1, 5)], &[], t0 + Duration::from_millis(40));
        assert!(out1.rate_sample.is_app_limited);
        assert!(out1.rate_sample.delivery_rate_bps > 0);
        assert!(sender.is_app_limited());

        let out2 = sender.on_ack_received(10, 0, &[(6, 5)], &[], t0 + Duration::from_millis(45));
        assert!(out2.rate_sample.is_app_limited);
        // First flight had delivered_at_send == 0, so 12000B / 45ms ≈ 266 KB/s.
        assert!(out2.rate_sample.delivery_rate_bps >= 250_000);
        // All app-limited bytes have now been delivered, so app_limited clears.
        assert!(!sender.is_app_limited());

        // RTT 2 (non-app-limited steady pacing): send PN 11..=15 spaced 1ms apart starting at t0 + 45ms,
        // ACKed at t0 + 85ms (ack_elapsed = 40ms, wait: send PN 16..=20 after PN 11..=15 ACKed at t0+85ms).
        // Even simpler: PN 11..=15 sent at t0+45..49ms (while delivered=12000, delivered_time=t0+45ms),
        // PN 16..=20 sent at t0+50..54ms; ACK 11..=15 at t0+85ms, ACK 16..=20 at t0+90ms.
        // Then PN 21..=25 sent at t0+85..89ms (delivered_at_send=18000, delivered_time_at_send=t0+85ms),
        // ACKed at t0+90ms -> 6000B in 5ms = 1.2 MB/s!
        for i in 0..5u64 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: t0 + Duration::from_millis(45 + i),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }
        let out3 = sender.on_ack_received(15, 0, &[(11, 5)], &[], t0 + Duration::from_millis(85));
        assert!(!out3.rate_sample.is_app_limited);

        // Next paced burst sent right as ACKs arrive (1.2 MB/s steady-state).
        for i in 0..5u64 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: t0 + Duration::from_millis(85 + i),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }
        let out4 = sender.on_ack_received(20, 0, &[(16, 5)], &[], t0 + Duration::from_millis(90));
        assert!(!out4.rate_sample.is_app_limited);
        // 6000B delivered over max(send_elapsed=4ms, ack_elapsed=5ms) = 5ms -> 1.2 MB/s.
        assert!(
            (1_000_000..=1_400_000).contains(&out4.rate_sample.delivery_rate_bps),
            "unexpected steady rate_sample: {:?}",
            out4.rate_sample
        );
    }

    #[test]
    fn post_app_limited_packet_loss_preserves_app_limited_until_boundary() {
        let mut sender = ArqSender::new(Duration::ZERO);
        let t0 = Instant::now();
        sender.rtt.update_at(20_000, 0, t0);

        // PN 1 (1000B) in flight when mark_app_limited() is called -> app_limited_until = 1000
        let pn1 = sender.alloc_pn();
        sender.on_packet_sent(SentPacket {
            pn: pn1,
            sent_at: t0,
            bytes: 1000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            path_id: 0,
            frames: vec![Frame::Ping],
        });
        sender.mark_app_limited();
        assert!(sender.is_app_limited());

        // PN 2 (1200B), PN 3..=6 sent AFTER mark_app_limited()
        for i in 0..5u64 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: t0 + Duration::from_millis(1 + i),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }
        // Suppose PN 2 (sent AFTER mark_app_limited) is lost while PN 1 is still unacked and PN 3..=5 ACKed:
        //Wait: ACK only PN 3..=5 (3600B delivered >= 1000B clears app_limited via delivery), so test
        // instead when PN 2 is FEC-recovered (`fec_ranges = &[(2, 1)]`) while `delivered == 0`!
        let _ = sender.on_ack_received(2, 0, &[], &[(2, 1)], t0 + Duration::from_millis(10));
        // PN 1 is STILL in flight and `delivered == 0`, so sender must remain app_limited!
        assert!(sender.is_app_limited());

        // Now ACK PN 1 -> delivered reaches 1000 == app_limited_until -> clears cleanly
        let _ = sender.on_ack_received(2, 0, &[(1, 1)], &[], t0 + Duration::from_millis(15));
        assert!(!sender.is_app_limited());
    }

    #[test]
    fn post_idle_delivery_rate_excludes_propagation_rtt() {
        let mut sender = ArqSender::new(Duration::ZERO);
        let t0 = Instant::now();
        sender.rtt.update_at(120_000, 0, t0);

        // Send 54 x 1200B (~64 KiB) over 5.4 ms (0.1 ms spacing -> ~96 Mbit/s).
        for i in 0..54u64 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(SentPacket {
                pn,
                sent_at: t0 + Duration::from_micros(i * 100),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: vec![Frame::Ping],
            });
        }
        // First ACK arrives 1 RTT (120 ms) later with the first 2 packets.
        let _ = sender.on_ack_received(2, 0, &[(1, 2)], &[], t0 + Duration::from_millis(120));
        // Remaining 52 packets arrive over the next 5.2 ms.
        let out =
            sender.on_ack_received(54, 0, &[(3, 52)], &[], t0 + Duration::from_micros(125_200));
        assert!(
            out.rate_sample.delivery_rate_bps >= 8_000_000,
            "post-idle rate sample must exclude propagation RTT, got {} B/s",
            out.rate_sample.delivery_rate_bps
        );
    }

    #[test]
    fn interleaved_fec_repair_pn_does_not_trigger_gap_ack() {
        let t0 = Instant::now();
        let mut rx = AckReceiver::new(1024);
        rx.on_physical_recv(1, true, false, t0);
        // PN 2 is a repair packet, PN 3 is the next data packet.
        rx.on_physical_recv(2, false, true, t0);
        rx.on_physical_recv(3, true, false, t0);
        assert!(
            !rx.ack_immediate,
            "interleaved FEC repair PN must not look like a data gap"
        );
    }

    #[test]
    fn multipath_rack_ignores_cross_path_rtt_skew_and_detects_real_loss() {
        let t0 = Instant::now();
        let mut sender = ArqSender::new(Duration::ZERO);
        // Path 0 (fast 20 ms) and Path 1 (slower 55 ms -> 35 ms skew).
        let mk = |pn, sent_at, path_id| SentPacket {
            pn,
            sent_at,
            bytes: 1200,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            path_id,
            frames: vec![Frame::Ping],
        };
        let p1 = sender.alloc_pn(); // path 1 slow
        sender.on_packet_sent(mk(p1, t0, 1));
        for _ in 0..4 {
            let pn = sender.alloc_pn(); // path 0 fast
            sender.on_packet_sent(mk(pn, t0, 0));
        }
        // ACKs for all 4 fast path-0 packets arrive at t0 + 20 ms.
        let out_fast = sender.on_ack_received(5, 0, &[(2, 4)], &[], t0 + Duration::from_millis(20));
        assert!(
            out_fast.lost_packets.is_empty(),
            "cross-path RTT skew must not falsely declare path-1 packet lost"
        );
        // Path-1 packet arrives at t0 + 55 ms -> must NOT inflate reo_extra_grace.
        let out_slow = sender.on_ack_received(5, 0, &[(1, 1)], &[], t0 + Duration::from_millis(55));
        assert!(out_slow.lost_packets.is_empty());
        assert_eq!(sender.reo_extra_grace(), Duration::ZERO);

        // Real loss on path 0: send 4 packets on path 0, ACK only the last 3 -> detects PN 6 lost.
        let lost_pn = sender.alloc_pn();
        sender.on_packet_sent(mk(lost_pn, t0 + Duration::from_millis(60), 0));
        for _ in 0..3 {
            let pn = sender.alloc_pn();
            sender.on_packet_sent(mk(pn, t0 + Duration::from_millis(60), 0));
        }
        let out_real = sender.on_ack_received(
            lost_pn + 3,
            0,
            &[(lost_pn + 1, 3)],
            &[],
            t0 + Duration::from_millis(80),
        );
        assert_eq!(out_real.lost_packets.len(), 1);
        assert_eq!(out_real.lost_packets[0].pn, lost_pn);
    }
}
