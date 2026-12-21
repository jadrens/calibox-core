//! ADTP v1 Congestion Control (Retransmit Mode: `Bbr3`, `Copa`, `BrutalGuarded`, `Brutal`),
//! EDT Pacer, and Lossless Hot-Switching (`CcStateSnapshot`).

use std::time::{Duration, Instant};

use crate::arq::{DeliveryRateSample, MIN_RTT_FILTER_WINDOW};
use crate::config::{CcAlgo, Startup, StartupOverrides};
use crate::retx_ml::{Advisor, Profile};

/// Default initial congestion window (24 KiB ≈ 17 MSS: 1.6x Linux TCP IW10 for fast WAN
/// ramp-up while fitting cleanly inside 32 KiB shallow ISP token-bucket policers on RTT 1).
pub const INITIAL_CWND_BYTES: u64 = 24 * 1024;
/// Minimum congestion window (4 MSS ~ 6 KiB).
pub const MIN_CWND_BYTES: u64 = 6 * 1024;
/// Maximum congestion window (32 MiB).
pub const MAX_CWND_BYTES: u64 = 32 * 1024 * 1024;

/// Unified CC state snapshot for lossless algorithm hot-switching (ADTP v1 §8.2).
#[derive(Clone, Copy, Debug)]
pub struct CcStateSnapshot {
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub min_rtt_us: u64,
    pub srtt_us: u64,
    pub est_btl_bw_bps: u64,
    pub bytes_in_flight: u64,
    pub last_switch_instant: Instant,
}

impl Default for CcStateSnapshot {
    fn default() -> Self {
        Self {
            cwnd_bytes: INITIAL_CWND_BYTES,
            pacing_rate_bps: 64 * 1024 * 1024, // 64 MB/s initial pacing before first RTT sample
            min_rtt_us: 100_000,
            srtt_us: 100_000,
            est_btl_bw_bps: 16 * 1024 * 1024,
            bytes_in_flight: 0,
            last_switch_instant: Instant::now(),
        }
    }
}

/// Peak physical delivery measured over a full bulk RTT.
#[derive(Clone, Copy, Debug)]
pub struct RetxPath {
    pub(crate) reverse: bool,
    pub(crate) rate: u64,
    pub(crate) rtt_us: u64,
    pub(crate) observed: Instant,
}

struct Resume {
    path: RetxPath,
    flight: u64,
    pace: u64,
    sent: u64,
    first_ack: Option<Instant>,
    delivered: u64,
}

// Only probe with real queued data. A low delivery sample without an actual
// attempt at the old peak says nothing about the new path capacity.
struct PeakProbe {
    target: u64,
    train: Option<Instant>,
    bytes: u64,
    attempted: Option<Instant>,
    low: Option<RetxPath>,
    queued_bytes: u64,
    confirmed: bool,
}

impl PeakProbe {
    fn sent(&mut self, bytes: u64, now: Instant) {
        if self.attempted.is_some() || self.confirmed {
            return;
        }
        let Some(start) = self.train else {
            self.train = Some(now);
            return;
        };
        self.bytes += bytes;
        let us = now.saturating_duration_since(start).as_micros();
        if self.bytes >= INITIAL_CWND_BYTES && us >= 2_000 {
            if self.bytes as u128 * 1_000_000 >= self.target as u128 * us {
                self.attempted = Some(now);
            }
            self.train = Some(now);
            self.bytes = 0;
        }
    }

    fn observe(&mut self, sample: RetxPath, bulk: bool, pressured: bool) -> Option<RetxPath> {
        // The first partial ACK can close a window before feedback for
        // the train arrives. Allow a bounded wait for its queue to appear.
        let horizon = Duration::from_micros(sample.rtt_us * 4);
        if self
            .attempted
            .is_some_and(|sent| sample.observed.saturating_duration_since(sent) > horizon)
        {
            self.attempted = None;
        }
        self.train = None;
        self.bytes = 0;
        if sample.rate >= self.target * 3 / 4 {
            self.confirmed = false;
            self.attempted = None;
        }
        if !bulk || sample.rate >= self.target * 3 / 4 {
            self.low = None;
            return None;
        }
        if let Some(prev) = self.low.take()
            && sample.observed.saturating_duration_since(prev.observed) <= horizon
            // A large drop can empty the queue during backoff. Confirm with
            // another busy RTT below half the peak even if delay recovered.
            && (pressured || prev.rate.max(sample.rate) < self.target / 2)
        {
            self.confirmed = true;
            return Some(RetxPath {
                rate: prev.rate.max(sample.rate),
                ..sample
            });
        }
        if pressured && self.attempted.take().is_some() {
            self.low = Some(sample);
        }
        None
    }
}

/// Pluggable congestion control trait.
pub trait CongestionController: Send + Sync {
    fn algo(&self) -> CcAlgo;
    fn resume(&mut self, _path: RetxPath) -> bool {
        false
    }
    fn cancel_resume(&mut self) {}
    fn confirmed_decline(&self) -> bool {
        false
    }
    fn learned_path(&self) -> Option<RetxPath> {
        None
    }
    fn set_startup(&mut self, startup: Startup) {
        self.configure_startup(startup, StartupOverrides::default());
    }
    fn configure_startup(&mut self, _startup: Startup, _overrides: StartupOverrides) {}
    fn set_ml_startup(&mut self, _enabled: bool) {}
    fn startup_profile(&self) -> &'static str {
        "base"
    }
    fn cwnd_bytes(&self) -> u64;
    fn pacing_rate_bps(&self) -> u64;
    fn on_packet_sent(&mut self, bytes: u64, now: Instant);
    /// Feed a packet-level delivery rate sample from `ArqSender` (IETF
    /// `draft-cheng-iccrg-delivery-rate-estimation`). Default no-op for controllers
    /// that do not consume per-ACK delivery rate samples.
    fn on_rate_sample(&mut self, _sample: DeliveryRateSample) {}
    /// `phys_acked_bytes`: physically received bytes.
    /// `fec_recovered_bytes`: bytes recovered by FEC (counted as link loss for CC).
    /// `lost_bytes`: bytes declared lost by ARQ.
    #[allow(clippy::too_many_arguments)]
    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    );
    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot;
    /// Apply first-RTT post-switch pacing rate clamp `[0.75x, 1.25x]`.
    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant);
}

#[inline]
fn apply_clamp(rate: u64, clamp: Option<(u64, Instant)>, now: Instant) -> u64 {
    if let Some((base, until)) = clamp
        && now < until
    {
        let lo = (base * 3) / 4;
        let hi = (base * 5) / 4;
        return rate.clamp(lo.max(16_384), hi.max(lo.max(16_384)));
    }
    rate.max(16_384)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InitialTrain {
    first_ack: Option<Instant>,
    bytes: u64,
    pub(crate) limit: Option<u64>,
}

impl InitialTrain {
    // ACK dispersion inside the initial burst gives an early pacing ceiling.
    // Ignore compressed ACKs, sparse transfers and later flights. This hint
    // never raises the pacing rate or enters the bandwidth max filter.
    pub(crate) fn observe(&mut self, acked: u64, now: Instant, min_rtt_us: u64, initial: u64) {
        if acked == 0 || self.bytes >= initial / 2 {
            return;
        }
        let Some(start) = self.first_ack else {
            self.first_ack = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(start).as_micros();
        if elapsed >= u128::from(min_rtt_us / 2) {
            return;
        }
        self.bytes = self.bytes.saturating_add(acked);
        if elapsed >= 400 && ((initial / 2).min(8_000)..=initial).contains(&self.bytes) {
            self.limit = Some(self.bytes * 1_035_000 / elapsed as u64);
        }
    }
}

/// BBRv3 congestion controller (Startup + ProbeBW + lightweight ProbeRTT + 12-RTT max-bw filter).
pub struct Bbr3 {
    cwnd: u64,
    pacing_rate: u64,
    btl_bw: u64,
    bw_window: [u64; 12],
    bw_window_idx: usize,
    min_rtt_us: u64,
    min_rtt_stamp: Instant,
    srtt_us: u64,
    in_startup: bool,
    startup: Startup,
    overrides: StartupOverrides,
    in_probe_rtt: bool,
    probe_rtt_done_at: Option<Instant>,
    has_bw_sample: bool,
    has_rtt_sample: bool,
    window_active: bool,
    startup_stall_rounds: u8,
    train: InitialTrain,
    advisor: Option<Advisor>,
    resume: Option<Resume>,
    peak_probe: Option<PeakProbe>,
    previous: Option<RetxPath>,
    learned: Option<RetxPath>,
    prev_round_bw: u64,
    probe_phase: u8,
    probe_up_rounds: u8,
    policer_cliff_rounds: u8,
    phase_start: Instant,
    delivered_in_window: u64,
    lost_in_window: u64,
    max_sampler_bw_in_window: u64,
    window_has_sampler: bool,
    window_has_non_app_limited: bool,
    window_start: Instant,
    clamp: Option<(u64, Instant)>,
}

impl Bbr3 {
    pub fn from_snapshot(snap: &CcStateSnapshot) -> Self {
        let now = Instant::now();
        let hot_switched = snap.bytes_in_flight > 0;
        let init_bw = snap.est_btl_bw_bps.max(64 * 1024);
        let mut bw_window = [0u64; 12];
        if hot_switched {
            bw_window[0] = init_bw;
        }
        Self {
            cwnd: snap.cwnd_bytes.clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: snap.pacing_rate_bps.max(64 * 1024),
            btl_bw: init_bw,
            bw_window,
            bw_window_idx: 0,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            min_rtt_stamp: now,
            srtt_us: snap.srtt_us.max(1_000),
            in_startup: true,
            startup: Startup::Normal,
            overrides: StartupOverrides::default(),
            in_probe_rtt: false,
            probe_rtt_done_at: None,
            has_bw_sample: hot_switched,
            has_rtt_sample: hot_switched,
            window_active: hot_switched,
            startup_stall_rounds: 0,
            train: InitialTrain::default(),
            advisor: None,
            resume: None,
            peak_probe: None,
            previous: None,
            learned: None,
            prev_round_bw: if hot_switched { init_bw } else { 0 },
            probe_phase: 0,
            probe_up_rounds: 0,
            policer_cliff_rounds: 0,
            phase_start: now,
            delivered_in_window: 0,
            lost_in_window: 0,
            max_sampler_bw_in_window: 0,
            window_has_sampler: false,
            window_has_non_app_limited: false,
            window_start: now,
            clamp: None,
        }
    }

    /// True while BBRv3 is in lightweight `PROBE_RTT` (`0.5 * BDP` drain).
    #[inline]
    pub fn is_in_probe_rtt(&self) -> bool {
        self.in_probe_rtt
    }

    #[inline]
    fn record_bw_sample(&mut self, bw: u64) {
        if bw == 0 {
            return;
        }
        self.bw_window[self.bw_window_idx] = bw;
        self.bw_window_idx = (self.bw_window_idx + 1) % self.bw_window.len();
        self.btl_bw = self.bw_window.iter().copied().max().unwrap_or(bw).max(64 * 1024);
    }

    #[inline]
    fn scale_bw_ceiling(&mut self, num: u64, den: u64, floor: u64) {
        let new_bw = ((self.btl_bw * num) / den).max(floor);
        self.btl_bw = new_bw;
        for slot in &mut self.bw_window {
            if *slot > new_bw {
                *slot = new_bw;
            }
        }
    }
}

impl CongestionController for Bbr3 {
    fn learned_path(&self) -> Option<RetxPath> {
        self.learned
    }

    fn confirmed_decline(&self) -> bool {
        self.peak_probe
            .as_ref()
            .is_some_and(|probe| probe.confirmed)
    }

    fn resume(&mut self, path: RetxPath) -> bool {
        // Reverse traffic proves neither symmetry nor forward capacity.
        let (rate, flight) = if path.reverse {
            let rate = (path.rate / 2).min(8_000_000);
            (rate, (rate * path.rtt_us / 2_000_000).min(64 * 1024))
        } else {
            // Scale the history overlay independently of ACK-driven growth.
            let (percent, cap, thirds) = match self.startup {
                Startup::Conservative => (50, 32, 2),
                Startup::Normal => (100, 64, 2),
                Startup::Aggressive => (100, 128, 3),
                Startup::Insane => (100, 256, 4),
            };
            let percent = self.overrides.retx_warm_percent.unwrap_or(percent);
            let cap = self.overrides.retx_warm_cap_mb_s.unwrap_or(cap);
            let rate = (path.rate.saturating_mul(u64::from(percent)) / 100).min(u64::from(cap) * 1_000_000);
            let bdp = rate * path.rtt_us / 1_000_000;
            let flight = match self.overrides.retx_warm_bdp_percent {
                Some(p) => bdp * u64::from(p) / 100,
                None => bdp * thirds / 3,
            };
            (rate, flight.min(self.overrides.warm_cap(self.startup)))
        };
        if flight <= self.overrides.initial_cwnd(self.startup) || self.has_rtt_sample {
            return false;
        }
        // History is an overlay. Keep normal ACK growth, ML and the bandwidth
        // filter independent so removing the hint reveals the live controller.
        self.peak_probe = (!path.reverse).then_some(PeakProbe {
            target: path.rate,
            train: None,
            bytes: 0,
            attempted: None,
            low: None,
            queued_bytes: 0,
            confirmed: false,
        });
        self.resume = Some(Resume {
            path,
            flight,
            pace: rate,
            sent: 0,
            first_ack: None,
            delivered: 0,
        });
        true
    }

    fn cancel_resume(&mut self) {
        self.resume = None;
    }

    fn configure_startup(&mut self, startup: Startup, overrides: StartupOverrides) {
        if !self.window_active && !self.has_rtt_sample && self.resume.is_none() {
            self.startup = startup;
            self.overrides = overrides;
            self.cwnd = overrides.initial_cwnd(startup);
            self.pacing_rate = overrides.initial_pacing(startup);
        }
    }

    fn set_ml_startup(&mut self, enabled: bool) {
        self.advisor = (enabled && !self.has_rtt_sample).then(Advisor::default);
    }

    fn startup_profile(&self) -> &'static str {
        self.advisor.as_ref().map_or("base", |a| a.profile.name())
    }

    fn algo(&self) -> CcAlgo {
        CcAlgo::Bbr3
    }

    fn cwnd_bytes(&self) -> u64 {
        self.resume
            .as_ref()
            .map_or(self.cwnd, |t| self.cwnd.max(t.flight))
    }

    fn pacing_rate_bps(&self) -> u64 {
        match &self.resume {
            // Preserve the normal initial burst. Before feedback, only bytes
            // beyond the cold initial window need the historical pacer.
            Some(t) if !self.has_rtt_sample && t.sent >= self.overrides.initial_cwnd(self.startup) => t.pace,
            Some(t) if self.has_rtt_sample => self.pacing_rate.max(t.pace),
            _ => self.pacing_rate,
        }
    }

    fn on_packet_sent(&mut self, bytes: u64, now: Instant) {
        if let Some(probe) = &mut self.peak_probe
            && !self.in_probe_rtt
            && (self.in_startup || self.probe_phase == 0)
            && self
                .resume
                .as_ref()
                .is_none_or(|t| t.sent >= self.overrides.initial_cwnd(self.startup))
        {
            probe.sent(bytes, now);
        }
        if let Some(t) = &mut self.resume {
            t.sent += bytes;
        }
        if !self.window_active && bytes > 0 {
            self.window_active = true;
            self.window_start = now;
        }
    }

    fn on_rate_sample(&mut self, sample: DeliveryRateSample) {
        if sample.is_app_limited
            && let Some(advisor) = &mut self.advisor
        {
            advisor.inactive = true;
        }
        if sample.delivery_rate_bps == 0 {
            return;
        }
        // Account for L2 wire header framing (~3.5% Eth/IP/UDP charged to pacer).
        let sample_l2 = (sample.delivery_rate_bps as u128 * 1035 / 1000) as u64;
        self.window_has_sampler = true;
        if !sample.is_app_limited {
            self.window_has_non_app_limited = true;
        }
        if sample_l2 > self.max_sampler_bw_in_window {
            self.max_sampler_bw_in_window = sample_l2;
        }
        // Even when app-limited, a delivery sample exceeding our current bottleneck
        // estimate proves the path supports at least that rate — adopt it immediately.
        if sample.is_app_limited && sample_l2 > self.btl_bw && self.has_bw_sample {
            self.record_bw_sample(sample_l2);
        }
    }

    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    ) {
        if let Some(trial) = &mut self.resume {
            let base = trial.path.rtt_us;
            let elapsed = now.saturating_duration_since(*trial.first_ack.get_or_insert(now));
            trial.delivered += phys_acked_bytes;
            let slow =
                elapsed >= Duration::from_micros(base / 2) && trial.delivered < trial.flight / 4;
            if lost_bytes > 0
                || slow
                || min_rtt_us.abs_diff(base) > (base / 4).max(2_000)
                || queueing_delay_us > (base / 8).clamp(4_000, 15_000)
            {
                self.cancel_resume();
            } else if trial.delivered >= trial.flight * 3 / 4 {
                self.resume = None;
            }
        }
        self.srtt_us = srtt_us.max(1_000);
        let incoming_min_rtt = min_rtt_us.max(1_000);
        let mut route_min_rtt_jumped = false;
        if !self.has_rtt_sample {
            self.has_rtt_sample = true;
            self.min_rtt_us = incoming_min_rtt;
            self.min_rtt_stamp = now;
        } else if incoming_min_rtt < self.min_rtt_us {
            self.min_rtt_us = incoming_min_rtt;
            self.min_rtt_stamp = now;
        } else if incoming_min_rtt > self.min_rtt_us {
            // RttEstimator expired its 10s min_rtt window upward (e.g. carrier route shift);
            // only refresh min_rtt_stamp when the upward jump crosses hysteresis (> max(12.5%, 4ms))
            // so slow creeping bufferbloat never starves periodic 10-second PROBE_RTT cycles.
            let jump_thresh = self
                .min_rtt_us
                .saturating_add((self.min_rtt_us / 8).max(4_000));
            route_min_rtt_jumped = !self.in_startup && incoming_min_rtt > jump_thresh;
            self.min_rtt_us = incoming_min_rtt;
            if route_min_rtt_jumped {
                self.min_rtt_stamp = now;
            }
        }
        if self.in_startup {
            self.min_rtt_stamp = now;
        }

        let is_ultra_low_rtt = self.min_rtt_us < 2_000;
        if !self.in_startup && !is_ultra_low_rtt {
            if self.in_probe_rtt {
                if self.probe_rtt_done_at.is_some_and(|done| now >= done) {
                    self.in_probe_rtt = false;
                    self.probe_rtt_done_at = None;
                    self.min_rtt_us = incoming_min_rtt;
                    self.min_rtt_stamp = now;
                    self.probe_phase = 2; // Return to ProbeBW CRUISE
                    self.probe_up_rounds = 0;
                    self.phase_start = now;
                }
            } else if now.saturating_duration_since(self.min_rtt_stamp) >= MIN_RTT_FILTER_WINDOW
                || route_min_rtt_jumped
            {
                // Lightweight BBRv3 PROBE_RTT: drain to 0.5 * BDP for max(200ms, SRTT)
                // to measure true unqueued propagation RTT without stalling high-BDP WANs.
                self.in_probe_rtt = true;
                self.min_rtt_stamp = now;
                let probe_dur =
                    Duration::from_millis(200).max(Duration::from_micros(self.srtt_us));
                self.probe_rtt_done_at = Some(now + probe_dur);
            }
        }

        let win_dur = Duration::from_micros(self.srtt_us.clamp(4_000, 500_000));
        let min_sample_bytes = (INITIAL_CWND_BYTES / 4).min(64 * 1024);
        if !self.window_active
            || ((self.delivered_in_window + self.lost_in_window) < min_sample_bytes
                && now.saturating_duration_since(self.window_start) > win_dur.saturating_mul(2))
        {
            // Reset stale window after idle / app-limited pauses (e.g. small PINGs or keepalives)
            // so idle time never divides the first bandwidth sample of a new burst.
            self.window_active = true;
            self.window_start = now;
            self.delivered_in_window = 0;
            self.lost_in_window = 0;
            self.max_sampler_bw_in_window = 0;
            self.window_has_sampler = false;
            self.window_has_non_app_limited = false;
        }
        self.delivered_in_window += phys_acked_bytes;
        // Count unrecovered ARQ losses and FEC-recovered bytes in the windowed loss tally,
        // evaluated once per RTT window rather than per individual ACK.
        self.lost_in_window += lost_bytes + fec_recovered_bytes;

        let elapsed = now.saturating_duration_since(self.window_start);
        // Require a meaningful delivery sample before closing a bandwidth window so the very
        // first partial ACK arriving after an idle/handshake gap does not poison btl_bw or
        // trigger premature STARTUP exit.
        let congested_now = queueing_delay_us > (self.min_rtt_us / 4).max(15_000);
        if congested_now && let Some(probe) = &mut self.peak_probe {
            probe.queued_bytes += phys_acked_bytes;
        }
        if elapsed >= win_dur && (self.delivered_in_window + self.lost_in_window) >= min_sample_bytes
        {
            let raw_bw = ((self.delivered_in_window as f64) / elapsed.as_secs_f64().max(0.001)) as u64;
            let win_total = self.delivered_in_window + self.lost_in_window;
            let loss_bps = if win_total > 0 {
                (self.lost_in_window as u128 * 10_000 / win_total as u128) as u64
            } else {
                0
            };
            let bulk = !self.in_probe_rtt
                && self.window_has_non_app_limited
                && (2_000..=500_000).contains(&self.min_rtt_us)
                && self.delivered_in_window >= INITIAL_CWND_BYTES;
            let sample = RetxPath {
                reverse: false,
                rate: raw_bw,
                rtt_us: self.min_rtt_us,
                observed: now,
            };
            let pressured = congested_now || loss_bps > 200;
            if let Some(probe) = &mut self.peak_probe {
                let queued = std::mem::take(&mut probe.queued_bytes);
                let pressure = loss_bps > 200 || queued >= self.delivered_in_window / 4;
                if let Some(lower) = probe.observe(sample, bulk, pressure) {
                    self.learned = Some(lower);
                }
            }
            if bulk && !pressured {
                if let Some(prev) = self.previous.replace(sample)
                    && now.duration_since(prev.observed) <= win_dur * 3
                    && prev.rtt_us.abs_diff(sample.rtt_us) <= sample.rtt_us / 4
                {
                    let peak = prev.rate.max(raw_bw);
                    if self.learned.is_none_or(|old| peak > old.rate) {
                        self.learned = Some(RetxPath {
                            rate: peak,
                            ..sample
                        });
                    }
                }
            } else {
                self.previous = None;
            }
            let window_app_limited = self.window_has_sampler && !self.window_has_non_app_limited;
            // Use full-RTT window average on steady bulk traffic (immune to sub-RTT burst spikes),
            // and use the packet-level DeliveryRateSample when the window is app-limited
            // (intermittent RPC/web traffic) or when no full-RTT bytes accumulated.
            let fallback_bw_l2 = (raw_bw as u128 * 1035 / 1000) as u64;
            let bw_l2 = if window_app_limited && self.max_sampler_bw_in_window > 0 {
                self.max_sampler_bw_in_window.max(fallback_bw_l2)
            } else if fallback_bw_l2 > 0 {
                fallback_bw_l2
            } else {
                self.max_sampler_bw_in_window
            };
            // Compensate non-congestive random loss (<=11%) when queueing delay is low so
            // random WAN drops do not erode estimated pipe capacity.
            let bw = if !congested_now && loss_bps > 0 && loss_bps <= 1200 {
                let eff_den = (10_000 - loss_bps.min(1100)) as u128;
                ((bw_l2 as u128 * 10_000) / eff_den) as u64
            } else {
                bw_l2
            };

            if !self.in_probe_rtt {
                if window_app_limited {
                    // App-limited window (e.g. intermittent web/RPC bursts): never erode
                    // btl_bw downward or advance STARTUP stall rounds, but still adopt higher
                    // samples that prove additional pipe capacity — UNLESS severe loss (>15%
                    // over >=48 KiB, or >2% with congestion queue) proves we hit a policer/wall!
                    if !self.has_bw_sample {
                        if bw > 0 {
                            self.record_bw_sample(bw);
                            self.prev_round_bw = self.btl_bw;
                            self.has_bw_sample = true;
                        }
                    } else if bw > self.btl_bw {
                        self.record_bw_sample(bw);
                    }
                    if self.in_startup
                        && ((loss_bps > 200 && congested_now)
                            || (loss_bps > 1500 && win_total >= 48 * 1024))
                    {
                        self.scale_bw_ceiling(92, 100, 256 * 1024);
                        self.in_startup = false;
                        self.probe_phase = 1;
                        self.probe_up_rounds = 0;
                        self.phase_start = now;
                        self.policer_cliff_rounds = 0;
                    }
                } else {
                    let prev_btl_bw = self.btl_bw;
                    let round_ref_bw = self.prev_round_bw;
                    let first_sample = !self.has_bw_sample;
                    if first_sample {
                        if bw > 0 {
                            self.record_bw_sample(bw);
                            self.prev_round_bw = self.btl_bw;
                            self.has_bw_sample = true;
                        }
                    } else {
                        // True 12-RTT sliding max-filter (spans 2 full ProbeBW cycles): random loss dips
                        // or ProbeDOWN (0.85x) never erode btl_bw downward.
                        self.record_bw_sample(bw);
                    }

                    if self.in_startup && self.has_bw_sample && !first_sample {
                        // BBRv3 STARTUP full-pipe detection: exit after consecutive full-RTT
                        // rounds with < 25% bandwidth growth (1.25x threshold). Under non-congestive
                        // random loss (>1.5%), require 4 rounds so a single retransmission gap does
                        // not exit STARTUP prematurely.
                        let stall_limit = self.overrides.retx_stall_rounds
                            .unwrap_or(if !congested_now && loss_bps > 150 { 4 } else { 3 });
                        // A 25% flight cap cannot reliably clear a 25% growth test.
                        let progress = u64::from(self.overrides.retx_progress_percent
                            .unwrap_or(if self.startup == Startup::Conservative { 110 } else { 125 }));
                        if self.prev_round_bw == 0 || self.btl_bw >= self.prev_round_bw * progress / 100 {
                            self.prev_round_bw = self.btl_bw;
                            self.startup_stall_rounds = 0;
                        } else {
                            self.startup_stall_rounds = self.startup_stall_rounds.saturating_add(1);
                            if u16::from(self.startup_stall_rounds) >= stall_limit {
                                self.in_startup = false;
                            }
                        }
                    } else if !self.in_startup
                        && self.probe_phase == 0
                        && !congested_now
                        && prev_btl_bw > 0
                        && bw >= (prev_btl_bw * 106) / 100
                    {
                        // Real BBRv3 PROBE_UP continuation: while bandwidth is still growing and
                        // queueing delay is low, escalate PROBE_UP gain (1.15x -> 1.35x -> 1.75x)
                        // and stay in PROBE_UP rather than dropping to CRUISE.
                        self.probe_up_rounds = self.probe_up_rounds.saturating_add(1).min(4);
                        self.phase_start = now;
                    }

                    // Windowed BBRv3 loss guardrail (at most once per RTT window):
                    // Distinguish real congestion (elevated queueing delay) or severe policer cliff
                    // (>15% loss with stalled bw) from non-congestive random WAN/wireless loss (2-8%).
                    if win_total > 0 && !first_sample {
                        let stalled_bw =
                            round_ref_bw > 0 && bw <= (round_ref_bw * 115) / 100;
                        if loss_bps > 200 && congested_now {
                            self.scale_bw_ceiling(88, 100, 512 * 1024);
                            self.in_startup = false;
                            self.policer_cliff_rounds = 0;
                        } else if loss_bps > 1500 && stalled_bw {
                            // Require either a statistically significant sample (>=96 KiB, ~70 pkts)
                            // or 2 consecutive high-loss stalled rounds so binomial variance on a
                            // small 20-pkt STARTUP RTT under 5% random loss never kills STARTUP early.
                            self.policer_cliff_rounds =
                                self.policer_cliff_rounds.saturating_add(1);
                            if win_total >= 96 * 1024 || self.policer_cliff_rounds >= 2 {
                                if self.in_startup {
                                    self.scale_bw_ceiling(92, 100, 256 * 1024);
                                    self.in_startup = false;
                                } else {
                                    self.scale_bw_ceiling(94, 100, 256 * 1024);
                                }
                                // Drain policer immediately via PROBE_DOWN instead of staying in PROBE_UP.
                                self.probe_phase = 1;
                                self.probe_up_rounds = 0;
                                self.phase_start = now;
                                self.policer_cliff_rounds = 0;
                            }
                        } else {
                            self.policer_cliff_rounds = 0;
                        }
                    }
                }
            }

            self.delivered_in_window = 0;
            self.lost_in_window = 0;
            self.max_sampler_bw_in_window = 0;
            self.window_has_sampler = false;
            self.window_has_non_app_limited = false;
            self.window_start = now;
        }

        // Queuing increases the smoothed RTT, not the path capacity.
        let rtt_for_bdp = self.min_rtt_us.max(2_000);
        let bdp = (self.btl_bw as u128 * rtt_for_bdp as u128 / 1_000_000) as u64;
        if is_ultra_low_rtt {
            let target_cwnd = ((bdp as u128 * 225) / 100) as u64;
            self.cwnd = target_cwnd
                .max(1024 * 1024)
                .clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
            self.pacing_rate = apply_clamp(
                self.btl_bw.saturating_mul(2).max(1_000_000_000),
                self.clamp,
                now,
            );
            return;
        }
        if self.in_probe_rtt {
            self.cwnd = (bdp / 2).clamp(MIN_CWND_BYTES, MAX_CWND_BYTES);
            self.pacing_rate = apply_clamp(self.btl_bw, self.clamp, now);
            return;
        }

        // Normal STARTUP retains 2.77x pacing and 2.89x cwnd gain. Other tiers
        // use the nominal ACK growth factor for both. All share the 6-RTT ProbeBW cycle:
        // 0=UP(1.15x initial probe -> 1.35x -> 1.75x only when bw genuinely grows, held 1.5*SRTT),
        // 1=DOWN(0.85x), 2..=5=CRUISE(1.0x, 2.25x cwnd)
        let (gain_num, gain_den, cwnd_num, cwnd_den) = if self.in_startup {
            let (pace, window) = if self.startup == Startup::Normal {
                (277, 289)
            } else {
                let gain = 100 + 25 * self.startup.growth_quarters() as u16;
                (gain, gain)
            };
            let pace = self.overrides.retx_pacing_gain_percent.unwrap_or(pace);
            let window = self.overrides.retx_cwnd_gain_percent.unwrap_or(window);
            (u64::from(pace), 100, u64::from(window), 100)
        } else {
            let phase_dur = if self.probe_phase == 0 {
                Duration::from_micros((self.srtt_us.saturating_mul(3)) / 2)
            } else {
                Duration::from_micros(self.srtt_us)
            };
            if now.saturating_duration_since(self.phase_start) >= phase_dur {
                if self.probe_phase == 0 {
                    self.probe_up_rounds = 0;
                }
                self.probe_phase = (self.probe_phase + 1) % 6;
                self.phase_start = now;
            }
            match self.probe_phase {
                0 => {
                    let up_gain = match self.probe_up_rounds {
                        0 => 115u64,
                        1 => 135u64,
                        _ => 175u64,
                    };
                    (up_gain, 100u64, 250u64, 100u64)
                }
                1 => (85u64, 100u64, 200u64, 100u64),  // 0.85x pacing, 2.00x cwnd
                _ => (100u64, 100u64, 225u64, 100u64), // 1.00x pacing, 2.25x cwnd
            }
        };

        let target_cwnd = ((bdp as u128 * cwnd_num as u128) / cwnd_den as u128) as u64;
        let raw_rate = if self.in_startup {
            self.train.observe(phys_acked_bytes, now, self.min_rtt_us, self.overrides.initial_cwnd(self.startup));
            let profile = if let Some(advisor) = &mut self.advisor
                && !advisor.inactive
            {
                advisor.observe(
                    self.min_rtt_us,
                    self.train.bytes,
                    self.train.limit,
                    phys_acked_bytes,
                    lost_bytes,
                    queueing_delay_us,
                );
                advisor.profile
            } else {
                Profile::Base
            };
            // A partial first ACK must not turn the default bandwidth into a
            // multi-megabyte flight before the first measured window.
            // Profiles can adjust ACK growth and lower the pacing ceiling. Queue and window
            // guards still apply independently of the selected profile.
            let growth = if congested_now {
                0
            } else if self.advisor.is_some() {
                phys_acked_bytes.saturating_mul(profile.growth_quarters()) / 4
            } else {
                phys_acked_bytes.saturating_mul(self.overrides.growth_percent(self.startup)) / 100
            };
            let grown = self.cwnd.saturating_add(growth);
            let target = if self.has_bw_sample { target_cwnd } else { 0 };
            let initial = self.overrides.initial_cwnd(self.startup);
            // Several new connections can share the same queue. Bound the
            // conservative flight after measuring capacity, leaving room for
            // the first small windows to grow despite partial delivery samples.
            let conservative = self.startup == Startup::Conservative;
            let flight_limit = self.overrides.retx_flight_limit_percent.unwrap_or(if conservative { 125 } else { 0 });
            let max_flight = if flight_limit > 0 && self.has_bw_sample {
                (bdp.saturating_mul(u64::from(flight_limit)) / 100).clamp(initial * 4, MAX_CWND_BYTES)
            } else {
                MAX_CWND_BYTES
            };
            self.cwnd = grown.max(target).clamp(initial, max_flight);
            let cwnd_rate = self.cwnd * 1_000_000 / rtt_for_bdp;
            let measured = if self.has_bw_sample { self.btl_bw } else { 0 };
            let estimate = measured.max(self.max_sampler_bw_in_window);
            let startup_rate = (estimate.saturating_mul(gain_num) / gain_den).max(cwnd_rate);
            // Keep probing above verified delivery even if the first ACKs
            // underestimated the link. Discard the ceiling after STARTUP.
            let startup_rate = if let Some(limit) = self.train.limit {
                let ceiling = if self.advisor.is_some() {
                    profile.ceiling(limit)
                } else {
                    match self.overrides.probe_percent(self.startup) {
                        0 => startup_rate,
                        percent => limit * percent / 100,
                    }
                };
                startup_rate.min(
                    ceiling
                        .max(estimate.saturating_mul(105) / 100)
                        .max(initial * 1_000_000 / rtt_for_bdp),
                )
            } else {
                startup_rate
            };
            if self.overrides.retx_early_brake.unwrap_or(conservative) && self.has_bw_sample
                && queueing_delay_us > (self.min_rtt_us / 32).clamp(2_000, 5_000)
            {
                startup_rate.min(measured)
            } else if queueing_delay_us > (self.min_rtt_us / 16).clamp(4_000, 10_000) && self.has_bw_sample {
                estimate
            } else {
                startup_rate
            }
        } else {
            self.cwnd = target_cwnd.clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
            ((self.btl_bw as u128 * gain_num as u128) / gain_den as u128) as u64
        };
        self.pacing_rate = apply_clamp(raw_rate, self.clamp, now);
    }

    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot {
        CcStateSnapshot {
            cwnd_bytes: self.cwnd,
            pacing_rate_bps: self.pacing_rate,
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            est_btl_bw_bps: self.btl_bw,
            bytes_in_flight,
            last_switch_instant: last_switch,
        }
    }

    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant) {
        self.clamp = Some((base_rate_bps, until));
    }
}

/// Copa delay-based congestion controller (ADTP v1 §8.1).
pub struct Copa {
    cwnd: u64,
    pacing_rate: u64,
    delta: f64,
    velocity: f64,
    min_rtt_us: u64,
    srtt_us: u64,
    btl_bw: u64,
    clamp: Option<(u64, Instant)>,
}

impl Copa {
    pub fn from_snapshot(snap: &CcStateSnapshot) -> Self {
        Self {
            cwnd: snap.cwnd_bytes.clamp(MIN_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: snap.pacing_rate_bps.max(64 * 1024),
            delta: 0.5,
            velocity: 1.0,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            srtt_us: snap.srtt_us.max(1_000),
            btl_bw: snap.est_btl_bw_bps.max(64 * 1024),
            clamp: None,
        }
    }
}

impl CongestionController for Copa {
    fn algo(&self) -> CcAlgo {
        CcAlgo::Copa
    }

    fn cwnd_bytes(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate
    }

    fn on_packet_sent(&mut self, _bytes: u64, _now: Instant) {}

    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        _fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    ) {
        self.srtt_us = srtt_us.max(1_000);
        self.min_rtt_us = min_rtt_us.max(1_000);
        let mss = 1350.0f64;

        // Competitive mode: if loss occurs, halve delta down to 0.05; recover gently when queue is empty.
        let smoothed_dq_us = self.srtt_us.saturating_sub(self.min_rtt_us);
        let eff_dq_us = (smoothed_dq_us.saturating_mul(3).saturating_add(queueing_delay_us)) / 4;
        if lost_bytes > 0 {
            self.delta = (self.delta * 0.5).max(0.05);
        } else if eff_dq_us < 5_000 {
            self.delta = (self.delta + 0.01).min(0.5);
        }

        let dq_s = (eff_dq_us.max(1_000) as f64) / 1_000_000.0;
        let target_rate = mss / (self.delta * dq_s);
        let current_rate = (self.cwnd as f64) / ((self.srtt_us as f64) / 1_000_000.0);

        if current_rate <= target_rate {
            self.velocity = (self.velocity * 1.25).min(32.0);
            let inc = (self.velocity * mss / (self.delta * (self.cwnd as f64 / mss).max(1.0)))
                * (phys_acked_bytes as f64 / mss).max(1.0);
            self.cwnd = ((self.cwnd as f64) + inc)
                .clamp(INITIAL_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        } else {
            self.velocity = 1.0;
            let dec = (mss / (self.delta * (self.cwnd as f64 / mss).max(1.0)))
                * (phys_acked_bytes as f64 / mss).max(0.5);
            self.cwnd = ((self.cwnd as f64) - dec)
                .clamp(MIN_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        }

        let raw_rate = ((self.cwnd as u128) * 1_000_000 / u128::from(self.srtt_us)) as u64;
        self.btl_bw = self.btl_bw.max(raw_rate);
        self.pacing_rate = apply_clamp(raw_rate, self.clamp, now);
    }

    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot {
        CcStateSnapshot {
            cwnd_bytes: self.cwnd,
            pacing_rate_bps: self.pacing_rate,
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            est_btl_bw_bps: self.btl_bw,
            bytes_in_flight,
            last_switch_instant: last_switch,
        }
    }

    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant) {
        self.clamp = Some((base_rate_bps, until));
    }
}

/// Brutal & BrutalGuarded congestion controller (ADTP v1 §8.1).
pub struct BrutalCc {
    guarded: bool,
    target_rate_bps: u64,
    guard_delay_us: u64,
    cwnd: u64,
    pacing_rate: u64,
    min_rtt_us: u64,
    srtt_us: u64,
    clamp: Option<(u64, Instant)>,
}

impl BrutalCc {
    pub fn from_snapshot(
        snap: &CcStateSnapshot,
        guarded: bool,
        target_rate_bps: u64,
        guard_delay_ms: u16,
    ) -> Self {
        let rate = target_rate_bps.max(64 * 1024);
        let bdp = (rate as u128 * snap.srtt_us.max(10_000) as u128 / 1_000_000) as u64;
        Self {
            guarded,
            target_rate_bps: rate,
            guard_delay_us: u64::from(guard_delay_ms.max(1)) * 1_000,
            cwnd: bdp.saturating_mul(2).clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: rate,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            srtt_us: snap.srtt_us.max(1_000),
            clamp: None,
        }
    }

    pub fn update_target(&mut self, target_rate_bps: u64, guard_delay_ms: u16) {
        self.target_rate_bps = target_rate_bps.max(64 * 1024);
        self.guard_delay_us = u64::from(guard_delay_ms.max(1)) * 1_000;
    }
}

impl CongestionController for BrutalCc {
    fn algo(&self) -> CcAlgo {
        if self.guarded {
            CcAlgo::BrutalGuarded
        } else {
            CcAlgo::Brutal
        }
    }

    fn cwnd_bytes(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate
    }

    fn on_packet_sent(&mut self, _bytes: u64, _now: Instant) {}

    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    ) {
        self.srtt_us = srtt_us.max(1_000);
        self.min_rtt_us = min_rtt_us.max(1_000);

        // Loss compensation up to 1.25x target rate.
        let total = phys_acked_bytes + fec_recovered_bytes + lost_bytes;
        let ack_ratio = if total > 0 {
            ((phys_acked_bytes as f64) / (total as f64)).clamp(0.8, 1.0)
        } else {
            1.0
        };
        let mut compensated = ((self.target_rate_bps as f64) / ack_ratio) as u64;
        let cap = (self.target_rate_bps * 5) / 4;
        compensated = compensated.min(cap);

        // Guardrail for `BrutalGuarded`: proportional backoff when d_q > guard_delay_us.
        if self.guarded && queueing_delay_us > self.guard_delay_us {
            let ratio = (self.guard_delay_us as f64) / (queueing_delay_us as f64);
            compensated = ((compensated as f64) * ratio.clamp(0.35, 1.0)) as u64;
        }

        self.pacing_rate = apply_clamp(compensated, self.clamp, now);
        let bdp = (self.pacing_rate as u128 * self.srtt_us as u128 / 1_000_000) as u64;
        self.cwnd = bdp.saturating_mul(2).clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
    }

    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot {
        CcStateSnapshot {
            cwnd_bytes: self.cwnd,
            pacing_rate_bps: self.pacing_rate,
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            est_btl_bw_bps: self.target_rate_bps,
            bytes_in_flight,
            last_switch_instant: last_switch,
        }
    }

    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant) {
        self.clamp = Some((base_rate_bps, until));
    }
}

/// Construct a concrete `CongestionController` from a `CcStateSnapshot`.
pub fn build_cc(
    algo: CcAlgo,
    snap: &CcStateSnapshot,
    brutal_rate_bps: u64,
    guard_delay_ms: u16,
) -> Box<dyn CongestionController> {
    match algo {
        CcAlgo::Auto | CcAlgo::Bbr3 => Box::new(Bbr3::from_snapshot(snap)),
        CcAlgo::Copa => Box::new(Copa::from_snapshot(snap)),
        CcAlgo::BrutalGuarded => Box::new(BrutalCc::from_snapshot(
            snap,
            true,
            brutal_rate_bps,
            guard_delay_ms,
        )),
        CcAlgo::Brutal => Box::new(BrutalCc::from_snapshot(
            snap,
            false,
            brutal_rate_bps,
            guard_delay_ms,
        )),
    }
}

/// Userspace timer-wheel coalescing horizon (1 ms, matching Tokio's timer tick).
/// Packets whose virtual departure time is within 1 ms of `now` depart immediately while
/// preserving exact long-term average pacing rate via `next_send_time` debt accounting.
const PACER_TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// Earliest Departure Time (EDT) pacer preventing micro-bursts.
#[derive(Clone, Debug)]
pub struct EdtPacer {
    next_send_time: Instant,
    max_burst_bytes: u64,
}

impl EdtPacer {
    pub fn new(max_burst_bytes: u64) -> Self {
        Self {
            next_send_time: Instant::now(),
            max_burst_bytes: max_burst_bytes.max(1500),
        }
    }

    /// Peek how long until the next paced packet may depart without modifying pacer state.
    /// Returns `Duration::ZERO` when `next_send_time` is within `PACER_TIMER_GRANULARITY` (1 ms)
    /// so sub-millisecond sleeps never trigger 1–2 ms Tokio timer-wheel overshoot stalls.
    #[inline]
    pub fn peek_wait(&self, now: Instant) -> Duration {
        let wait = self.next_send_time.saturating_duration_since(now);
        if wait < PACER_TIMER_GRANULARITY {
            Duration::ZERO
        } else {
            wait
        }
    }

    /// Charge `bytes` sent at `pacing_rate_bps` to the virtual departure clock without blocking.
    /// Burst credit scales with rate (~2 ms of wire bytes, clamped to `[4.5 KiB, max_burst_bytes]`)
    /// so shallow ISP token-bucket policers (e.g. 20 Mbps / 32 KiB) stay well below bucket overflow
    /// while absorbing 1 ms OS/Tokio wakeup jitter without discarding pacing credit.
    #[inline]
    pub fn charge(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((eff_burst as u128) * 1_000_000_000) / (rate as u128);
        let earliest = now.checked_sub(Duration::from_nanos(max_credit_ns as u64)).unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let tx_ns = ((bytes as u128) * 1_000_000_000) / (rate as u128);
        self.next_send_time += Duration::from_nanos(tx_ns as u64);
    }

    /// Return the duration to wait before sending a packet of `bytes` at `pacing_rate_bps`,
    /// advancing the virtual departure clock.
    pub fn schedule(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) -> Duration {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((eff_burst as u128) * 1_000_000_000) / (rate as u128);
        let earliest = now.checked_sub(Duration::from_nanos(max_credit_ns as u64)).unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let wait = self.next_send_time.saturating_duration_since(now);
        let tx_ns = ((bytes as u128) * 1_000_000_000) / (rate as u128);
        self.next_send_time += Duration::from_nanos(tx_ns as u64);
        wait
    }
}

/// Perform lossless CC hot-switch using `CcStateSnapshot` with `[0.75x, 1.25x]` first-RTT clamp.
pub fn hot_switch_cc(
    current: &dyn CongestionController,
    new_algo: CcAlgo,
    bytes_in_flight: u64,
    brutal_rate_bps: u64,
    guard_delay_ms: u16,
    now: Instant,
) -> Box<dyn CongestionController> {
    let snap = current.snapshot(bytes_in_flight, now);
    let mut next = build_cc(new_algo, &snap, brutal_rate_bps, guard_delay_ms);
    let clamp_until = now + Duration::from_micros(snap.srtt_us.clamp(20_000, 500_000));
    next.set_switch_clamp(snap.pacing_rate_bps, clamp_until);
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trial_path(now: Instant) -> RetxPath {
        RetxPath {
            reverse: false,
            rate: 12_000_000,
            rtt_us: 100_000,
            observed: now,
        }
    }

    #[test]
    fn startup_tiers_control_first_flight_growth_and_history() {
        let now = Instant::now();
        for (tier, initial_kib, quarters, expected_flight) in [
            (Startup::Conservative, 12, 2, 128 * 1024),
            (Startup::Normal, 24, 7, 512 * 1024),
            (Startup::Aggressive, 48, 10, 2 * 1024 * 1024),
            (Startup::Insane, 96, 16, 3_200_000),
        ] {
            let mut cc = Bbr3::from_snapshot(&Default::default());
            cc.set_startup(tier);
            let initial = initial_kib * 1024;
            assert_eq!(cc.cwnd_bytes(), initial);
            assert_eq!(cc.pacing_rate_bps(), tier.initial_pacing());
            cc.on_packet_sent(initial, now);
            cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
            assert_eq!(cc.cwnd_bytes(), initial + 300 * quarters);

            let mut warm = Bbr3::from_snapshot(&Default::default());
            warm.set_startup(tier);
            assert!(warm.resume(RetxPath {
                rate: 24_000_000,
                ..trial_path(now)
            }));
            assert_eq!(warm.cwnd_bytes(), expected_flight);
            warm.on_packet_sent(initial, now);
            let rate = if tier == Startup::Conservative { 12_000_000 } else { 24_000_000 };
            assert_eq!(warm.pacing_rate_bps(), rate);
            warm.on_ack(1200, 0, 0, 100_000, 100_000, 25_000, now);
            assert!(warm.resume.is_none());
        }
    }

    #[test]
    fn insane_history_respects_transport_window_bound() {
        let mut cc = Bbr3::from_snapshot(&Default::default());
        cc.set_startup(Startup::Insane);
        assert!(cc.resume(RetxPath {
            rate: 200_000_000,
            rtt_us: 500_000,
            ..trial_path(Instant::now())
        }));
        assert_eq!(cc.cwnd_bytes(), MAX_CWND_BYTES);
    }

    #[test]
    fn reverse_hint_is_bounded_and_never_confirms_a_send_peak() {
        let now = Instant::now();
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(cc.resume(RetxPath {
            reverse: true,
            ..trial_path(now)
        }));
        assert_eq!(cc.cwnd_bytes(), 64 * 1024);
        cc.on_packet_sent(INITIAL_CWND_BYTES, now);
        assert_eq!(cc.pacing_rate_bps(), 6_000_000);
        assert!(cc.peak_probe.is_none() && cc.learned_path().is_none());
        cc.on_ack(1200, 0, 0, 100_000, 100_000, 25_000, now);
        assert!(cc.resume.is_none() && !cc.confirmed_decline());
    }

    #[test]
    fn resume_is_bounded_and_waits_for_delivery() {
        let now = Instant::now();
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(!cc.resume(RetxPath {
            rate: 100_000,
            ..trial_path(now)
        }));
        assert!(cc.resume(trial_path(now)));
        assert_eq!(cc.cwnd_bytes(), 512 * 1024);
        assert_eq!(
            cc.pacing_rate_bps(),
            CcStateSnapshot::default().pacing_rate_bps
        );
        cc.on_packet_sent(INITIAL_CWND_BYTES, now);
        assert_eq!(cc.pacing_rate_bps(), 12_000_000);
        cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
        assert_eq!(cc.cwnd_bytes(), 512 * 1024);
        assert!(!cc.has_bw_sample);
        cc.on_ack(
            400_000,
            0,
            0,
            100_000,
            100_000,
            0,
            now + Duration::from_millis(45),
        );
        assert!(cc.resume.is_none());
        assert!(cc.learned_path().is_none());
        assert_eq!(cc.pacing_rate_bps(), cc.pacing_rate);
    }

    #[test]
    fn history_never_caps_a_faster_live_controller() {
        let now = Instant::now();
        let mut warm = Bbr3::from_snapshot(&Default::default());
        let mut cold = Bbr3::from_snapshot(&Default::default());
        assert!(warm.resume(RetxPath {
            rate: 3_000_000,
            ..trial_path(now)
        }));
        for cc in [&mut warm, &mut cold] {
            cc.set_ml_startup(true);
            cc.on_packet_sent(INITIAL_CWND_BYTES, now);
        }
        for ms in 1..=20 {
            let t = now + Duration::from_millis(ms);
            for cc in [&mut warm, &mut cold] {
                cc.on_rate_sample(DeliveryRateSample {
                    delivery_rate_bps: 12_000_000,
                    is_app_limited: false,
                    delivered: 10_000,
                    interval_us: 833,
                });
                cc.on_ack(10_000, 0, 0, 100_000, 100_000, 0, t);
            }
            assert!(warm.cwnd_bytes() >= cold.cwnd_bytes());
            assert!(warm.pacing_rate_bps() >= cold.pacing_rate_bps());
            assert_eq!(warm.startup_profile(), cold.startup_profile());
            assert_eq!(warm.bw_window, cold.bw_window);
        }
        assert!(warm.resume.is_none());
        assert_eq!(warm.cwnd_bytes(), cold.cwnd_bytes());
        assert_eq!(warm.pacing_rate_bps(), cold.pacing_rate_bps());
    }

    #[test]
    fn resume_falls_back_on_loss_delay_route_shift_and_slow_delivery() {
        let now = Instant::now();
        for (lost, queue, rtt, ms) in [
            (1200, 0, 100_000, 1),
            (0, 20_000, 100_000, 5),
            (0, 0, 60_000, 1),
            (0, 0, 100_000, 55),
        ] {
            let mut cc = Bbr3::from_snapshot(&Default::default());
            assert!(cc.resume(trial_path(now)));
            cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
            cc.on_ack(
                1200,
                0,
                lost,
                rtt,
                rtt,
                queue,
                now + Duration::from_millis(ms),
            );
            assert_eq!(cc.cwnd_bytes(), cc.cwnd);
            assert!(cc.cwnd < 40_000);
            assert!(cc.resume.is_none() && !cc.has_bw_sample);
        }
    }

    #[test]
    fn history_requires_consecutive_bulk_windows() {
        let mut now = Instant::now();
        let mut cc = Bbr3::from_snapshot(&Default::default());
        cc.on_packet_sent(1200, now);
        for (i, delivered) in [400_000, 500_000, 600_000, 450_000].into_iter().enumerate() {
            now += Duration::from_millis(100);
            cc.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: 8_000_000,
                is_app_limited: i < 2,
                delivered,
                interval_us: 100_000,
            });
            cc.on_ack(delivered, 0, 0, 100_000, 100_000, 0, now);
            assert_eq!(cc.learned_path().is_some(), i == 3);
        }
        assert_eq!(cc.learned_path().unwrap().rate, 6_000_000);
    }

    #[test]
    fn partial_ack_does_not_consume_probe_but_stale_attempts_expire() {
        let start = Instant::now();
        for (delay, expected) in [(200, true), (600, false)] {
            let mut cc = Bbr3::from_snapshot(&Default::default());
            assert!(cc.resume(trial_path(start)));
            let probe = cc.peak_probe.as_mut().unwrap();
            probe.sent(1200, start);
            probe.sent(36_000, start + Duration::from_millis(3));
            let sample = |ms| RetxPath {
                reverse: false,
                rate: 2_000_000,
                rtt_us: 100_000,
                observed: start + Duration::from_millis(ms),
            };
            assert!(probe.observe(sample(100), false, false).is_none());
            assert!(probe.observe(sample(delay), true, true).is_none());
            assert_eq!(
                probe.observe(sample(delay + 100), true, true).is_some(),
                expected
            );
        }
    }

    #[test]
    fn queue_drain_needs_stronger_delivery_evidence() {
        let now = Instant::now();
        for (rate, lower) in [(4_000_000, true), (7_000_000, false)] {
            let mut cc = Bbr3::from_snapshot(&Default::default());
            assert!(cc.resume(trial_path(now)));
            let probe = cc.peak_probe.as_mut().unwrap();
            probe.sent(1200, now);
            probe.sent(48_000, now + Duration::from_millis(4));
            let sample = |ms| RetxPath {
                reverse: false,
                rate,
                rtt_us: 100_000,
                observed: now + Duration::from_millis(ms),
            };
            assert!(probe.observe(sample(100), true, true).is_none());
            assert_eq!(probe.observe(sample(200), true, false).is_some(), lower);
        }
    }

    #[test]
    fn downgrade_needs_a_real_peak_attempt_pressure_and_two_bulk_windows() {
        for (offered, limited, queue, expect_lower) in [
            (6_000_000, false, 35_000, false),
            (12_000_000, true, 35_000, false),
            (12_000_000, false, 0, false),
            (12_000_000, false, 35_000, true),
        ] {
            let start = Instant::now();
            let mut cc = Bbr3::from_snapshot(&Default::default());
            assert!(cc.resume(trial_path(start)));
            cc.on_packet_sent(INITIAL_CWND_BYTES, start);
            for ms in 1..=10 {
                cc.on_packet_sent(offered / 1000, start + Duration::from_millis(ms));
            }
            for round in 1..=2 {
                let now = start + Duration::from_millis(100 * round);
                cc.on_rate_sample(DeliveryRateSample {
                    delivery_rate_bps: 4_000_000,
                    is_app_limited: limited,
                    delivered: 400_000,
                    interval_us: 100_000,
                });
                cc.on_ack(400_000, 0, 0, 100_000, 100_000, queue, now);
                assert_eq!(cc.confirmed_decline(), expect_lower && round == 2);
            }
            if expect_lower {
                assert_eq!(cc.learned_path().unwrap().rate, 4_000_000);
                cc.on_ack(
                    1_200_000,
                    0,
                    0,
                    100_000,
                    100_000,
                    0,
                    start + Duration::from_millis(300),
                );
                assert!(!cc.confirmed_decline());
            }
        }
    }

    #[test]
    fn hot_switch_preserves_state_and_clamps_first_rtt() {
        let now = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 128 * 1024,
            pacing_rate_bps: 4_000_000,
            min_rtt_us: 30_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 4_000_000,
            bytes_in_flight: 16 * 1024,
            last_switch_instant: now,
        };
        let bbr = build_cc(CcAlgo::Bbr3, &snap, 20_000_000, 45);
        let mut brutal = hot_switch_cc(bbr.as_ref(), CcAlgo::BrutalGuarded, 16 * 1024, 20_000_000, 45, now);

        // Immediately after switch (within 1 SRTT), pacing rate is clamped to <= 1.25 * 4MB/s = 5MB/s.
        brutal.on_ack(4000, 0, 0, 40_000, 30_000, 5_000, now + Duration::from_millis(5));
        assert!(brutal.pacing_rate_bps() <= 5_000_000);
        assert!(brutal.pacing_rate_bps() >= 3_000_000);
    }

    #[test]
    fn ml_does_not_override_application_limits_or_hot_switches() {
        let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
        assert!(bbr.advisor.is_none());
        bbr.set_ml_startup(true);
        bbr.on_rate_sample(DeliveryRateSample {
            is_app_limited: true,
            ..Default::default()
        });
        assert!(bbr.advisor.as_ref().unwrap().inactive);
        bbr.set_ml_startup(false);
        assert!(bbr.advisor.is_none());
        let mut switched = Bbr3::from_snapshot(&CcStateSnapshot {
            bytes_in_flight: 4096,
            ..Default::default()
        });
        switched.set_ml_startup(true);
        assert!(switched.advisor.is_none());
    }

    #[test]
    fn partial_first_ack_does_not_expand_to_unmeasured_bdp() {
        let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
        let now = Instant::now();
        bbr.on_packet_sent(INITIAL_CWND_BYTES, now);
        bbr.on_ack(
            1400,
            0,
            0,
            150_000,
            150_000,
            0,
            now + Duration::from_millis(150),
        );
        assert!(!bbr.has_bw_sample);
        assert!((INITIAL_CWND_BYTES..=INITIAL_CWND_BYTES + 2800).contains(&bbr.cwnd_bytes()));
        assert!(bbr.pacing_rate_bps() < 1_000_000);
    }

    #[test]
    fn initial_ack_spacing_only_limits_startup() {
        let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
        let now = Instant::now();
        bbr.train.observe(1400, now, bbr.min_rtt_us, bbr.startup.initial_cwnd());
        bbr.train.observe(8400, now + Duration::from_micros(100), bbr.min_rtt_us, bbr.startup.initial_cwnd());
        assert_eq!(bbr.train.limit, None, "ignore compressed ACKs");
        bbr.train.observe(5600, now + Duration::from_micros(1400), bbr.min_rtt_us, bbr.startup.initial_cwnd());
        assert_eq!(bbr.train.limit, Some(10_350_000));
        bbr.train.observe(1400, now + Duration::from_millis(100), bbr.min_rtt_us, bbr.startup.initial_cwnd());
        assert_eq!(bbr.train.limit, Some(10_350_000));
        assert!(!bbr.has_bw_sample);
    }

    #[test]
    fn bbr3_startup_fast_ramp_up_does_not_exit_prematurely() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot::default();
        let mut bbr = Bbr3::from_snapshot(&snap);
        // Simulate 100ms idle/handshake gap before first packet sent
        let t_send = t0 + Duration::from_millis(100);
        bbr.on_packet_sent(INITIAL_CWND_BYTES, t_send);

        // RTT 1 (+40ms): first partial ACK arrives, then rest of 256 KiB flight
        let t1 = t_send + Duration::from_millis(40);
        bbr.on_ack(12 * 1024, 0, 0, 40_000, 40_000, 0, t1);
        assert!(bbr.in_startup, "partial first ACK must not exit STARTUP");
        bbr.on_ack(244 * 1024, 0, 0, 40_000, 40_000, 0, t1 + Duration::from_millis(2));
        assert!(bbr.in_startup);
        assert!(
            bbr.cwnd_bytes() >= INITIAL_CWND_BYTES + 256 * 1024,
            "cwnd should grow by full acked flight in RTT 1"
        );

        // RTT 2 (+80ms): 512 KiB delivered -> cwnd grows > 768 KiB
        let t2 = t1 + Duration::from_millis(42);
        bbr.on_ack(512 * 1024, 0, 0, 40_000, 40_000, 0, t2);
        assert!(bbr.in_startup);
        assert!(
            bbr.cwnd_bytes() >= 768 * 1024,
            "cwnd should reach >= 768 KiB by RTT 2"
        );
        assert!(bbr.pacing_rate_bps() >= 25 * 1024 * 1024);
    }

    #[test]
    fn bbr3_lightweight_probe_rtt_after_10s_and_route_shift() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 512 * 1024,
            pacing_rate_bps: 10_000_000,
            min_rtt_us: 40_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 10_000_000,
            bytes_in_flight: 100 * 1024,
            last_switch_instant: t0,
        };
        let mut bbr = Bbr3::from_snapshot(&snap);
        bbr.in_startup = false;
        bbr.min_rtt_stamp = t0;

        // Normal Cruise ACK at t0 + 1s: not in PROBE_RTT, cwnd ~ 2.25 * BDP (~900 KiB).
        bbr.on_ack(12 * 1024, 0, 0, 40_000, 40_000, 0, t0 + Duration::from_secs(1));
        assert!(!bbr.is_in_probe_rtt());
        let cruise_cwnd = bbr.cwnd_bytes();
        assert!(cruise_cwnd >= 700 * 1024);

        // At t0 + 10.5s, route shifts to 120ms and RttEstimator expires min_rtt -> 120ms.
        let t_probe = t0 + Duration::from_millis(10_500);
        bbr.on_ack(12 * 1024, 0, 0, 120_000, 120_000, 0, t_probe);
        assert!(bbr.is_in_probe_rtt(), "must enter lightweight PROBE_RTT after 10s");
        // Lightweight PROBE_RTT uses 0.5 * BDP (10 MB/s * 120ms / 2 = 600 KiB), NOT 4 MSS.
        let probe_cwnd = bbr.cwnd_bytes();
        assert!(
            (500 * 1024..=700 * 1024).contains(&probe_cwnd),
            "expected ~0.5*BDP cwnd in PROBE_RTT, got {probe_cwnd}"
        );

        // After 250ms (>= max(200ms, 120ms)), PROBE_RTT exits and adopts the new 120ms min_rtt.
        bbr.on_ack(
            12 * 1024,
            0,
            0,
            120_000,
            120_000,
            0,
            t_probe + Duration::from_millis(250),
        );
        assert!(!bbr.is_in_probe_rtt(), "PROBE_RTT must exit after max(200ms, SRTT)");
        assert_eq!(bbr.snapshot(0, t_probe).min_rtt_us, 120_000);
    }

    #[test]
    fn bbr3_app_limited_samples_preserve_btl_bw_and_startup() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 512 * 1024,
            pacing_rate_bps: 10_000_000,
            min_rtt_us: 40_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 10_000_000,
            bytes_in_flight: 100 * 1024,
            last_switch_instant: t0,
        };
        let mut bbr = Bbr3::from_snapshot(&snap);

        // Feed 15 consecutive RTT windows of low-rate app-limited RPC traffic (500 KB/s).
        for round in 1..=15u64 {
            let t = t0 + Duration::from_millis(round * 50);
            bbr.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: 500_000,
                is_app_limited: true,
                delivered: 10_000,
                interval_us: 20_000,
            });
            bbr.on_ack(10_000, 0, 0, 40_000, 40_000, 0, t);
        }

        // Neither btl_bw nor STARTUP should be polluted by app-limited traffic.
        assert!(bbr.in_startup, "app-limited bursts must not prematurely exit STARTUP");
        assert!(
            bbr.snapshot(0, t0).est_btl_bw_bps >= 10_000_000,
            "app-limited low-rate samples must not erode btl_bw"
        );

        // An app-limited burst that EXCEEDS current btl_bw (15 MB/s) IS adopted immediately.
        bbr.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: 15_000_000,
            is_app_limited: true,
            delivered: 30_000,
            interval_us: 2_000,
        });
        assert!(
            bbr.snapshot(0, t0).est_btl_bw_bps >= 15_000_000,
            "higher app-limited sample should raise btl_bw"
        );
    }

    #[test]
    fn bbr3_startup_overrides_apply_per_connection_without_changing_defaults() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot::default();
        let mut bbr = Bbr3::from_snapshot(&snap);
        let default_bbr = Bbr3::from_snapshot(&snap);
        let overrides = StartupOverrides {
            initial_cwnd_kib: Some(48),
            initial_pacing_mib_s: Some(96),
            ack_growth_percent: Some(50),
            warm_cap_kib: Some(256),
            retx_warm_percent: Some(60),
            retx_warm_bdp_percent: Some(100),
            retx_warm_cap_mb_s: Some(50),
            retx_pacing_gain_percent: Some(320),
            retx_cwnd_gain_percent: Some(300),
            retx_progress_percent: Some(150),
            retx_stall_rounds: Some(2),
            retx_flight_limit_percent: Some(150),
            retx_early_brake: Some(true),
            ..StartupOverrides::default()
        };
        bbr.configure_startup(Startup::Normal, overrides);

        // Initial cwnd/pacing overrides do not affect a separate default controller.
        assert_eq!(bbr.cwnd_bytes(), 48 * 1024);
        assert_eq!(bbr.pacing_rate_bps(), 96 * 1024 * 1024);
        assert_eq!(default_bbr.cwnd_bytes(), 24 * 1024);
        assert_eq!(default_bbr.pacing_rate_bps(), 64 * 1024 * 1024);

        // ACK growth uses ack_growth_percent (50%).
        bbr.on_ack(48 * 1024, 0, 0, 40_000, 40_000, 0, t0);
        assert_eq!(bbr.cwnd_bytes(), 72 * 1024);

        // Pacing gain, cwnd gain, and flight limit apply on measured bandwidth.
        // Deliver enough bytes in the 45ms window so the bulk window average reaches ~10 MB/s.
        bbr.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: 10_000_000,
            is_app_limited: false,
            delivered: 400_000,
            interval_us: 40_000,
        });
        bbr.on_ack(400_000, 0, 0, 40_000, 40_000, 0, t0 + Duration::from_millis(45));
        assert!(bbr.has_bw_sample);
        let measured = bbr.btl_bw;
        let bdp = measured * 40_000 / 1_000_000;
        assert_eq!(bbr.cwnd_bytes(), bdp * 150 / 100); // 150% flight limit (below 300% cwnd gain)
        assert_eq!(bbr.pacing_rate_bps(), measured * 320 / 100); // 320% pacing gain

        // Early brake engages between 2 ms and 4 ms queuing delay when retx_early_brake = true.
        bbr.on_ack(10_000, 0, 0, 43_000, 43_000, 3_000, t0 + Duration::from_millis(50));
        assert_eq!(bbr.pacing_rate_bps(), measured);

        // Custom progress_percent (150%) and stall_rounds (2) exit STARTUP when growth is only +30%/round.
        let mut stall = Bbr3::from_snapshot(&snap);
        stall.configure_startup(Startup::Normal, overrides);
        let mut bytes = 40_000u64;
        for round in 0..4u64 {
            let t = t0 + Duration::from_millis(round * 50);
            stall.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: bytes * 20,
                is_app_limited: false,
                delivered: bytes,
                interval_us: 50_000,
            });
            stall.on_ack(bytes, 0, 0, 40_000, 40_000, 0, t);
            bytes = bytes * 130 / 100;
        }
        assert!(!stall.in_startup, "expected custom stall_rounds/progress_percent to exit STARTUP");

        // Warm-start overrides cap pacing rate and flight window independently.
        let mut warm = Bbr3::from_snapshot(&snap);
        warm.configure_startup(Startup::Normal, overrides);
        let path = RetxPath {
            reverse: false,
            rate: 100_000_000,
            rtt_us: 40_000,
            observed: t0,
        };
        assert!(warm.resume(path));
        let r = warm.resume.as_ref().unwrap();
        assert_eq!(r.pace, 50_000_000);
        assert_eq!(r.flight, 256 * 1024);
    }
}
