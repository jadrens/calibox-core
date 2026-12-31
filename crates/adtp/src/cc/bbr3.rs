use std::time::Duration;

use crate::clock::Instant;

use crate::arq::{DeliveryRateSample, MIN_RTT_FILTER_WINDOW};
use crate::config::{CcAlgo, Startup, StartupOverrides};
use crate::retx_ml::{Advisor, Profile};

use super::{
    CcStateSnapshot, CongestionController, INITIAL_CWND_BYTES, InitialTrain, MAX_CWND_BYTES,
    MIN_CWND_BYTES, RetxPath, apply_clamp,
};

pub(super) struct Resume {
    pub(super) path: RetxPath,
    pub(super) flight: u64,
    pub(super) pace: u64,
    pub(super) sent: u64,
    pub(super) first_ack: Option<Instant>,
    pub(super) delivered: u64,
}

// Only probe with real queued data. A low delivery sample without an actual
// attempt at the old peak says nothing about the new path capacity.
pub(super) struct PeakProbe {
    pub(super) target: u64,
    pub(super) train: Option<Instant>,
    pub(super) bytes: u64,
    pub(super) attempted: Option<Instant>,
    pub(super) low: Option<RetxPath>,
    pub(super) queued_bytes: u64,
    pub(super) confirmed: bool,
}

impl PeakProbe {
    #[cfg(test)]
    pub(super) fn sent(&mut self, bytes: u64, now: Instant) {
        self.sent_with_limit(bytes, now, false);
    }

    pub(super) fn sent_with_limit(&mut self, bytes: u64, now: Instant, cwnd_limited: bool) {
        if self.attempted.is_some() || self.confirmed {
            return;
        }
        if bytes > 0 {
            self.train.get_or_insert(now);
            self.bytes = self.bytes.saturating_add(bytes);
        }
        let Some(start) = self.train else {
            return;
        };
        if self.bytes < INITIAL_CWND_BYTES {
            return;
        }
        let us = now.saturating_duration_since(start).as_micros();
        if us >= 2_000 {
            if u128::from(self.bytes) * 1_000_000 >= u128::from(self.target) * us {
                self.attempted = Some(now);
            }
            self.train = Some(now);
            self.bytes = 0;
        } else if cwnd_limited {
            self.attempted = Some(now);
            self.train = Some(now);
            self.bytes = 0;
        }
    }

    pub(super) fn observe(
        &mut self,
        sample: RetxPath,
        bulk: bool,
        pressured: bool,
    ) -> Option<RetxPath> {
        // The first partial ACK can close a window before feedback for
        // the train arrives. Allow a bounded wait for its queue to appear.
        let horizon = Duration::from_micros(sample.rtt_us.saturating_mul(4));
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

/// Loss that remains while we send below the measured rate. A policer or a full queue stops
/// dropping then; random loss does not.
#[derive(Debug, Default)]
pub(super) struct PathLoss {
    /// In 1/10000, at most `MAX_BPS`. Zero while the path is not known to be that lossy.
    pub(super) bps: u64,
    /// When the results of the current slow phase arrive.
    span: Option<(Instant, Instant)>,
    delivered: u64,
    lost: u64,
    ended_startup: bool,
}

impl PathLoss {
    const MAX_BPS: u64 = 5_000;
    /// About 70 packets, enough to tell 20% from a policer that has stopped dropping.
    const MIN_BYTES: u64 = 96 * 1024;

    /// `slow_since` is set during a slow phase. Returns whether startup should go on, because
    /// it ended on loss that turned out to be the path's own.
    pub(super) fn on_ack(
        &mut self,
        delivered: u64,
        lost: u64,
        slow_since: Option<Instant>,
        rtt: Duration,
        now: Instant,
    ) -> bool {
        if let Some((from, to)) = self.span {
            if now < from {
                return false;
            }
            if now < to {
                self.delivered = self.delivered.saturating_add(delivered);
                self.lost = self.lost.saturating_add(lost);
                return false;
            }
            self.span = None;
            let total = self.delivered.saturating_add(self.lost);
            if total < Self::MIN_BYTES {
                return false;
            }
            let seen = (self.lost.saturating_mul(10_000) / total).min(Self::MAX_BPS);
            (self.delivered, self.lost) = (0, 0);
            let news = self.bps == 0 && seen >= 1_000;
            // Up slowly, down at once: too high a value would hide a policer.
            self.bps = if seen < 1_000 {
                0
            } else if self.bps == 0 {
                seen
            } else {
                seen.min((3 * self.bps + seen) / 4)
            };
            // Only once: with the loss known, a later end of startup is a real limit.
            return std::mem::take(&mut self.ended_startup) && news;
        }
        if let Some(start) = slow_since {
            let from = start + rtt * 3 / 2;
            if from > now {
                self.span = Some((from, from + rtt));
            }
        }
        false
    }
}

/// BBRv3 congestion controller (Startup + ProbeBW + lightweight ProbeRTT + 12-RTT max-bw filter).
pub struct Bbr3 {
    path_loss: PathLoss,
    pub(super) cwnd: u64,
    pub(super) pacing_rate: u64,
    pub(super) btl_bw: u64,
    pub(super) bw_window: [u64; 12],
    bw_window_idx: usize,
    pub(super) min_rtt_us: u64,
    pub(super) min_rtt_stamp: Instant,
    srtt_us: u64,
    pub(super) in_startup: bool,
    pub(super) startup: Startup,
    overrides: StartupOverrides,
    in_probe_rtt: bool,
    probe_rtt_done_at: Option<Instant>,
    pub(super) has_bw_sample: bool,
    has_rtt_sample: bool,
    window_active: bool,
    startup_stall_rounds: u8,
    pub(super) train: InitialTrain,
    pub(super) advisor: Option<Advisor>,
    pub(super) resume: Option<Resume>,
    pub(super) peak_probe: Option<PeakProbe>,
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
    ack_delay: Duration,
    jitter: Duration,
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
            path_loss: PathLoss::default(),
            phase_start: now,
            delivered_in_window: 0,
            lost_in_window: 0,
            max_sampler_bw_in_window: 0,
            window_has_sampler: false,
            window_has_non_app_limited: false,
            window_start: now,
            clamp: None,
            ack_delay: Duration::ZERO,
            jitter: Duration::ZERO,
        }
    }

    /// True while BBRv3 is in lightweight `PROBE_RTT` (`0.5 * BDP` drain).
    #[inline]
    pub fn is_in_probe_rtt(&self) -> bool {
        self.in_probe_rtt
    }

    /// True while a historical Warm-Start `Resume` overlay is active.
    #[inline]
    pub fn is_resuming(&self) -> bool {
        self.resume.is_some()
    }

    #[inline]
    fn record_bw_sample(&mut self, bw: u64) {
        if bw == 0 {
            return;
        }
        self.bw_window[self.bw_window_idx] = bw;
        self.bw_window_idx = (self.bw_window_idx + 1) % self.bw_window.len();
        self.btl_bw = self
            .bw_window
            .iter()
            .copied()
            .max()
            .unwrap_or(bw)
            .max(64 * 1024);
    }

    #[inline]
    fn scale_bw_ceiling(&mut self, num: u64, den: u64, floor: u64) {
        let new_bw = ((u128::from(self.btl_bw) * u128::from(num)) / u128::from(den))
            .min(u128::from(u64::MAX)) as u64;
        let new_bw = new_bw.max(floor);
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

    fn is_resuming(&self) -> bool {
        self.resume.is_some()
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
            let flight = ((u128::from(rate) * u128::from(path.rtt_us)) / 2_000_000)
                .min(u128::from(64 * 1024u64)) as u64;
            (rate, flight)
        } else {
            // Scale the history overlay independently of ACK-driven growth.
            let (percent, cap, thirds): (u16, u16, u64) = match self.startup {
                Startup::Conservative => (50, 32, 2),
                Startup::Normal => (100, 64, 2),
                Startup::Aggressive => (100, 128, 3),
                Startup::Insane => (100, 256, 4),
            };
            let percent = self.overrides.retx_warm_percent.unwrap_or(percent);
            let cap = self.overrides.retx_warm_cap_mb_s.unwrap_or(cap);
            let rate = ((u128::from(path.rate) * u128::from(percent)) / 100)
                .min(u128::from(u64::from(cap) * 1_000_000)) as u64;
            let bdp = ((u128::from(rate) * u128::from(path.rtt_us)) / 1_000_000)
                .min(u128::from(u64::MAX)) as u64;
            let flight = match self.overrides.retx_warm_bdp_percent {
                Some(p) => {
                    ((u128::from(bdp) * u128::from(p)) / 100).min(u128::from(u64::MAX)) as u64
                }
                None => {
                    ((u128::from(bdp) * u128::from(thirds)) / 3).min(u128::from(u64::MAX)) as u64
                }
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

    fn state_name(&self) -> &'static str {
        if self.resume.is_some() {
            "BBR3:Resume"
        } else if self.in_startup {
            "BBR3:Startup"
        } else if self.in_probe_rtt {
            "BBR3:ProbeRTT"
        } else {
            match self.probe_phase {
                0 => "BBR3:ProbeBW_Up",
                1 => "BBR3:ProbeBW_Down",
                _ => "BBR3:ProbeBW_Cruise",
            }
        }
    }

    fn est_bw_bps(&self) -> u64 {
        self.btl_bw
    }

    fn est_loss_rate(&self) -> Option<f64> {
        let win_total = self.delivered_in_window.saturating_add(self.lost_in_window);
        if win_total >= 8 * 1024 {
            Some(
                (self.lost_in_window as f64 / win_total as f64)
                    .max(self.path_loss.bps as f64 / 10_000.0),
            )
        } else if self.path_loss.bps > 0 {
            Some(self.path_loss.bps as f64 / 10_000.0)
        } else {
            None
        }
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
            Some(t)
                if !self.has_rtt_sample && t.sent >= self.overrides.initial_cwnd(self.startup) =>
            {
                t.pace
            }
            Some(t) if self.has_rtt_sample => self.pacing_rate.max(t.pace),
            _ => self.pacing_rate,
        }
    }

    fn on_packet_sent(&mut self, bytes: u64, now: Instant) {
        let initial = self.overrides.initial_cwnd(self.startup);
        let resume_probe_eligible = self.resume.as_ref().is_none_or(|t| t.sent >= initial);
        if let Some(t) = &mut self.resume {
            t.sent = t.sent.saturating_add(bytes);
        }
        let full_resume_flight = self.resume.as_ref().is_some_and(|t| t.sent >= t.flight);
        if let Some(probe) = &mut self.peak_probe
            && !self.in_probe_rtt
            && (self.in_startup || self.probe_phase == 0)
            && resume_probe_eligible
        {
            probe.sent_with_limit(bytes, now, full_resume_flight);
        }
        if !self.window_active && bytes > 0 {
            self.window_active = true;
            self.window_start = now;
        }
    }

    fn note_cwnd_limited(&mut self, now: Instant) {
        let initial = self.overrides.initial_cwnd(self.startup);
        if let Some(probe) = &mut self.peak_probe
            && !self.in_probe_rtt
            && (self.in_startup || self.probe_phase == 0)
            && self.resume.as_ref().is_none_or(|t| t.sent >= initial)
        {
            probe.sent_with_limit(0, now, true);
        }
    }

    fn note_ack_delay(&mut self, delay: Duration) {
        self.ack_delay = delay;
    }

    fn note_jitter(&mut self, jitter: Duration) {
        self.jitter = jitter;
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
        let sample_l2 =
            ((u128::from(sample.delivery_rate_bps) * 1035) / 1000).min(u128::from(u64::MAX)) as u64;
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
            trial.delivered = trial.delivered.saturating_add(phys_acked_bytes);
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
                let probe_dur = Duration::from_millis(200).max(Duration::from_micros(self.srtt_us));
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
        self.delivered_in_window = self.delivered_in_window.saturating_add(phys_acked_bytes);
        // Count unrecovered ARQ losses and FEC-recovered bytes in the windowed loss tally,
        // evaluated once per RTT window rather than per individual ACK.
        self.lost_in_window = self
            .lost_in_window
            .saturating_add(lost_bytes.saturating_add(fec_recovered_bytes));

        let slow = !self.in_startup && !self.in_probe_rtt && self.probe_phase == 1;
        let rtt = Duration::from_micros(self.srtt_us);
        let lost = lost_bytes.saturating_add(fec_recovered_bytes);
        let slow_since = slow.then_some(self.phase_start);
        if self
            .path_loss
            .on_ack(phys_acked_bytes, lost, slow_since, rtt, now)
        {
            // Startup ended on loss that a lower rate did not cure: the path has more room.
            self.in_startup = true;
            self.startup_stall_rounds = 0;
            self.prev_round_bw = 0;
        }

        let elapsed = now.saturating_duration_since(self.window_start);
        // Require a meaningful delivery sample before closing a bandwidth window so the very
        // first partial ACK arriving after an idle/handshake gap does not poison btl_bw or
        // trigger premature STARTUP exit.
        let congested_now = queueing_delay_us > (self.min_rtt_us / 4).max(15_000);
        if congested_now && let Some(probe) = &mut self.peak_probe {
            probe.queued_bytes = probe.queued_bytes.saturating_add(phys_acked_bytes);
        }
        if elapsed >= win_dur
            && self.delivered_in_window.saturating_add(self.lost_in_window) >= min_sample_bytes
        {
            let raw_bw =
                ((self.delivered_in_window as f64) / elapsed.as_secs_f64().max(0.001)) as u64;
            let win_total = self.delivered_in_window.saturating_add(self.lost_in_window);
            let loss_bps = if win_total > 0 {
                ((u128::from(self.lost_in_window) * 10_000) / u128::from(win_total))
                    .min(u128::from(u64::MAX)) as u64
            } else {
                0
            };
            // Loss that stays when we slow down belongs to the path, however high it is.
            let path_loss = self.path_loss.bps;
            let cliff_bps = 1_500.max(path_loss + 1_000);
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
                    && now.saturating_duration_since(prev.observed) <= win_dur * 3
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
            let fallback_bw_l2 =
                ((u128::from(raw_bw) * 1035) / 1000).min(u128::from(u64::MAX)) as u64;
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
                let eff_den = u128::from(10_000 - loss_bps.min(1100));
                ((u128::from(bw_l2) * 10_000) / eff_den).min(u128::from(u64::MAX)) as u64
            } else if !congested_now && loss_bps > 1200 && path_loss > 0 {
                let eff_den = u128::from(10_000 - loss_bps.min(path_loss));
                ((u128::from(bw_l2) * 10_000) / eff_den).min(u128::from(u64::MAX)) as u64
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
                            || (loss_bps > cliff_bps && win_total >= 48 * 1024))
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
                        let stall_limit = self.overrides.retx_stall_rounds.unwrap_or(
                            if !congested_now && loss_bps > 150 {
                                4
                            } else {
                                3
                            },
                        );
                        // A 25% flight cap cannot reliably clear a 25% growth test.
                        let progress = u64::from(self.overrides.retx_progress_percent.unwrap_or(
                            if self.startup == Startup::Conservative {
                                110
                            } else {
                                125
                            },
                        ));
                        let growth_thresh =
                            ((u128::from(self.prev_round_bw) * u128::from(progress)) / 100)
                                .min(u128::from(u64::MAX)) as u64;
                        if self.prev_round_bw == 0 || self.btl_bw >= growth_thresh {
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
                        && u128::from(bw) * 100 >= u128::from(prev_btl_bw) * 106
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
                        let stalled_bw = round_ref_bw > 0
                            && u128::from(bw) * 100 <= u128::from(round_ref_bw) * 115;
                        if loss_bps > 200 && congested_now {
                            self.scale_bw_ceiling(88, 100, 512 * 1024);
                            self.in_startup = false;
                            self.policer_cliff_rounds = 0;
                        } else if loss_bps > cliff_bps && stalled_bw {
                            // Require either a statistically significant sample (>=96 KiB, ~70 pkts)
                            // or 2 consecutive high-loss stalled rounds so binomial variance on a
                            // small 20-pkt STARTUP RTT under 5% random loss never kills STARTUP early.
                            self.policer_cliff_rounds = self.policer_cliff_rounds.saturating_add(1);
                            if win_total >= 96 * 1024 || self.policer_cliff_rounds >= 2 {
                                if self.in_startup {
                                    self.path_loss.ended_startup = true;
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
        let bdp = ((u128::from(self.btl_bw) * u128::from(rtt_for_bdp)) / 1_000_000)
            .min(u128::from(u64::MAX)) as u64;
        if is_ultra_low_rtt {
            let target_cwnd = ((u128::from(bdp) * 225) / 100).min(u128::from(u64::MAX)) as u64;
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
                1 => (85u64, 100u64, 200u64, 100u64), // 0.85x pacing, 2.00x cwnd
                _ => (100u64, 100u64, 225u64, 100u64), // 1.00x pacing, 2.25x cwnd
            }
        };

        let target_cwnd = ((u128::from(bdp) * u128::from(cwnd_num)) / u128::from(cwnd_den))
            .min(u128::from(u64::MAX)) as u64;
        let raw_rate = if self.in_startup {
            self.train.observe(
                phys_acked_bytes,
                now.checked_sub(self.ack_delay).unwrap_or(now),
                self.min_rtt_us,
                self.overrides.initial_cwnd(self.startup),
            );
            self.train.note_jitter(self.jitter);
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
            let flight_limit = self
                .overrides
                .retx_flight_limit_percent
                .unwrap_or(if conservative { 125 } else { 0 });
            let max_flight = if flight_limit > 0 && self.has_bw_sample {
                (((u128::from(bdp) * u128::from(flight_limit)) / 100).min(u128::from(u64::MAX))
                    as u64)
                    .clamp(initial.saturating_mul(4), MAX_CWND_BYTES)
            } else {
                MAX_CWND_BYTES
            };
            self.cwnd = grown.max(target).clamp(initial, max_flight);
            let cwnd_rate = ((u128::from(self.cwnd) * 1_000_000) / u128::from(rtt_for_bdp))
                .min(u128::from(u64::MAX)) as u64;
            let measured = if self.has_bw_sample { self.btl_bw } else { 0 };
            let estimate = measured.max(self.max_sampler_bw_in_window);
            let startup_rate = (((u128::from(estimate) * u128::from(gain_num))
                / u128::from(gain_den))
            .min(u128::from(u64::MAX)) as u64)
                .max(cwnd_rate);
            // Keep probing above verified delivery even if the first ACKs
            // underestimated the link. Discard the ceiling after STARTUP.
            let startup_rate = if let Some(limit) = self.train.limit {
                let ceiling = if self.advisor.is_some() {
                    profile.ceiling(limit)
                } else {
                    match self.overrides.probe_percent(self.startup) {
                        0 => startup_rate,
                        percent => ((u128::from(limit) * u128::from(percent)) / 100)
                            .min(u128::from(u64::MAX)) as u64,
                    }
                };
                let est_floor =
                    ((u128::from(estimate) * 105) / 100).min(u128::from(u64::MAX)) as u64;
                let init_floor = ((u128::from(initial) * 1_000_000) / u128::from(rtt_for_bdp))
                    .min(u128::from(u64::MAX)) as u64;
                startup_rate.min(ceiling.max(est_floor).max(init_floor))
            } else {
                startup_rate
            };
            if self.overrides.retx_early_brake.unwrap_or(conservative)
                && self.has_bw_sample
                && queueing_delay_us > (self.min_rtt_us / 32).clamp(2_000, 5_000)
            {
                startup_rate.min(measured)
            } else if queueing_delay_us > (self.min_rtt_us / 16).clamp(4_000, 10_000)
                && self.has_bw_sample
            {
                estimate
            } else {
                startup_rate
            }
        } else {
            self.cwnd = target_cwnd.clamp(MIN_CWND_BYTES, MAX_CWND_BYTES);
            ((u128::from(self.btl_bw) * u128::from(gain_num)) / u128::from(gain_den))
                .min(u128::from(u64::MAX)) as u64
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
