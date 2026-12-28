use crate::clock::Instant;

use crate::config::{Startup, StartupOverrides};

use super::cache::PathProfile;
use super::model::{
    LOOPBACK_MIN_CWND_BYTES, LOOPBACK_PACING_BPS, MAX_CWND_BYTES, OptimizerDecision,
    ULTRA_LOW_RTT_US, analytic_redundancy, dial_redundancy_cap,
};
use super::{OptPhase, UtilityOptimizer, lab_oracle};

// Bound the faster initial train independently of the historical BDP.
pub(super) const RESUME_TRAIN_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub(super) struct ResumeTrain {
    pub(super) full_trial: bool,
    pub(super) cached_rate: f64,
    pub(super) sent: u64,
    pub(super) first_ack: Option<Instant>,
    pub(super) delivered: u64,
    pub(super) acknowledgements: u32,
}

impl UtilityOptimizer {
    #[cfg(test)]
    pub(super) fn set_startup(&mut self, startup: Startup) {
        self.configure_startup(startup, StartupOverrides::default());
    }

    pub(crate) fn configure_startup(&mut self, startup: Startup, overrides: StartupOverrides) {
        self.overrides = overrides;
        self.startup = startup;
        self.startup_growth_gain = overrides.growth_percent(startup) as f64 / 100.0;
    }

    pub(super) fn initial_window(&self) -> f64 {
        self.overrides.initial_cwnd(self.startup) as f64
    }

    /// Warm-start this optimizer from a cached per-IP `PathProfile` (Careful-Resume style).
    ///
    /// Bare profiles lack recent delivery evidence. A bounded initial
    /// train can reopen ACK-clocked growth before the two-window validation ends.
    pub fn seed_from_profile(&mut self, profile: &PathProfile) -> bool {
        self.seed_trial(profile, false)
    }

    pub(super) fn seed_trial(&mut self, profile: &PathProfile, full_trial: bool) -> bool {
        if !profile.d0_us.is_finite()
            || !profile.bw_est_bps.is_finite()
            || profile.d0_us < 200.0
            || profile.bw_est_bps < 16_000.0
        {
            return false;
        }
        let d0 = profile.d0_us.max(200.0);
        self.d0_us = d0;
        self.d_avg_us = d0;
        self.d_p95_us = d0;
        self.has_min_rtt = true;
        self.has_bw_sample = true;

        self.resume_train = None;
        self.resumed_full_rate = false;
        self.resume_pacing_limit = None;
        if d0 < ULTRA_LOW_RTT_US {
            self.bw_est_bps = profile.bw_est_bps;
            self.g_max_bps = profile.bw_est_bps;
            self.bw_window = [0.0; 12];
            self.bw_window[0] = profile.bw_est_bps;
            self.bw_window_idx = 1;
            self.resuming_from_cache = false;
            self.resume_validate_rtts = 0;
            return true;
        }

        // Keep the historical estimate separate from the size of the trial.
        let warm = self
            .overrides
            .fec_warm_percent
            .unwrap_or(match self.startup {
                Startup::Conservative => 50,
                Startup::Normal => 85,
                Startup::Aggressive | Startup::Insane => 100,
            });
        // Never lift the shallow-policer guard with a preset override.
        let resume_frac = f64::from(if profile.w_max_ratio.is_some() {
            warm.min(80)
        } else {
            warm
        }) / 100.0;
        let seeded_bw = (profile.bw_est_bps * resume_frac).max(16_000.0);
        self.bw_est_bps = seeded_bw;
        self.g_max_bps = profile.bw_est_bps;
        self.bw_window = [0.0; 12];
        self.bw_window[0] = seeded_bw;
        self.bw_window_idx = 1;
        self.w_max_ratio = profile.w_max_ratio;
        self.wmax_cap_rtts = if profile.w_max_ratio.is_some() { 48 } else { 0 };
        self.steady_grow_rtts = 0;
        self.below_cap_loss_rtts = 0;
        self.cold_start_q_rtts = 0;
        self.overload_slope = profile.overload_slope.max(0.0);
        self.p_base = profile.p_base.clamp(0.0, 0.45);
        self.l_burst = profile.l_burst.clamp(1.0, 8.0);
        self.probe_aggressiveness = profile.probe_aggressiveness.clamp(0.45, 2.50);

        // Pre-arm FEC if the historical path has persistent random/wireless loss (`p_base >= 0.5%`),
        // while preserving mandatory 0% redundancy on clean links.
        if self.p_base >= 0.005 {
            self.p_slow = self.p_base;
            self.p_fast = self.p_base;
            self.y = analytic_redundancy(self.p_base, self.l_burst, self.window_k, self.dial);
        } else {
            self.y = 0.0;
        }

        let seeded_bdp = seeded_bw * (d0 / 1_000_000.0);
        self.startup_cwnd_bytes = seeded_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
        self.x = 1.0;
        self.phase = OptPhase::ColdStart;
        self.resuming_from_cache = true;
        self.resume_cached_d0_us = d0;
        self.resume_validate_rtts = self.overrides.fec_validation_rounds.unwrap_or(2) as u8;
        self.resume_train = Some(ResumeTrain {
            full_trial: full_trial
                && self.startup == Startup::Normal
                && self.overrides.fec_warm_percent.is_none()
                && profile.w_max_ratio.is_none()
                && profile.samples_rtts >= 6
                && profile.p_base < 0.001
                && profile.l_burst <= 1.25
                && profile.overload_slope == 0.0,
            cached_rate: profile.bw_est_bps,
            sent: 0,
            first_ack: None,
            delivered: 0,
            acknowledgements: 0,
        });
        true
    }

    /// Export a learned `PathProfile` snapshot suitable for `PathProfileCache::put`.
    ///
    /// Returns `None` if the connection has not yet observed enough RTTs or bandwidth samples
    /// (prevents idle/handshake-only connections from polluting the cache).
    pub fn export_path_profile(&self) -> Option<PathProfile> {
        if !self.has_bw_sample
            || !self.has_min_rtt
            || self.rtt_count < 3
            || self.bw_est_bps < 16_000.0
            || !self.d0_us.is_finite()
            || !self.bw_est_bps.is_finite()
        {
            return None;
        }
        Some(PathProfile {
            d0_us: self.d0_us,
            bw_est_bps: self.bw_est_bps,
            w_max_ratio: self.w_max_ratio,
            overload_slope: self.overload_slope,
            p_base: self.p_base,
            l_burst: self.l_burst,
            probe_aggressiveness: self.probe_aggressiveness,
            samples_rtts: self.rtt_count,
            updated_at: Instant::now(),
        })
    }

    pub(crate) fn on_resume_sent(&mut self, bytes: u64) {
        if let Some(train) = &mut self.resume_train {
            train.sent = train.sent.saturating_add(bytes);
        }
    }

    // Use physical ACK spacing to bound startup. It may cut a stale ceiling,
    // but never raises the bandwidth filter or credits decoder recovery.
    pub(crate) fn on_startup_ack(&mut self, bytes: u64, loss: bool, rtt_us: u64, now: Instant) {
        if self.phase != OptPhase::ColdStart {
            return;
        }
        // Apply the same sub-RTT pressure signal as BBR3. A full window can
        // arrive too late to prevent the next burst from overflowing a FIFO.
        self.latest_startup_rtt_us = rtt_us as f64;
        self.startup_queued =
            rtt_us as f64 - self.d0_us > (self.d0_us / 16.0).clamp(4_000.0, 10_000.0);
        let Some(train) = &mut self.resume_train else {
            if self.resume_cached_d0_us == 0.0 {
                if loss && (rtt_us as f64) <= self.d0_us + 5_000.0 {
                    self.initial_train.limit = None;
                } else if !loss {
                    self.initial_train.observe(
                        bytes,
                        now.checked_sub(self.ack_delay).unwrap_or(now),
                        self.d0_us as u64,
                        self.overrides.initial_cwnd(self.startup),
                    );
                }
            }
            return;
        };
        let base = self.resume_cached_d0_us;
        let drift = rtt_us as f64 - base;
        if loss || drift.abs() > (base * 0.25).max(4_000.0) {
            self.resume_train = None;
            return;
        }
        if bytes == 0 || train.sent == 0 {
            return;
        }
        let Some(first) = train.first_ack else {
            train.first_ack = Some(now);
            return;
        };
        train.delivered = train.delivered.saturating_add(bytes);
        train.acknowledgements += 1;
        let elapsed = now.saturating_duration_since(first).as_secs_f64();
        if elapsed > base / 1e6 || train.delivered > RESUME_TRAIN_BYTES {
            self.resume_train = None;
            return;
        }
        // Require multiple intervals. A single cumulative ACK or a compressed
        // burst cannot establish a higher delivery rate.
        if elapsed < 0.001 || train.acknowledgements < 2 {
            return;
        }
        let delivered = train.delivered as f64 / elapsed;
        // Allow the same bounded queue delay as BBR3 while the train drains.
        let queue_budget = (base / 8.0).clamp(4_000.0, 15_000.0);
        let reopen = self
            .overrides
            .fec_reopen_percent
            .unwrap_or(match self.startup {
                Startup::Conservative => 150,
                Startup::Normal => 115,
                Startup::Aggressive => 108,
                Startup::Insane => 100,
            });
        let normal = self.startup == Startup::Normal;
        let cut = self
            .overrides
            .fec_slow_percent
            .unwrap_or(if normal { 70 } else { 50 });
        let delay = self
            .overrides
            .fec_slow_delay_us
            .unwrap_or(if normal { 2_500 } else { 4_000 });
        if train.delivered >= 12 * 1024
            && delivered < train.cached_rate * (f64::from(cut) / 100.0)
            && drift > f64::from(delay)
        {
            // Slow delivery and increasing queue delay justify an early cut.
            self.clamp_bw_window(delivered);
            self.g_max_bps = self.bw_est_bps;
            self.startup_cwnd_bytes = (self.bw_est_bps * base / 1e6).max(self.initial_window());
        } else if train.delivered < 40 * 1024 {
            return;
        } else if delivered > train.cached_rate * (f64::from(reopen) / 100.0)
            && drift <= queue_budget
        {
            self.resume_pacing_limit =
                Some(delivered.min(self.overrides.initial_pacing(self.startup) as f64));
            self.resuming_from_cache = false;
            self.resume_validate_rtts = 0;
        } else if train.full_trial && delivered >= train.cached_rate * 0.95 && drift <= queue_budget
        {
            // A fresh clean session and a matching physical ACK train allow
            // restoring the measured peak one RTT earlier. Never seed from
            // the train itself: ACK compression can overstate capacity.
            let peak = train.cached_rate;
            self.push_bw_sample(peak);
            self.startup_cwnd_bytes =
                (peak * base / 1e6).clamp(self.initial_window(), MAX_CWND_BYTES);
            self.resumed_full_rate = true;
        }
        self.resume_train = None;
    }

    /// ACK-clocked exponential startup growth (HyStart++ style) for the live engine.
    ///
    /// Called on every ACK with newly acknowledged bytes (`physical + fec_recovered`) so
    /// cold-start `cwnd` doubles per RTT without waiting for slow window closures.
    /// Offline discrete-RTT simulators that never call this method remain purely `x * BDP` driven.
    pub fn on_ack_progress(&mut self, acked_bytes: u64) {
        if self.phase == OptPhase::ColdStart && acked_bytes > 0 {
            let high_srtt = self.has_min_rtt
                && (self.latest_srtt_us >= self.d0_us * 2.0
                    || self.latest_startup_rtt_us >= self.d0_us * 2.0);
            let severe_startup_queue = self.startup_queued
                && !self.resuming_from_cache
                && self.latest_startup_rtt_us > self.d0_us + (self.d0_us * 0.25).max(15_000.0);
            if high_srtt
                || severe_startup_queue
                || (self.startup_queued && self.has_bw_sample && !self.resuming_from_cache)
            {
                return;
            }
            let base = self.startup_cwnd_bytes.max(self.initial_window());
            // During Careful-Resume validation, hold cwnd near seeded BDP
            // so we never blast an unvalidated narrower path before RTT/loss check completes.
            if self.resuming_from_cache && self.has_bw_sample {
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                let cap_pct = self.overrides.fec_validation_cap_percent.unwrap_or(115);
                let gain_pct = self.overrides.fec_validation_growth_percent.unwrap_or(25);
                let cap = (bdp_bytes * (f64::from(cap_pct) / 100.0))
                    .clamp(self.initial_window(), MAX_CWND_BYTES);
                self.startup_cwnd_bytes =
                    (base + acked_bytes as f64 * (f64::from(gain_pct) / 100.0)).min(cap);
                return;
            }
            // Bound growth on lossy paths even when a fast preset was selected.
            let loss_active =
                !self.startup_loss_random && (self.p_fast >= 0.02 || self.p_base >= 0.02);
            let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
            let gain = if loss_active {
                self.startup_growth_gain.min(1.00 + 0.15 * dial_pos)
            } else {
                self.startup_growth_gain
            };
            let growth = (acked_bytes as f64) * gain;
            let cap = if self.has_bw_sample
                && (self.startup_queued
                    || self.cold_start_plateau > 0
                    || (self.has_min_rtt && self.latest_srtt_us > self.d0_us * 1.25))
            {
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                (bdp_bytes * (1.0 + self.startup_growth_gain + 0.25 * dial_pos).min(3.5))
                    .clamp(self.initial_window() * 4.0, MAX_CWND_BYTES)
            } else {
                MAX_CWND_BYTES
            };
            self.startup_cwnd_bytes = (base + growth).min(cap);
        }
    }

    /// Immediate sub-RTT loss/rank-deficit reaction for FEC redundancy `y` without corrupting
    /// the per-RTT bandwidth/delivery-rate window or advancing `rtt_count`.
    pub fn on_loss_onset(
        &mut self,
        instant_loss: f64,
        burst_len: f64,
        rank_deficit: u16,
    ) -> OptimizerDecision {
        let _ = self.loss_onset(instant_loss, burst_len, rank_deficit);
        self.refresh_plan();
        self.decision()
    }

    fn loss_onset(
        &mut self,
        instant_loss: f64,
        burst_len: f64,
        rank_deficit: u16,
    ) -> OptimizerDecision {
        if !instant_loss.is_finite() || (instant_loss <= 0.0 && rank_deficit == 0) {
            return self.decision();
        }
        self.stable_rtts = 0;
        if self.dial >= 100 {
            self.y = 0.0;
            return self.decision();
        }
        let recent_overpush = !self.last_app_limited
            && (self.x > 1.15
                || self.prev_rtt_x > 1.15
                || self.probing_bw
                || self.prev_rtt_was_cold_start);
        // On a confirmed shallow policer with clean baseline, sub-RTT tail-drops are overload
        // drops when operating near/above W_max, not wireless random loss: do not inflate FEC.
        if self.p_base < 0.015
            && (self.policer_cooldown > 0
                || self.w_max_ratio.is_some_and(|w_max| {
                    (self.x * (1.0 + self.y)).max(self.prev_rtt_wire_load) > w_max * 0.96
                }))
        {
            return self.decision();
        }
        // When a clean-baseline connection (`p_base < 0.015`) experiences sub-RTT loss right
        // during or 1 RTT after an exponential ColdStart / ProbeBW push (RACK 9/8*RTT reporting
        // lag), wait for the RTT window close (`on_observation`) to classify policer cliff vs
        // persistent wireless loss before turning on self-amplifying mid-RTT FEC!
        if (self.clean_rtts >= 2 || (self.phase == OptPhase::ColdStart && self.rtt_count <= 4))
            && self.p_base < 0.015
            && self.bw_est_bps >= 1_200_000.0
            && recent_overpush
        {
            return self.decision();
        }
        let raw_sample = instant_loss.clamp(0.002, 0.50);
        let loss_sample = if recent_overpush && self.bw_est_bps >= 1_200_000.0 {
            raw_sample.min((self.p_base * 1.35).max(0.04))
        } else {
            raw_sample
        };
        self.p_fast = (0.50 * self.p_fast + 0.50 * loss_sample).max(loss_sample * 0.90);
        self.p_slow = (0.85 * self.p_slow + 0.15 * loss_sample).max(self.p_slow);
        // Only attribute sub-RTT loss to baseline wireless `p_base` in Steady state below BDP
        // when neither the current nor previous RTT was an active probe/ColdStart push.
        if self.phase == OptPhase::Steady && self.x <= 1.05 && !recent_overpush {
            self.p_base = (0.80 * self.p_base + 0.20 * loss_sample).max(self.p_base);
        }
        let b = burst_len.clamp(1.0, 8.0);
        self.l_burst = 0.70 * self.l_burst + 0.30 * b;

        let y_analytic = analytic_redundancy(
            self.effective_loss(),
            self.l_burst,
            self.window_k,
            self.dial,
        );
        let max_y = if self.policer_cooldown > 0 {
            dial_redundancy_cap(self.dial).min(0.12)
        } else {
            dial_redundancy_cap(self.dial)
        };
        if self.y < 1e-6 {
            self.y = y_analytic.clamp(0.0, max_y);
        } else if rank_deficit > 0 || y_analytic > self.y + 0.02 {
            self.y = (0.25 * self.y + 0.75 * y_analytic).clamp(0.0, max_y);
        }
        // If loss & FEC ramp up mid-RTT during bold exponential ColdStart, trim `x` gently
        // so `x * (1 + y)` stays bounded without freezing ColdStart growth at 1.0x on 2-8%
        // random WAN loss.
        if self.phase == OptPhase::ColdStart
            && !(self.startup_loss_random && !self.startup_queued)
            && self.output_y() > 0.05
        {
            let wire_budget = if instant_loss > 0.12 { 1.85 } else { 2.15 };
            let x_loss_cap = (wire_budget / (1.0 + self.output_y())).clamp(1.30, 2.00);
            self.x = self.x.min(x_loss_cap);
        }
        self.decision()
    }

    /// Current control decision (cwnd, pacing rate, x, y).
    pub fn decision(&self) -> OptimizerDecision {
        let min_cwnd = (self.mss * 4) as f64;

        let (cwnd_bytes, pacing_rate_bps) = if self.is_ultra_low_rtt() {
            // Ultra-low-latency / local loopback (D0 < 2 ms):
            // Sub-millisecond BDP is tiny; release cwnd & pacing floors so OS scheduling
            // jitter never chokes high-speed local proxy transfers.
            let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
            let cwnd = (self.x * bdp_bytes)
                .max(self.startup_cwnd_bytes)
                .max(LOOPBACK_MIN_CWND_BYTES)
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            let pacing =
                (self.x * self.bw_est_bps * 2.0).clamp(LOOPBACK_PACING_BPS, 10_000_000_000.0);
            (cwnd, pacing)
        } else if !self.has_bw_sample {
            // Use the same initial flight and pacer as retransmit BBR3.
            let cwnd = self
                .startup_cwnd_bytes
                .max(self.initial_window())
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            (cwnd, self.overrides.initial_pacing(self.startup) as f64)
        } else {
            let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
            if self.phase == OptPhase::ColdStart {
                let mut cwnd_f = (self.x * bdp_bytes)
                    .max(self.startup_cwnd_bytes)
                    .clamp(min_cwnd, MAX_CWND_BYTES);
                if self.startup_queued
                    || self.cold_start_plateau > 0
                    || (self.has_min_rtt && self.latest_srtt_us > self.d0_us * 1.25)
                {
                    let cwnd_cap =
                        (bdp_bytes * 3.5).clamp(self.initial_window() * 4.0, MAX_CWND_BYTES);
                    cwnd_f = cwnd_f.min(cwnd_cap);
                }
                let rtt_s = (self.d0_us / 1_000_000.0).max(0.002);
                let cwnd_rate = cwnd_f / rtt_s;
                let loss_active =
                    !self.startup_loss_random && (self.p_fast >= 0.02 || self.p_base >= 0.02);
                let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
                let cwnd_pace_mult = if self.resuming_from_cache {
                    1.0
                } else if loss_active {
                    1.05 + 0.25 * dial_pos
                } else {
                    1.25 + 0.15 * dial_pos
                };
                // Never pace faster than `cwnd_rate * cwnd_pace_mult` during early ColdStart
                // (before `cwnd` has grown to BDP); otherwise a 24 KiB cwnd gets blasted out
                // at 2.77x rate in 2 ms and overflows shallow 32-64 KiB token-bucket policers!
                let pacing = (self.x * self.bw_est_bps * 1.035)
                    .max(cwnd_rate * cwnd_pace_mult)
                    .clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(t) = &self.resume_train {
                    let pace = if t.sent < RESUME_TRAIN_BYTES {
                        pacing.max(self.overrides.initial_pacing(self.startup) as f64)
                    } else {
                        pacing
                    };
                    (
                        cwnd_f.min(self.overrides.warm_cap(self.startup) as f64) as usize,
                        pace,
                    )
                } else if let Some(limit) = self.resume_pacing_limit {
                    // Bound exponential growth by the train until full windows take over.
                    let rate = limit.max(self.bw_est_bps) * 1.05;
                    let flight = (rate * rtt_s * 1.15).max(min_cwnd);
                    (cwnd_f.min(flight) as usize, pacing.min(rate))
                } else {
                    (cwnd_f as usize, pacing)
                }
            } else {
                // Pacer enforces the exact L2-compensated wire rate `x * bw_est_bps`; give `cwnd`
                // a BBRv3-style 2.25x BDP cushion (2.5x on high-jitter Wi-Fi/cellular links).
                let base_cwnd_gain = if self.draining_queue {
                    2.00
                } else if self.last_high_jitter {
                    2.50
                } else {
                    2.25
                };
                let cwnd_gain = if self.probing_bw && self.x > 1.25 {
                    (2.60 / self.x).clamp(1.25, base_cwnd_gain)
                } else {
                    base_cwnd_gain
                };
                let cwnd_cap = (bdp_bytes * 3.5).clamp(min_cwnd, MAX_CWND_BYTES);
                let mut cwnd_f = (self.x * bdp_bytes * cwnd_gain).clamp(min_cwnd, cwnd_cap);
                // Account for ~3.5% L2 framing charged to `EdtPacer` (identical to `Bbr3`) so
                // `x == 1.0` cruises at 100% of bottleneck capacity on clean links across all dials >= 0.
                let mut pacing = (self.x * self.bw_est_bps * 1.035)
                    .clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(cap) = self.policer_bw_cap_bps
                    && self.policer_cap_rtts > 0
                {
                    let cap_pacing = (cap * 1.035).max((self.mss * 10) as f64);
                    let cap_cwnd = (cap * (self.d0_us / 1_000_000.0) * 1.95).max(min_cwnd);
                    pacing = pacing.min(cap_pacing);
                    cwnd_f = cwnd_f.min(cap_cwnd);
                }
                if self.probe_rtt_rtts > 0 {
                    let drain_pace = (0.78 * self.bw_est_bps * 1.035).max((self.mss * 10) as f64);
                    let drain_cwnd = (0.90 * bdp_bytes).max(min_cwnd);
                    pacing = pacing.min(drain_pace);
                    cwnd_f = cwnd_f.min(drain_cwnd);
                }
                (cwnd_f as usize, pacing)
            }
        };

        // A cold flight can overshoot a shallow queue well before the first
        // full RTT closes. As in BBR3, leave room to beat a low initial sample.
        let mut pacing_rate_bps = pacing_rate_bps;
        if self.phase == OptPhase::ColdStart
            && !self.is_ultra_low_rtt()
            // On long paths the initial train can include delayed or duplicate
            // ACKs. Retire this hint once a feedback cycle has elapsed.
            && (!self.long_feedback_path()
                || self.rtt_count as f64 * super::OBS_WINDOW_MAX_US < self.d0_us)
            && let Some(limit) = self.initial_train.limit
        {
            let ceiling = match self.overrides.probe_percent(self.startup) {
                0 => pacing_rate_bps,
                percent => limit as f64 * (percent as f64 / 100.0),
            };
            let measured = if self.has_bw_sample {
                self.bw_est_bps
            } else {
                0.0
            };
            let floor = self.initial_window() * 1e6 / self.d0_us.max(2_000.0);
            pacing_rate_bps = pacing_rate_bps.min(ceiling.max(measured * 1.05).max(floor));
        }

        if self.phase == OptPhase::ColdStart
            && self.startup_queued
            && self.has_bw_sample
            && !self.resuming_from_cache
            && !self.is_ultra_low_rtt()
        {
            pacing_rate_bps = pacing_rate_bps.min(self.bw_est_bps * 1.035);
        }

        let (cwnd_bytes, pacing_rate_bps) =
            match lab_oracle::rate(self.lab_is_client, Instant::now()) {
                Some((r, rtt)) => (((r * (rtt + 0.2) * 3.0).max(65_536.0)) as usize, r),
                None => (cwnd_bytes, pacing_rate_bps),
            };

        OptimizerDecision {
            x: self.x,
            y: self.output_y(),
            cwnd_bytes,
            pacing_rate_bps,
            d0_us: self.d0_us,
            p_hat: self.effective_loss(),
            l_burst: self.l_burst,
            utility: self.last_utility,
        }
    }
}
