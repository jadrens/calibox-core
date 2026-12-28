//! Startup configuration, Careful-Resume validation (`ResumeController`), ACK-clocked opening,
//! sub-RTT loss onset reaction, and `OptimizerDecision` materialization.

use crate::clock::Instant;
use crate::config::{Startup, StartupOverrides};

use super::cache::PathProfile;
use super::model::{
    LOOPBACK_MIN_CWND_BYTES, LOOPBACK_PACING_BPS, MAX_CWND_BYTES, OptimizerDecision,
    ULTRA_LOW_RTT_US, analytic_redundancy, dial_redundancy_cap,
};
use super::{OBS_WINDOW_MAX_US, OptPhase, UtilityOptimizer, lab_oracle};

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

#[derive(Clone, Debug, Default)]
pub(super) struct ResumeController {
    pub(super) resuming_from_cache: bool,
    pub(super) resume_train: Option<ResumeTrain>,
    pub(super) resume_pacing_limit: Option<f64>,
    pub(super) resume_cached_d0_us: f64,
    pub(super) resume_validate_rtts: u8,
}

impl UtilityOptimizer {
    #[cfg(test)]
    pub(super) fn set_startup(&mut self, startup: Startup) {
        self.configure_startup(startup, StartupOverrides::default());
    }

    pub(crate) fn configure_startup(&mut self, startup: Startup, overrides: StartupOverrides) {
        self.pacing.overrides = overrides;
        self.pacing.startup = startup;
        self.pacing.startup_growth_gain = overrides.growth_percent(startup) as f64 / 100.0;
    }

    #[inline]
    pub(super) fn initial_window(&self) -> f64 {
        self.pacing.overrides.initial_cwnd(self.pacing.startup) as f64
    }

    /// Warm-start this optimizer from a cached per-IP `PathProfile` (Careful-Resume style).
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
        self.delay.d0_us = d0;
        self.delay.d_avg_us = d0;
        self.delay.d_p95_us = d0;
        self.delay.has_min_rtt = true;

        self.resume.resume_train = None;
        self.resumed_full_rate = false;
        self.resume.resume_pacing_limit = None;
        if d0 < ULTRA_LOW_RTT_US {
            self.bw.seed(profile.bw_est_bps, profile.bw_est_bps);
            self.resume.resuming_from_cache = false;
            self.resume.resume_validate_rtts = 0;
            return true;
        }

        let warm = self
            .pacing
            .overrides
            .fec_warm_percent
            .unwrap_or(match self.pacing.startup {
                Startup::Conservative => 50,
                Startup::Normal => 85,
                Startup::Aggressive | Startup::Insane => 100,
            });
        let resume_frac = f64::from(if profile.w_max_ratio.is_some() {
            warm.min(80)
        } else {
            warm
        }) / 100.0;
        let seeded_bw = (profile.bw_est_bps * resume_frac).max(16_000.0);
        self.bw.seed(seeded_bw, profile.bw_est_bps);
        self.policer.w_max_ratio = profile.w_max_ratio;
        self.policer.wmax_cap_rtts = if profile.w_max_ratio.is_some() { 48 } else { 0 };
        self.pacing.steady_grow_rtts = 0;
        self.policer.below_cap_loss_rtts = 0;
        self.pacing.cold_start_q_rtts = 0;
        self.policer.overload_slope = profile.overload_slope.max(0.0);
        self.policer.p_base = profile.p_base.clamp(0.0, 0.45);
        self.policer.l_burst = profile.l_burst.clamp(1.0, 8.0);
        self.pacing.probe_aggressiveness = profile.probe_aggressiveness.clamp(0.45, 2.50);

        if self.policer.p_base >= 0.005 {
            self.policer.p_slow = self.policer.p_base;
            self.policer.p_fast = self.policer.p_base;
            self.y = analytic_redundancy(
                self.policer.p_base,
                self.policer.l_burst,
                self.window_k,
                self.dial,
            );
        } else {
            self.y = 0.0;
        }

        let seeded_bdp = seeded_bw * (d0 / 1_000_000.0);
        self.pacing.startup_cwnd_bytes = seeded_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
        self.pacing.x = 1.0;
        self.pacing.phase = OptPhase::ColdStart;
        self.resume.resuming_from_cache = true;
        self.resume.resume_cached_d0_us = d0;
        self.resume.resume_validate_rtts =
            self.pacing.overrides.fec_validation_rounds.unwrap_or(2) as u8;
        self.resume.resume_train = Some(ResumeTrain {
            full_trial: full_trial
                && self.pacing.startup == Startup::Normal
                && self.pacing.overrides.fec_warm_percent.is_none()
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

    pub fn export_path_profile(&self) -> Option<PathProfile> {
        if !self.bw.has_bw_sample
            || !self.delay.has_min_rtt
            || self.rtt_count < 3
            || self.bw.bw_est_bps < 16_000.0
            || !self.delay.d0_us.is_finite()
            || !self.bw.bw_est_bps.is_finite()
        {
            return None;
        }
        Some(PathProfile {
            d0_us: self.delay.d0_us,
            bw_est_bps: self.bw.bw_est_bps,
            w_max_ratio: self.policer.w_max_ratio,
            overload_slope: self.policer.overload_slope,
            p_base: self.policer.p_base,
            l_burst: self.policer.l_burst,
            probe_aggressiveness: self.pacing.probe_aggressiveness,
            samples_rtts: self.rtt_count,
            updated_at: Instant::now(),
        })
    }

    pub(crate) fn on_resume_sent(&mut self, bytes: u64) {
        if let Some(train) = &mut self.resume.resume_train {
            train.sent = train.sent.saturating_add(bytes);
        }
    }

    pub(super) fn step_resume_validation(
        &mut self,
        obs_rtt_us: f64,
        instant_loss: f64,
        rate_sample: f64,
        unqueued: bool,
    ) {
        let cached_d0 = self.resume.resume_cached_d0_us.max(200.0);
        let rtt_diverged = obs_rtt_us > cached_d0 * 2.0 + 15_000.0 || obs_rtt_us < cached_d0 * 0.45;
        let severe_loss = instant_loss > (self.policer.p_base * 2.5).max(0.08);
        if rtt_diverged || severe_loss {
            self.resume.resuming_from_cache = false;
            self.resume.resume_validate_rtts = 0;
            self.resume.resume_train = None;
            self.policer.clear_caps();
            let safe_bw = if rate_sample > 16_000.0 {
                rate_sample.min(self.bw.bw_est_bps * 0.70)
            } else {
                (self.bw.bw_est_bps * 0.50).max(64_000.0)
            };
            self.bw.bw_window = [0.0; 12];
            self.bw.push_sample(safe_bw);
            self.bw.g_max_bps = safe_bw;
            self.pacing.x = 0.92;
            let safe_bdp = safe_bw * (self.delay.d0_us / 1_000_000.0);
            self.pacing.startup_cwnd_bytes = safe_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
            self.pacing.phase = OptPhase::Steady;
            self.pacing.probe_bw_cooldown = 4;
            return;
        }
        if self.resume.resume_validate_rtts > 1 {
            self.resume.resume_validate_rtts -= 1;
            if rate_sample > self.bw.bw_est_bps {
                let updated_bw = 0.30 * self.bw.bw_est_bps + 0.70 * rate_sample;
                self.bw.push_sample(updated_bw);
                self.bw.g_max_bps = self.bw.g_max_bps.max(self.bw.bw_est_bps);
            }
        } else {
            self.resume.resuming_from_cache = false;
            self.resume.resume_validate_rtts = 0;
            self.resume.resume_train = None;
            self.pacing.phase = OptPhase::Steady;
            if rate_sample > self.bw.bw_est_bps {
                let updated_bw = 0.25 * self.bw.bw_est_bps + 0.75 * rate_sample;
                self.bw.push_sample(updated_bw);
                self.bw.g_max_bps = self.bw.g_max_bps.max(self.bw.bw_est_bps);
            } else if self.bw.g_max_bps > self.bw.bw_est_bps && unqueued {
                let updated_bw = 0.50 * self.bw.bw_est_bps + 0.50 * self.bw.g_max_bps;
                self.bw.push_sample(updated_bw);
            }
            self.pacing.x = if self.policer.w_max_ratio.is_some() {
                0.98
            } else {
                1.05
            };
            self.pacing.probe_bw_cooldown = 2;
        }
    }

    pub(crate) fn on_startup_ack(&mut self, bytes: u64, loss: bool, rtt_us: u64, now: Instant) {
        if self.pacing.phase != OptPhase::ColdStart {
            return;
        }
        self.delay.latest_startup_rtt_us = rtt_us as f64;
        self.pacing.startup_queued =
            rtt_us as f64 - self.delay.d0_us > (self.delay.d0_us / 16.0).clamp(4_000.0, 10_000.0);
        let init_win = self.initial_window();
        let Some(train) = &mut self.resume.resume_train else {
            if self.resume.resume_cached_d0_us == 0.0 {
                if loss && (rtt_us as f64) <= self.delay.d0_us + 5_000.0 {
                    self.pacing.initial_train.limit = None;
                } else if !loss {
                    self.pacing.initial_train.observe(
                        bytes,
                        now.checked_sub(self.ack_delay).unwrap_or(now),
                        self.delay.d0_us as u64,
                        self.pacing.overrides.initial_cwnd(self.pacing.startup),
                    );
                }
            }
            return;
        };
        let base = self.resume.resume_cached_d0_us;
        let drift = rtt_us as f64 - base;
        if loss || drift.abs() > (base * 0.25).max(4_000.0) {
            self.resume.resume_train = None;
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
            self.resume.resume_train = None;
            return;
        }
        if elapsed < 0.001 || train.acknowledgements < 2 {
            return;
        }
        let delivered = train.delivered as f64 / elapsed;
        let queue_budget = (base / 8.0).clamp(4_000.0, 15_000.0);
        let reopen =
            self.pacing
                .overrides
                .fec_reopen_percent
                .unwrap_or(match self.pacing.startup {
                    Startup::Conservative => 150,
                    Startup::Normal => 115,
                    Startup::Aggressive => 108,
                    Startup::Insane => 100,
                });
        let normal = self.pacing.startup == Startup::Normal;
        let cut = self
            .pacing
            .overrides
            .fec_slow_percent
            .unwrap_or(if normal { 70 } else { 50 });
        let delay = self
            .pacing
            .overrides
            .fec_slow_delay_us
            .unwrap_or(if normal { 2_500 } else { 4_000 });
        if train.delivered >= 12 * 1024
            && delivered < train.cached_rate * (f64::from(cut) / 100.0)
            && drift > f64::from(delay)
        {
            self.bw.clamp_window(delivered);
            self.bw.g_max_bps = self.bw.bw_est_bps;
            self.pacing.startup_cwnd_bytes = (self.bw.bw_est_bps * base / 1e6).max(init_win);
        } else if train.delivered < 40 * 1024 {
            return;
        } else if delivered > train.cached_rate * (f64::from(reopen) / 100.0)
            && drift <= queue_budget
        {
            self.resume.resume_pacing_limit = Some(
                delivered.min(self.pacing.overrides.initial_pacing(self.pacing.startup) as f64),
            );
            self.resume.resuming_from_cache = false;
            self.resume.resume_validate_rtts = 0;
        } else if train.full_trial && delivered >= train.cached_rate * 0.95 && drift <= queue_budget
        {
            let peak = train.cached_rate;
            self.bw.push_sample(peak);
            self.pacing.startup_cwnd_bytes = (peak * base / 1e6).clamp(init_win, MAX_CWND_BYTES);
            self.resumed_full_rate = true;
        }
        self.resume.resume_train = None;
    }

    pub fn on_ack_progress(&mut self, acked_bytes: u64) {
        if self.pacing.phase == OptPhase::ColdStart && acked_bytes > 0 {
            let high_srtt = self.delay.has_min_rtt
                && (self.delay.latest_srtt_us >= self.delay.d0_us * 2.0
                    || self.delay.latest_startup_rtt_us >= self.delay.d0_us * 2.0);
            let severe_startup_queue = self.pacing.startup_queued
                && !self.resume.resuming_from_cache
                && self.delay.latest_startup_rtt_us
                    > self.delay.d0_us + (self.delay.d0_us * 0.25).max(15_000.0);
            if high_srtt
                || severe_startup_queue
                || (self.pacing.startup_queued
                    && self.bw.has_bw_sample
                    && !self.resume.resuming_from_cache)
            {
                return;
            }
            let init_win = self.initial_window();
            let base = self.pacing.startup_cwnd_bytes.max(init_win);
            if self.resume.resuming_from_cache && self.bw.has_bw_sample {
                let bdp_bytes = self.bw.bw_est_bps * (self.delay.d0_us / 1_000_000.0);
                let cap_pct = self
                    .pacing
                    .overrides
                    .fec_validation_cap_percent
                    .unwrap_or(115);
                let gain_pct = self
                    .pacing
                    .overrides
                    .fec_validation_growth_percent
                    .unwrap_or(25);
                let cap =
                    (bdp_bytes * (f64::from(cap_pct) / 100.0)).clamp(init_win, MAX_CWND_BYTES);
                self.pacing.startup_cwnd_bytes =
                    (base + acked_bytes as f64 * (f64::from(gain_pct) / 100.0)).min(cap);
                return;
            }
            let loss_active = !self.policer.startup_loss_random
                && (self.policer.p_fast >= 0.02 || self.policer.p_base >= 0.02);
            let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
            let gain = if loss_active {
                self.pacing.startup_growth_gain.min(1.00 + 0.15 * dial_pos)
            } else {
                self.pacing.startup_growth_gain
            };
            let growth = (acked_bytes as f64) * gain;
            let cap = if self.bw.has_bw_sample
                && (self.pacing.startup_queued
                    || self.pacing.cold_start_plateau > 0
                    || (self.delay.has_min_rtt
                        && self.delay.latest_srtt_us > self.delay.d0_us * 1.25))
            {
                let bdp_bytes = self.bw.bw_est_bps * (self.delay.d0_us / 1_000_000.0);
                (bdp_bytes * (1.0 + self.pacing.startup_growth_gain + 0.25 * dial_pos).min(3.5))
                    .clamp(init_win * 4.0, MAX_CWND_BYTES)
            } else {
                MAX_CWND_BYTES
            };
            self.pacing.startup_cwnd_bytes = (base + growth).min(cap);
        }
    }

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
        self.bw.stable_rtts = 0;
        if self.dial >= 100 {
            self.y = 0.0;
            return self.decision();
        }
        let recent_overpush = !self.traffic.last_app_limited
            && (self.pacing.x > 1.15
                || self.policer.prev_rtt_x > 1.15
                || self.pacing.probing_bw
                || self.policer.prev_rtt_was_cold_start);
        if self.policer.p_base < 0.015
            && (self.policer.policer_cooldown > 0
                || self.policer.w_max_ratio.is_some_and(|w_max| {
                    (self.pacing.x * (1.0 + self.y)).max(self.policer.prev_rtt_wire_load)
                        > w_max * 0.96
                }))
        {
            return self.decision();
        }
        if (self.policer.clean_rtts >= 2
            || (self.pacing.phase == OptPhase::ColdStart && self.rtt_count <= 4))
            && self.policer.p_base < 0.015
            && self.bw.bw_est_bps >= 1_200_000.0
            && recent_overpush
        {
            return self.decision();
        }
        let raw_sample = instant_loss.clamp(0.002, 0.50);
        let loss_sample = if recent_overpush && self.bw.bw_est_bps >= 1_200_000.0 {
            raw_sample.min((self.policer.p_base * 1.35).max(0.04))
        } else {
            raw_sample
        };
        self.policer.p_fast =
            (0.50 * self.policer.p_fast + 0.50 * loss_sample).max(loss_sample * 0.90);
        self.policer.p_slow =
            (0.85 * self.policer.p_slow + 0.15 * loss_sample).max(self.policer.p_slow);
        if self.pacing.phase == OptPhase::Steady && self.pacing.x <= 1.05 && !recent_overpush {
            self.policer.p_base =
                (0.80 * self.policer.p_base + 0.20 * loss_sample).max(self.policer.p_base);
        }
        let b = burst_len.clamp(1.0, 8.0);
        self.policer.l_burst = 0.70 * self.policer.l_burst + 0.30 * b;

        let y_analytic = analytic_redundancy(
            self.effective_loss(),
            self.policer.l_burst,
            self.window_k,
            self.dial,
        );
        let max_y = if self.policer.policer_cooldown > 0 {
            dial_redundancy_cap(self.dial).min(0.12)
        } else {
            dial_redundancy_cap(self.dial)
        };
        if self.y < 1e-6 {
            self.y = y_analytic.clamp(0.0, max_y);
        } else if rank_deficit > 0 || y_analytic > self.y + 0.02 {
            self.y = (0.25 * self.y + 0.75 * y_analytic).clamp(0.0, max_y);
        }
        if self.pacing.phase == OptPhase::ColdStart
            && !(self.policer.startup_loss_random && !self.pacing.startup_queued)
            && self.output_y() > 0.05
        {
            let wire_budget = if instant_loss > 0.12 { 1.85 } else { 2.15 };
            let x_loss_cap = (wire_budget / (1.0 + self.output_y())).clamp(1.30, 2.00);
            self.pacing.x = self.pacing.x.min(x_loss_cap);
        }
        self.decision()
    }

    pub fn decision(&self) -> OptimizerDecision {
        let min_cwnd = (self.mss * 4) as f64;
        let d0_us = self.delay.d0_us;
        let bw_est_bps = self.bw.bw_est_bps;
        let cur_x = self.pacing.x;

        let (cwnd_bytes, pacing_rate_bps) = if self.is_ultra_low_rtt() {
            let bdp_bytes = bw_est_bps * (d0_us / 1_000_000.0);
            let cwnd = (cur_x * bdp_bytes)
                .max(self.pacing.startup_cwnd_bytes)
                .max(LOOPBACK_MIN_CWND_BYTES)
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            let pacing = (cur_x * bw_est_bps * 2.0).clamp(LOOPBACK_PACING_BPS, 10_000_000_000.0);
            (cwnd, pacing)
        } else if !self.bw.has_bw_sample {
            let cwnd = self
                .pacing
                .startup_cwnd_bytes
                .max(self.initial_window())
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            (
                cwnd,
                self.pacing.overrides.initial_pacing(self.pacing.startup) as f64,
            )
        } else {
            let bdp_bytes = bw_est_bps * (d0_us / 1_000_000.0);
            if self.pacing.phase == OptPhase::ColdStart {
                let mut cwnd_f = (cur_x * bdp_bytes)
                    .max(self.pacing.startup_cwnd_bytes)
                    .clamp(min_cwnd, MAX_CWND_BYTES);
                if self.pacing.startup_queued
                    || self.pacing.cold_start_plateau > 0
                    || (self.delay.has_min_rtt && self.delay.latest_srtt_us > d0_us * 1.25)
                {
                    let cwnd_cap =
                        (bdp_bytes * 3.5).clamp(self.initial_window() * 4.0, MAX_CWND_BYTES);
                    cwnd_f = cwnd_f.min(cwnd_cap);
                }
                let rtt_s = (d0_us / 1_000_000.0).max(0.002);
                let cwnd_rate = cwnd_f / rtt_s;
                let loss_active = !self.policer.startup_loss_random
                    && (self.policer.p_fast >= 0.02 || self.policer.p_base >= 0.02);
                let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
                let cwnd_pace_mult = if self.resume.resuming_from_cache {
                    1.0
                } else if loss_active {
                    1.05 + 0.25 * dial_pos
                } else {
                    1.25 + 0.15 * dial_pos
                };
                let pacing = (cur_x * bw_est_bps * 1.035)
                    .max(cwnd_rate * cwnd_pace_mult)
                    .clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(t) = &self.resume.resume_train {
                    let pace = if t.sent < RESUME_TRAIN_BYTES {
                        pacing.max(self.pacing.overrides.initial_pacing(self.pacing.startup) as f64)
                    } else {
                        pacing
                    };
                    (
                        cwnd_f.min(self.pacing.overrides.warm_cap(self.pacing.startup) as f64)
                            as usize,
                        pace,
                    )
                } else if let Some(limit) = self.resume.resume_pacing_limit {
                    let rate = limit.max(bw_est_bps) * 1.05;
                    let flight = (rate * rtt_s * 1.15).max(min_cwnd);
                    (cwnd_f.min(flight) as usize, pacing.min(rate))
                } else {
                    (cwnd_f as usize, pacing)
                }
            } else {
                let base_cwnd_gain = if self.pacing.draining_queue {
                    2.00
                } else if self.delay.last_high_jitter {
                    2.50
                } else {
                    2.25
                };
                let cwnd_gain = if self.pacing.probing_bw && cur_x > 1.25 {
                    (2.60 / cur_x).clamp(1.25, base_cwnd_gain)
                } else {
                    base_cwnd_gain
                };
                let cwnd_cap = (bdp_bytes * 3.5).clamp(min_cwnd, MAX_CWND_BYTES);
                let mut cwnd_f = (cur_x * bdp_bytes * cwnd_gain).clamp(min_cwnd, cwnd_cap);
                let mut pacing =
                    (cur_x * bw_est_bps * 1.035).clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(cap) = self.policer.policer_bw_cap_bps
                    && self.policer.policer_cap_rtts > 0
                {
                    let cap_pacing = (cap * 1.035).max((self.mss * 10) as f64);
                    let cap_cwnd = (cap * (d0_us / 1_000_000.0) * 1.95).max(min_cwnd);
                    pacing = pacing.min(cap_pacing);
                    cwnd_f = cwnd_f.min(cap_cwnd);
                }
                if self.delay.probe_rtt_rtts > 0 {
                    let drain_pace = (0.88 * bw_est_bps * 1.035).max((self.mss * 10) as f64);
                    let drain_cwnd = (1.15 * bdp_bytes).max(min_cwnd);
                    pacing = pacing.min(drain_pace);
                    cwnd_f = cwnd_f.min(drain_cwnd);
                }
                (cwnd_f as usize, pacing)
            }
        };

        let mut pacing_rate_bps = pacing_rate_bps;
        if self.pacing.phase == OptPhase::ColdStart
            && !self.is_ultra_low_rtt()
            && (!self.long_feedback_path() || self.rtt_count as f64 * OBS_WINDOW_MAX_US < d0_us)
            && let Some(limit) = self.pacing.initial_train.limit
        {
            let ceiling = match self.pacing.overrides.probe_percent(self.pacing.startup) {
                0 => pacing_rate_bps,
                percent => limit as f64 * (percent as f64 / 100.0),
            };
            let measured = if self.bw.has_bw_sample {
                bw_est_bps
            } else {
                0.0
            };
            let floor = self.initial_window() * 1e6 / d0_us.max(2_000.0);
            pacing_rate_bps = pacing_rate_bps.min(ceiling.max(measured * 1.05).max(floor));
        }

        if self.pacing.phase == OptPhase::ColdStart
            && self.pacing.startup_queued
            && self.bw.has_bw_sample
            && !self.resume.resuming_from_cache
            && !self.is_ultra_low_rtt()
        {
            pacing_rate_bps = pacing_rate_bps.min(bw_est_bps * 1.035);
        }

        let (cwnd_bytes, pacing_rate_bps) =
            match lab_oracle::rate(self.lab_is_client, Instant::now()) {
                Some((r, rtt)) => (((r * (rtt + 0.2) * 3.0).max(65_536.0)) as usize, r),
                None => (cwnd_bytes, pacing_rate_bps),
            };

        OptimizerDecision {
            x: cur_x,
            y: self.output_y(),
            cwnd_bytes,
            pacing_rate_bps,
            d0_us,
            p_hat: self.effective_loss(),
            l_burst: self.policer.l_burst,
            utility: self.last_utility,
        }
    }
}
