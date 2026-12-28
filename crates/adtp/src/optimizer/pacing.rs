//! Pacing, congestion guardrail, drain, and bandwidth-probing state machine (`PacingStateMachine`).
//!
//! Separates the three fast-timescale control phases cleanly:
//! 1. `ColdStart`: exponential opening with random-loss awareness and queue/plateau exit.
//! 2. `Steady Guardrail / Drain`: single authoritative queue-drain state machine (`draining_queue`).
//! 3. `Steady ProbeBW`: ACK-delayed exponential bandwidth probing on unqueued paths.

use crate::cc::InitialTrain;
use crate::config::{Startup, StartupOverrides};

use super::bandwidth::BwSampleReport;
use super::delay::DelaySnapshot;
use super::model::{MAX_CWND_BYTES, UtilityObservation, analytic_redundancy};
use super::policer::PolicerReport;
use super::{OBS_WINDOW_MAX_US, OptPhase, UtilityOptimizer};

#[derive(Clone, Debug)]
pub(super) struct PacingStateMachine {
    pub(super) phase: OptPhase,
    pub(super) x: f64,
    pub(super) startup: Startup,
    pub(super) overrides: StartupOverrides,
    pub(super) initial_train: InitialTrain,
    pub(super) startup_queued: bool,
    pub(super) startup_cwnd_bytes: f64,
    pub(super) startup_growth_gain: f64,
    pub(super) cold_start_plateau: u8,
    pub(super) cold_start_q_rtts: u8,
    pub(super) sustained_q_rtts: u8,
    pub(super) draining_queue: bool,
    pub(super) probe_bw_cooldown: u8,
    pub(super) probing_bw: bool,
    pub(super) probe_pending: u8,
    pub(super) probe_streak: u8,
    pub(super) probe_fail_streak: u8,
    pub(super) probe_aggressiveness: f64,
    pub(super) steady_grow_rtts: u8,
}

impl PacingStateMachine {
    pub(super) fn new() -> Self {
        Self {
            phase: OptPhase::ColdStart,
            x: 1.0,
            startup: Startup::Normal,
            overrides: StartupOverrides::default(),
            initial_train: InitialTrain::default(),
            startup_queued: false,
            startup_cwnd_bytes: 0.0,
            startup_growth_gain: Startup::Normal.growth_quarters() as f64 / 4.0,
            cold_start_plateau: 0,
            cold_start_q_rtts: 0,
            sustained_q_rtts: 0,
            draining_queue: false,
            probe_bw_cooldown: 3,
            probing_bw: false,
            probe_pending: 0,
            probe_streak: 0,
            probe_fail_streak: 0,
            probe_aggressiveness: 1.10,
            steady_grow_rtts: 0,
        }
    }

    /// Single authoritative nominal cruise multiplier `x` in Steady state.
    #[inline]
    pub(super) fn nominal_cruise_x(&self, dial: i8, has_wmax: bool, p_base: f64) -> f64 {
        if dial < 0 {
            0.98
        } else if has_wmax {
            1.00
        } else {
            let base = if p_base >= 0.005 { 1.01 } else { 1.005 };
            base + 0.03 * (f64::from(dial) / 100.0)
        }
    }

    pub(super) fn update_cold_start_queue_counter(
        &mut self,
        delay: &DelaySnapshot,
        d0_us: f64,
    ) -> bool {
        let hard_q_thresh_us = (15_000.0_f64).max(0.20 * d0_us);
        let severe_q_thresh_us = (30_000.0_f64).max(0.50 * d0_us);
        if self.phase == OptPhase::ColdStart
            && !delay.is_ultra_low_rtt
            && delay.standing_excess_us > hard_q_thresh_us
        {
            self.cold_start_q_rtts = self.cold_start_q_rtts.saturating_add(1);
        } else {
            self.cold_start_q_rtts = 0;
        }
        self.phase == OptPhase::ColdStart
            && !delay.is_ultra_low_rtt
            && (self.cold_start_q_rtts >= 2
                || (self.cold_start_q_rtts >= 1 && delay.standing_excess_us > severe_q_thresh_us))
    }

    pub(super) fn on_policer_cliff(&mut self, dial: i8) {
        self.phase = OptPhase::Steady;
        self.steady_grow_rtts = 0;
        self.x = if dial >= 0 { 1.00 } else { 0.96 };
        self.probing_bw = false;
        self.probe_pending = 0;
        self.probe_streak = 0;
        self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
        self.probe_aggressiveness = (self.probe_aggressiveness * 0.72).max(0.45);
        self.probe_bw_cooldown = (3u16 << self.probe_fail_streak.min(3)).min(24) as u8;
    }
}

impl UtilityOptimizer {
    pub(super) fn cap_queued_cold_start_cwnd(&mut self, delay: &DelaySnapshot) {
        if self.bw.has_bw_sample
            && self.pacing.phase == OptPhase::ColdStart
            && !delay.is_ultra_low_rtt
            && (self.pacing.startup_queued
                || self.pacing.cold_start_plateau > 0
                || delay.standing_excess_us > (10_000.0_f64).max(0.10 * self.delay.d0_us))
        {
            let bdp_bytes = self.bw.bw_est_bps * (self.delay.d0_us / 1_000_000.0);
            let cwnd_cap = (bdp_bytes * 3.5).clamp(self.initial_window() * 4.0, MAX_CWND_BYTES);
            self.pacing.startup_cwnd_bytes = self.pacing.startup_cwnd_bytes.min(cwnd_cap);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn step_cold_start(
        &mut self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        bwr: &BwSampleReport,
        pr: &PolicerReport,
        v2: bool,
        raw_app_lim: bool,
        fc_lim: bool,
        non_limited_window: bool,
        sustained_real_queue_exit: bool,
    ) {
        if v2
            && self.policer.clean_rtts >= 2
            && delay.unqueued
            && !self.pacing.startup_queued
            && !delay.is_high_jitter
            && self.policer.w_max_ratio.is_none()
            && self.pacing.overrides.probe_limit_percent.is_none()
            && self.pacing.startup != Startup::Conservative
        {
            self.pacing.initial_train.limit = None;
        }
        let rate_grew = bwr.rate_sample > self.bw.last_goodput_bps * 1.08;
        if non_limited_window && !rate_grew && self.rtt_count >= 3 {
            self.pacing.cold_start_plateau = self.pacing.cold_start_plateau.saturating_add(1);
        } else if non_limited_window && rate_grew {
            self.pacing.cold_start_plateau = 0;
        }
        if non_limited_window {
            self.bw.last_goodput_bps = self.bw.last_goodput_bps.max(bwr.rate_sample);
        }
        self.policer.startup_sampled_pkts = self
            .policer
            .startup_sampled_pkts
            .saturating_add(pr.total_pkts);
        self.policer.startup_lost_pkts =
            self.policer.startup_lost_pkts.saturating_add(obs.phys_lost);
        if pr.total_pkts >= 18 {
            let min = self.policer.startup_min_loss.unwrap_or(1.0);
            self.policer.startup_min_loss = Some(min.min(pr.instant_loss));
        }

        let ge_burst_unqueued = obs.burst_len >= 3.0
            && delay.instant_q_us < 4_500.0
            && delay.eff_q_us < 4_000.0
            && self.policer.startup_sampled_pkts > 0;
        let base_min_loss = if ge_burst_unqueued {
            let avg_startup_loss =
                self.policer.startup_lost_pkts as f64 / self.policer.startup_sampled_pkts as f64;
            self.policer
                .startup_min_loss
                .unwrap_or(avg_startup_loss)
                .max(avg_startup_loss * 0.75)
        } else {
            self.policer.startup_min_loss.unwrap_or(0.05)
        };
        let loss_ceiling = if base_min_loss >= 0.08 {
            (1.85 * base_min_loss + 0.12).min(0.50)
        } else {
            (1.5 * base_min_loss + 0.05).max(0.12)
        };
        let burst_hold_random = self.policer.startup_loss_random
            && obs.burst_len >= 3.0
            && self.pacing.cold_start_plateau <= 1;
        let app_lim_random_loss =
            raw_app_lim && pr.instant_loss > 0.0 && self.policer.p_base >= 0.015;
        self.policer.startup_loss_random = (rate_grew || burst_hold_random || app_lim_random_loss)
            && delay.eff_q_us < 4_000.0
            && delay.instant_q_us < 6_000.0
            && pr.instant_loss < loss_ceiling;

        let p_eff = self.effective_loss();
        self.y = analytic_redundancy(p_eff, self.policer.l_burst, self.window_k, self.dial);
        self.refresh_plan();

        let q_exit_us = (4_000.0_f64).max(0.10 * self.delay.d0_us);
        let queue_exit = !delay.is_ultra_low_rtt
            && !delay.is_high_jitter
            && (delay.standing_q_us > q_exit_us
                || (delay.instant_q_us > q_exit_us
                    && pr.instant_loss > 0.05
                    && self.policer.startup_min_loss.is_some_and(|m| m < 0.01)));
        let plateau_limit = if p_eff >= 0.015 && delay.eff_q_us < 8_000.0 {
            4
        } else {
            3
        };
        let plateau_limit = if v2 {
            plateau_limit.max((self.delay.d0_us / OBS_WINDOW_MAX_US).ceil() as u8)
        } else {
            plateau_limit
        };
        let preset_gain = self.pacing.overrides.growth_percent(self.pacing.startup) as f64 / 100.0;
        if rate_grew && delay.eff_q_us < 4_000.0 && pr.instant_loss < 0.02 {
            self.pacing.startup_growth_gain =
                (self.pacing.startup_growth_gain + 0.08).min(preset_gain);
            self.pacing.probe_aggressiveness = (self.pacing.probe_aggressiveness * 1.06).min(1.40);
        } else if pr.instant_loss >= 0.03
            && !self.policer.startup_loss_random
            && !(self.rtt_count <= 1 && delay.eff_q_us < 4_000.0)
        {
            self.pacing.startup_growth_gain =
                (self.pacing.startup_growth_gain * 0.75).max(0.85_f64.min(preset_gain));
        }
        let loss_exit = pr.cold_start_ceiling_hit
            || (!delay.is_ultra_low_rtt
                && self.rtt_count >= 3
                && pr.total_pkts >= 64
                && bwr.prev_bw >= 1_200_000.0
                && !rate_grew
                && pr.instant_loss > loss_ceiling.max(0.15));

        let resume_plateau = self.resume.resume_pacing_limit.is_some()
            && (pr.instant_loss > 0.0
                || !delay.unqueued
                || (self.rtt_count >= 3 && !bwr.rate_growing));
        let default_rounds = if self.pacing.startup == Startup::Conservative {
            18
        } else {
            10
        };
        let default_rounds = if self.long_feedback_path() {
            default_rounds.max(
                (4.0 * self.delay.d0_us / OBS_WINDOW_MAX_US)
                    .ceil()
                    .min(32.0) as u16,
            )
        } else {
            default_rounds
        };
        let default_rounds = if delay.eff_q_us < 4_000.0 {
            default_rounds * 2
        } else {
            default_rounds
        };
        let max_rounds = self
            .pacing
            .overrides
            .fec_max_rounds
            .unwrap_or(default_rounds);
        let regular_exit = non_limited_window
            && (resume_plateau
                || queue_exit
                || loss_exit
                || self.pacing.cold_start_plateau >= plateau_limit
                || self.rtt_count >= u64::from(max_rounds));
        if sustained_real_queue_exit || regular_exit {
            if loss_exit && bwr.rate_sample > 1000.0 {
                self.bw
                    .clamp_window(bwr.rate_sample.max(bwr.prev_bw * 0.94));
            }
            self.pacing.phase = OptPhase::Steady;
            self.pacing.cold_start_q_rtts = 0;
            let still_rising_unqueued = !queue_exit
                && !sustained_real_queue_exit
                && !loss_exit
                && delay.unqueued
                && rate_grew;
            let drain_on_exit = (queue_exit || sustained_real_queue_exit)
                && delay.standing_excess_us > (20_000.0_f64).max(0.25 * self.delay.d0_us);
            let clean_link = p_eff < 0.001 && delay.eff_q_us < 4_000.0;
            self.pacing.x = if self.dial < 0 {
                0.98
            } else if drain_on_exit {
                0.88
            } else if still_rising_unqueued {
                1.60
            } else if clean_link {
                1.005 + 0.03 * (f64::from(self.dial) / 100.0)
            } else if self.dial > 0 {
                1.02 + 0.06 * (f64::from(self.dial) / 100.0)
            } else if p_eff >= 0.005 {
                1.01
            } else {
                1.005
            };
            self.pacing.draining_queue = drain_on_exit;
            self.pacing.probe_aggressiveness = self.pacing.probe_aggressiveness.min(1.15);
            self.pacing.steady_grow_rtts = if still_rising_unqueued { 2 } else { 0 };
            self.pacing.probing_bw = still_rising_unqueued;
            self.pacing.probe_bw_cooldown = if still_rising_unqueued { 0 } else { 3 };
            self.spsa.cooldown = 4;
            self.pacing.sustained_q_rtts = 0;
        } else if raw_app_lim || fc_lim || self.delay.latest_srtt_us >= self.delay.d0_us * 2.0 {
            if self.delay.latest_srtt_us >= self.delay.d0_us * 2.0 || fc_lim {
                self.pacing.x = self.pacing.x.min(1.0);
            }
        } else if self.policer.startup_loss_random {
            let gain = 1.0 + self.pacing.startup_growth_gain;
            self.pacing.x = (self.pacing.x * gain).min(gain).max(1.0);
        } else if pr.instant_loss >= 0.03 || self.policer.p_base >= 0.02 {
            let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
            let wire_push = 2.15 + 0.50 * dial_pos;
            let wire_y = self.output_y();
            let x_loss_cap = (wire_push / (1.0 + wire_y)).clamp(1.35, 2.45);
            let x_step = 1.35 + 0.35 * dial_pos;
            self.pacing.x = (self.pacing.x * x_step).min(x_loss_cap);
            let bdp_bytes = self.bw.bw_est_bps * (self.delay.d0_us / 1_000_000.0);
            let cwnd_cap = (self.pacing.x * bdp_bytes * (1.55 + 0.45 * dial_pos))
                .max(self.initial_window() * 2.0);
            self.pacing.startup_cwnd_bytes = self.pacing.startup_cwnd_bytes.min(cwnd_cap);
        } else {
            let gain = 1.0 + self.pacing.startup_growth_gain;
            self.pacing.x = (self.pacing.x * gain).min(gain);
        }
    }

    /// Returns `(guardrail_triggered, exo_absorbed_early_return)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn step_steady_guardrail(
        &mut self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        bwr: &BwSampleReport,
        pr: &PolicerReport,
        v2: bool,
        cur_x: f64,
    ) -> (bool, bool) {
        let dial_u = f64::from(self.dial) / 100.0;
        let q_frac = if dial_u <= 0.0 {
            0.25 + 0.10 * dial_u
        } else {
            0.25 + 0.25 * dial_u
        };
        let q_thresh_us = if dial_u < 0.0 {
            (7_500.0_f64).max(q_frac * self.delay.d0_us)
        } else {
            (10_000.0_f64).max(q_frac * self.delay.d0_us)
        };
        let q_thresh_us = if self.long_feedback_path() {
            q_thresh_us.min(q_frac * OBS_WINDOW_MAX_US)
        } else {
            q_thresh_us
        };

        let instant_net_q_us =
            (obs.rtt_us - self.delay.d0_us - delay.exo_us - delay.adaptive_deadband_us).max(0.0);
        let live_queue_drained = self.pacing.draining_queue
            && !delay.is_ultra_low_rtt
            && instant_net_q_us <= q_thresh_us * 0.45;
        let queue_inflated = if delay.is_ultra_low_rtt {
            delay.eff_q_us > 15_000.0 && !bwr.rate_growing
        } else if live_queue_drained && pr.instant_loss <= 0.15 {
            false
        } else {
            delay.standing_q_us > q_thresh_us && !bwr.rate_growing
        };

        if queue_inflated {
            self.pacing.sustained_q_rtts = self.pacing.sustained_q_rtts.saturating_add(1);
        } else {
            self.pacing.sustained_q_rtts = 0;
        }

        let sudden_severe_queue = !delay.is_ultra_low_rtt
            && !delay.is_high_jitter
            && !live_queue_drained
            && delay.standing_q_us > q_thresh_us * 2.0
            && !bwr.rate_growing;
        let congestive_loss_surge =
            !delay.is_ultra_low_rtt && pr.instant_loss > 0.15 && delay.eff_q_us > q_thresh_us;
        let delay_backoff = if delay.is_high_jitter && self.dial >= 0 {
            false
        } else if delay.is_high_jitter {
            self.pacing.sustained_q_rtts >= 2
        } else {
            self.pacing.sustained_q_rtts >= 1
        };
        let guardrail_triggered = delay_backoff || sudden_severe_queue || congestive_loss_surge;

        if self.delay.step_drain_controllability_test(
            v2,
            delay_backoff,
            congestive_loss_surge,
            guardrail_triggered,
            cur_x,
            bwr.prev_bw,
            bwr.raw_rate_sample,
            delay.standing_rtt_us,
            delay.raw_excess_us,
        ) {
            self.pacing.sustained_q_rtts = 0;
            self.pacing.x = self.pacing.x.max(1.0);
            self.pacing.probe_bw_cooldown = 0;
            return (false, true);
        }

        if guardrail_triggered {
            let baseline_loss = self
                .policer
                .startup_min_loss
                .is_some_and(|loss| loss >= 0.015)
                && self.policer.w_max_ratio.is_none()
                && bwr.p_comp >= 0.15
                && pr.instant_loss <= bwr.p_comp + 0.05;
            if v2 && (!congestive_loss_surge || baseline_loss) {
                let target_x = if delay.standing_q_us > q_thresh_us * 1.8 {
                    0.85
                } else {
                    0.92
                };
                self.pacing.x = self.pacing.x.min(target_x).max(0.80);
            } else {
                let backoff = if delay.standing_q_us > q_thresh_us * 1.8 {
                    0.80
                } else {
                    0.90
                };
                self.pacing.x = (self.pacing.x * backoff).clamp(0.65, 2.00);
            }
            self.pacing.draining_queue = true;
            self.spsa.reset(4);
        } else if self.pacing.draining_queue
            && (delay.unqueued || delay.standing_q_us <= q_thresh_us * 0.55 || live_queue_drained)
        {
            self.pacing.draining_queue = false;
            if self.dial >= 0 && self.policer.policer_cooldown == 0 {
                let cruise_x = if self.policer.w_max_ratio.is_some() {
                    0.99
                } else {
                    self.pacing
                        .nominal_cruise_x(self.dial, false, self.policer.p_base)
                };
                self.pacing.x = self.pacing.x.max(cruise_x);
            }
        }

        (guardrail_triggered, false)
    }

    pub(super) fn abort_probe_on_guardrail(&mut self) {
        self.pacing.steady_grow_rtts = 0;
        self.pacing.probing_bw = false;
        self.pacing.probe_pending = 0;
        self.pacing.probe_streak = 0;
        self.pacing.probe_fail_streak = self.pacing.probe_fail_streak.saturating_add(1).min(5);
        self.pacing.probe_aggressiveness = (self.pacing.probe_aggressiveness * 0.78).max(0.45);
        self.pacing.probe_bw_cooldown =
            if self.policer.p_base >= 0.015 || self.bw.bw_est_bps < 1_200_000.0 {
                5
            } else {
                (3u16 << self.pacing.probe_fail_streak.min(3)).min(24) as u8
            };
    }

    /// Returns `true` if `ProbeBW` took an exclusive control step (skipping the SPSA slow loop).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn step_steady_probe_bw(
        &mut self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        bwr: &BwSampleReport,
        pr: &PolicerReport,
        v2: bool,
        raw_app_lim: bool,
    ) -> bool {
        let steady_loss_ok = obs.phys_lost == 0
            || (bwr.base_p >= 0.015 && pr.instant_loss <= bwr.base_p * 1.85 + 0.05);
        if !raw_app_lim
            && delay.unqueued
            && !delay.is_high_jitter
            && self.policer.w_max_ratio.is_none()
            && steady_loss_ok
            && bwr.prev_bw > 1_000.0
        {
            if bwr.rate_sample > bwr.prev_bw * 1.03 {
                self.pacing.steady_grow_rtts =
                    self.pacing.steady_grow_rtts.saturating_add(1).min(8);
            } else if !self.pacing.probing_bw
                && self.pacing.probe_pending == 0
                && self.policer.prev_rtt_x <= 1.05
            {
                self.pacing.steady_grow_rtts = 0;
            }
        } else if !delay.unqueued || !steady_loss_ok {
            self.pacing.steady_grow_rtts = 0;
        }

        let near_policer_cap = self.policer.policer_bw_cap_bps.is_some()
            && self.policer.policer_cap_rtts > 0
            && self.bw.bw_est_bps >= self.bw.g_max_bps * 0.70;
        if !delay.is_ultra_low_rtt
            && self.policer.policer_cooldown == 0
            && delay.unqueued
            && !near_policer_cap
            && self.dial >= 0
            && (!self.delay.has_min_rtt || self.delay.latest_srtt_us < self.delay.d0_us * 2.0)
        {
            let depressed_bw = self.bw.bw_est_bps < self.bw.g_max_bps * 0.70;
            let rising_unqueued =
                self.pacing.steady_grow_rtts >= 2 && self.policer.w_max_ratio.is_none();
            if (depressed_bw || rising_unqueued) && !self.spsa.is_idle() {
                self.spsa.reset(4);
            }
            if rising_unqueued {
                self.pacing.probe_bw_cooldown = 0;
            }
            if self.pacing.probing_bw || self.pacing.probe_pending > 0 {
                let growth_bar = if self.policer.p_base >= 0.04 {
                    1.06
                } else {
                    1.08
                };
                let probe_loss_ok = obs.phys_lost == 0
                    || (self.policer.p_base >= 0.015
                        && pr.instant_loss <= self.policer.p_base * 1.8 + 0.05);
                let exp_prev_raw = if bwr.prev_smoothed_raw > 1000.0 {
                    bwr.prev_smoothed_raw
                        .min(bwr.prev_bw * (1.0 - bwr.p_comp.min(0.45)))
                } else {
                    bwr.prev_bw * (1.0 - bwr.p_comp.min(0.45))
                };
                let raw_probe_grew =
                    obs.phys_lost == 0 || bwr.raw_rate_sample > exp_prev_raw * 1.045;
                if bwr.rate_sample > bwr.prev_bw * growth_bar && raw_probe_grew && probe_loss_ok {
                    self.pacing.probe_streak = self.pacing.probe_streak.saturating_add(1).min(5);
                    self.pacing.probe_fail_streak = 0;
                    self.pacing.probe_aggressiveness =
                        (self.pacing.probe_aggressiveness * 1.35).min(2.50);
                    self.bw.push_sample(bwr.rate_sample);
                    self.bw.g_max_bps = self.bw.g_max_bps.max(self.bw.bw_est_bps);
                    let exp_step = 0.20
                        * self.pacing.probe_aggressiveness
                        * 2.0_f64.powi(i32::from(self.pacing.probe_streak.min(3)));
                    let x_hi = if self.policer.p_base >= 0.02 {
                        1.95
                    } else {
                        2.10
                    };
                    let mult_floor = if rising_unqueued {
                        (1.40 + 0.18 * f64::from(self.pacing.steady_grow_rtts.min(3))).min(x_hi)
                    } else {
                        1.18
                    };
                    self.pacing.x = (1.0 + exp_step).clamp(mult_floor, x_hi);
                    self.pacing.probing_bw = true;
                    self.pacing.probe_pending = 0;
                    return true;
                }
                let nominal = self.pacing.nominal_cruise_x(
                    self.dial,
                    self.policer.w_max_ratio.is_some(),
                    self.policer.p_base,
                );
                if v2 && (self.pacing.probing_bw || self.pacing.probe_pending > 1) {
                    self.pacing.probe_pending = if self.pacing.probing_bw {
                        (self.delay.d0_us / OBS_WINDOW_MAX_US)
                            .ceil()
                            .clamp(1.0, 16.0) as u8
                    } else {
                        self.pacing.probe_pending - 1
                    };
                    self.pacing.probing_bw = false;
                    self.pacing.x = self.pacing.x.min(nominal);
                    return true;
                }
                self.pacing.probe_pending = 0;
                self.pacing.probing_bw = false;
                self.pacing.probe_streak = 0;
                self.pacing.steady_grow_rtts = 0;
                self.pacing.probe_fail_streak =
                    self.pacing.probe_fail_streak.saturating_add(1).min(5);
                self.pacing.probe_aggressiveness =
                    (self.pacing.probe_aggressiveness * 0.78).max(0.45);
                self.pacing.probe_bw_cooldown = if depressed_bw {
                    0
                } else if self.policer.p_base >= 0.015 || self.bw.bw_est_bps < 1_200_000.0 {
                    4
                } else {
                    (3u16 << self.pacing.probe_fail_streak.min(3)).min(20) as u8
                };
                self.pacing.x = self.pacing.x.min(nominal);
            } else if self.spsa.is_idle() {
                if self.policer.clean_rtts >= 6 {
                    self.pacing.probe_aggressiveness =
                        0.92 * self.pacing.probe_aggressiveness + 0.08 * 1.15;
                }
                if self.pacing.probe_bw_cooldown > 0 {
                    self.pacing.probe_bw_cooldown -= 1;
                } else {
                    self.pacing.probing_bw = true;
                    if depressed_bw {
                        let lifted = (self.bw.bw_est_bps * 1.65).min(self.bw.g_max_bps);
                        self.bw.push_sample(lifted);
                        self.pacing.x =
                            (1.0 + 0.35 * self.pacing.probe_aggressiveness).clamp(1.25, 2.40);
                    } else if rising_unqueued {
                        self.pacing.x = (1.35
                            + 0.18 * f64::from(self.pacing.steady_grow_rtts.min(4)))
                        .clamp(1.55, 1.95);
                    } else if self.policer.w_max_ratio.is_some() {
                        let base_step = 0.04;
                        self.pacing.x = (1.0
                            + base_step * self.pacing.probe_aggressiveness.min(1.10))
                        .clamp(1.03, 1.07);
                    } else if self.policer.p_base >= 0.02 {
                        self.pacing.x = (1.0 + 0.24 * self.pacing.probe_aggressiveness.min(1.25))
                            .clamp(1.22, 1.35);
                    } else {
                        let base_step = if self.dial > 0 { 0.18 } else { 0.15 };
                        self.pacing.x = (1.0
                            + base_step * self.pacing.probe_aggressiveness.min(1.20))
                        .clamp(1.15, 1.30);
                    }
                    return true;
                }
            }
        } else if self.pacing.probing_bw || self.pacing.probe_pending > 0 {
            let nominal = self.pacing.nominal_cruise_x(
                self.dial.min(0),
                self.policer.w_max_ratio.is_some(),
                self.policer.p_base,
            );
            self.pacing.steady_grow_rtts = 0;
            self.pacing.probing_bw = false;
            self.pacing.probe_pending = 0;
            self.pacing.probe_streak = 0;
            self.pacing.probe_fail_streak = self.pacing.probe_fail_streak.saturating_add(1).min(5);
            self.pacing.probe_aggressiveness = (self.pacing.probe_aggressiveness * 0.78).max(0.45);
            self.pacing.probe_bw_cooldown =
                if self.policer.p_base >= 0.015 || self.bw.bw_est_bps < 1_200_000.0 {
                    4
                } else {
                    (3u16 << self.pacing.probe_fail_streak.min(3)).min(20) as u8
                };
            self.pacing.x = self.pacing.x.min(nominal.max(1.00));
        }
        false
    }
}
