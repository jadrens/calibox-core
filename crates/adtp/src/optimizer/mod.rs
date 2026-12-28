//! 2D Joint Utility Optimizer (`UtilityOptimizer`) for ADTP default FEC Mode (`cid & 1 == 0`).
//!
//! Coordinates orthogonal sub-machines:
//! - [`delay::DelayEstimator`]: base propagation `D0`, jitter spread, route shifts, controllability drain.
//! - [`bandwidth::BandwidthEstimator`]: 12-RTT max-filter and continuous random-loss compensation.
//! - [`policer::LossPolicerModel`]: physical loss EWMA and shallow policer / token-bucket cliff classifier.
//! - [`pacing::PacingStateMachine`]: `ColdStart`, `Steady` congestion guardrail/drain, and `ProbeBW`.
//! - [`recovery::TrafficController`]: traffic class, ARQ-only rent-or-buy switch, and `RecoveryPlan`.
//! - [`spsa::SpsaTuner`]: 2D `(x, y)` model solver, Residual MLP micro-compensation, and SPSA tuning.
//! - [`startup::ResumeController`]: `PathProfileCache` warm-start and Careful-Resume validation.

mod bandwidth;
mod cache;
mod delay;
#[doc(hidden)]
pub mod lab_oracle;
mod model;
mod pacing;
mod policer;
mod recovery;
mod spsa;
mod startup;
#[cfg(test)]
mod tests;

use std::time::Duration;

use crate::config::RecoveryPolicy;

pub use cache::{
    DEFAULT_PATH_CACHE_CAPACITY, DEFAULT_PATH_CACHE_TTL_SECS, PathProfile, PathProfileCache,
};
pub use model::{
    OptimizerDecision, UtilityObservation, UtilityWeights, analytic_redundancy, delay_deadband_us,
    evaluate_utility, fec_block_fail_prob, simulate_delivery_delay_us, tail_deadband_us,
    target_failure_prob,
};
pub(crate) use recovery::MAX_DATAGRAM_REPAIRS;

use bandwidth::BandwidthEstimator;
use delay::DelayEstimator;
use pacing::PacingStateMachine;
use policer::LossPolicerModel;
use recovery::TrafficController;
use spsa::SpsaTuner;
use startup::ResumeController;

pub(crate) const OBS_WINDOW_MAX_US: f64 = 120_000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OptPhase {
    ColdStart,
    Steady,
}

/// 2D Joint Utility Optimizer driving ADTP FEC Mode (`cid & 1 == 0`).
#[derive(Clone, Debug)]
pub struct UtilityOptimizer {
    #[doc(hidden)]
    pub lab_is_client: bool,
    pub(crate) ack_delay: Duration,
    pub(crate) resumed_full_rate: bool,
    pub(super) dial: i8,
    pub(super) mss: usize,
    pub(super) window_k: u8,
    pub(super) y: f64,
    pub(super) rtt_count: u64,
    pub(super) last_utility: f64,

    pub(super) delay: DelayEstimator,
    pub(super) bw: BandwidthEstimator,
    pub(super) policer: LossPolicerModel,
    pub(super) pacing: PacingStateMachine,
    pub(super) traffic: TrafficController,
    pub(super) spsa: SpsaTuner,
    pub(super) resume: ResumeController,
}

impl UtilityOptimizer {
    pub fn new(dial: i8, mss: usize, window_k: u8) -> Self {
        Self {
            lab_is_client: false,
            ack_delay: Duration::ZERO,
            resumed_full_rate: false,
            dial: dial.clamp(-100, 100),
            mss: mss.max(512),
            window_k: window_k.clamp(4, 64),
            y: 0.0,
            rtt_count: 0,
            last_utility: 0.0,
            delay: DelayEstimator::new(),
            bw: BandwidthEstimator::new(),
            policer: LossPolicerModel::new(),
            pacing: PacingStateMachine::new(),
            traffic: TrafficController::new(),
            spsa: SpsaTuner::new(),
            resume: ResumeController::default(),
        }
    }

    pub fn set_dial(&mut self, dial: i8) {
        let clamped = dial.clamp(-100, 100);
        if self.dial != clamped {
            self.dial = clamped;
            let p_eff = self.effective_loss();
            self.y = analytic_redundancy(p_eff, self.policer.l_burst, self.window_k, self.dial);
            self.spsa.reset_with_grads(2);
        }
    }

    #[inline]
    pub fn dial(&self) -> i8 {
        self.dial
    }

    #[inline]
    pub fn x(&self) -> f64 {
        self.pacing.x
    }

    #[inline]
    pub fn y(&self) -> f64 {
        self.y
    }

    #[inline]
    pub fn d0_us(&self) -> f64 {
        self.delay.d0_us
    }

    #[inline]
    pub fn is_ultra_low_rtt(&self) -> bool {
        self.delay.is_ultra_low_rtt(self.rtt_count)
    }

    #[inline]
    pub(super) fn long_feedback_path(&self) -> bool {
        !self.is_legacy() && self.delay.d0_us > 3.0 * OBS_WINDOW_MAX_US
    }

    #[inline]
    pub fn is_high_jitter(&self) -> bool {
        self.delay.last_high_jitter
    }

    #[inline]
    pub fn probe_aggressiveness(&self) -> f64 {
        self.pacing.probe_aggressiveness
    }

    #[inline]
    pub fn rtt_count(&self) -> u64 {
        self.rtt_count
    }

    #[inline]
    pub fn is_resuming_from_cache(&self) -> bool {
        self.resume.resuming_from_cache
    }

    #[inline]
    pub(crate) fn bw_est_bps(&self) -> f64 {
        self.bw.bw_est_bps
    }

    #[inline]
    pub(crate) fn p_fast_loss(&self) -> f64 {
        self.policer.p_fast
    }

    #[inline]
    pub(crate) fn p_base_loss(&self) -> f64 {
        self.policer.p_base
    }

    #[inline]
    pub(crate) fn has_policer_cap(&self) -> bool {
        self.policer.policer_bw_cap_bps.is_some()
    }

    #[inline]
    pub(crate) fn has_wmax_cap(&self) -> bool {
        self.policer.w_max_ratio.is_some()
    }

    #[inline]
    pub(crate) fn has_train_cap(&self) -> bool {
        self.pacing.initial_train.limit.is_some()
    }

    #[inline]
    pub(crate) fn has_bw_sample(&self) -> bool {
        self.bw.has_bw_sample
    }

    #[inline]
    pub(crate) fn in_cold_start(&self) -> bool {
        self.pacing.phase == OptPhase::ColdStart
    }

    #[inline]
    pub(crate) fn initial_startup_window(&self) -> u64 {
        self.pacing.overrides.initial_cwnd(self.pacing.startup)
    }

    pub(crate) fn trace_state(&self) -> &'static str {
        if self.resume.resuming_from_cache {
            "FEC:Resume"
        } else {
            match self.pacing.phase {
                OptPhase::ColdStart => {
                    if self.pacing.initial_train.limit.is_some() {
                        "FEC:ColdStart_TrainCap"
                    } else if self.pacing.startup_queued {
                        "FEC:ColdStart_Queued"
                    } else {
                        "FEC:ColdStart"
                    }
                }
                OptPhase::Steady => {
                    if self.delay.probe_rtt_rtts > 0 {
                        "FEC:ProbeRTT"
                    } else if self.delay.drain_rtts > 0 || self.pacing.draining_queue {
                        "FEC:Drain"
                    } else if self.pacing.probing_bw {
                        "FEC:ProbeBW"
                    } else if self.policer.policer_bw_cap_bps.is_some()
                        && self.policer.w_max_ratio.is_some()
                    {
                        "FEC:Steady_PolicerWmax"
                    } else if self.policer.policer_bw_cap_bps.is_some() {
                        "FEC:Steady_PolicerCap"
                    } else if self.policer.w_max_ratio.is_some() {
                        "FEC:Steady_WmaxCap"
                    } else {
                        "FEC:Steady"
                    }
                }
            }
        }
    }

    #[inline]
    pub fn set_window_k(&mut self, k: u8) {
        self.window_k = k.clamp(4, 64);
    }

    pub fn observe_min_rtt(&mut self, min_rtt_us: f64) {
        let in_cold_start = self.pacing.phase == OptPhase::ColdStart;
        self.delay
            .observe_min_rtt(min_rtt_us, in_cold_start, self.rtt_count);
    }

    pub fn observe_srtt(&mut self, srtt_us: f64) {
        self.delay.observe_srtt(srtt_us);
    }

    #[inline]
    pub fn on_spurious_losses(&mut self, count: u64) {
        if self.policer.on_spurious_losses(count) {
            self.y = 0.0;
        }
    }

    #[inline]
    pub fn effective_loss(&self) -> f64 {
        self.policer.effective_loss()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn push_bw_sample(&mut self, bw: f64) {
        self.bw.push_sample(bw);
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn record_rtt_sample(&mut self, rtt_us: f64) {
        if self.delay.record_rtt_sample(rtt_us, self.rtt_count) {
            self.pacing.sustained_q_rtts = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn queued_startup_window(&self, delivered: u64) -> bool {
        !self.is_legacy()
            && self.pacing.phase == OptPhase::ColdStart
            && !self.bw.has_bw_sample
            && self.pacing.startup_queued
            && delivered >= self.pacing.overrides.initial_cwnd(self.pacing.startup)
    }

    pub fn on_observation(&mut self, obs: UtilityObservation) -> OptimizerDecision {
        self.spsa.last_feats = None;
        self.policer.recent_lost = (self.policer.recent_lost * 0.5).max(obs.phys_lost as f64);
        let _ = self.observe(obs);
        self.refresh_plan();
        self.decision()
    }

    fn observe(&mut self, obs: UtilityObservation) -> OptimizerDecision {
        let v2 = self.traffic.recovery != RecoveryPolicy::Legacy;
        let raw_app_lim = v2 && self.traffic.interval_app_limited;
        let fc_lim = v2 && self.traffic.interval_fc_limited;
        self.traffic.interval_app_limited = false;
        self.traffic.interval_fc_limited = false;
        self.traffic.last_app_limited = raw_app_lim;

        let (delay, route_shifted) = self.delay.update(&obs, self.rtt_count, v2);
        if route_shifted {
            self.pacing.sustained_q_rtts = 0;
        }

        let sustained_real_queue_exit = self
            .pacing
            .update_cold_start_queue_counter(&delay, self.delay.d0_us);
        let non_limited_window = !raw_app_lim && !(fc_lim && delay.unqueued);
        if !v2
            || delay.is_ultra_low_rtt
            || self.pacing.phase != OptPhase::ColdStart
            || non_limited_window
            || self.rtt_count == 0
        {
            self.rtt_count = self.rtt_count.saturating_add(1);
        }

        let cur_x = self.pacing.x;
        let sent_y = self.output_y();
        let bwr = self.bw.update(
            &obs,
            &delay,
            self.delay.d0_us,
            self.delay.exo_filter,
            &self.policer,
            v2,
            self.pacing.phase == OptPhase::ColdStart,
            self.pacing.probing_bw,
            self.pacing.probe_pending,
            cur_x,
            self.resume.resuming_from_cache,
            non_limited_window,
            sustained_real_queue_exit,
            self.rtt_count,
        );
        self.cap_queued_cold_start_cwnd(&delay);

        let pr = self.policer.observe_loss_and_detect_cliff(
            &obs,
            &delay,
            self.delay.d0_us,
            &bwr,
            self.bw.has_bw_sample,
            v2,
            raw_app_lim,
            self.pacing.phase,
            self.rtt_count,
            cur_x,
            self.y,
            sent_y,
            self.pacing.probing_bw,
            self.pacing.probe_pending,
            self.resume.resuming_from_cache,
        );

        let p_cur_fail = fec_block_fail_prob(
            self.effective_loss(),
            self.policer.l_burst,
            self.window_k,
            self.y,
        );
        let q_model_now_us = if delay.is_high_jitter && self.dial >= 0 {
            self.delay.d0_us * (pr.wire_load - 1.0).max(0.0)
        } else {
            delay.eff_q_us
        };
        let (d_avg_sim, d_p95_sim) =
            simulate_delivery_delay_us(self.delay.d0_us, q_model_now_us, p_cur_fail);
        let u_now = evaluate_utility(
            obs.goodput_bps,
            self.bw.g_max_bps.max(obs.goodput_bps),
            self.delay.d0_us,
            d_avg_sim,
            d_p95_sim,
            self.dial,
        );
        self.last_utility = u_now;

        if self.resume.resuming_from_cache {
            self.step_resume_validation(
                obs.rtt_us,
                pr.instant_loss,
                bwr.rate_sample,
                delay.unqueued,
            );
            return self.decision();
        }

        if pr.policer_cliff {
            self.policer
                .apply_cliff(&obs, &mut self.bw, &bwr, &pr, &mut self.y);
            self.pacing.on_policer_cliff(self.dial);
            self.spsa.reset(4);
            return self.decision();
        }

        self.policer
            .tick_timers_and_probe_lift(&mut self.bw, &bwr, &delay, raw_app_lim);

        if self.pacing.phase == OptPhase::ColdStart {
            self.step_cold_start(
                &obs,
                &delay,
                &bwr,
                &pr,
                v2,
                raw_app_lim,
                fc_lim,
                non_limited_window,
                sustained_real_queue_exit,
            );
            return self.decision();
        }

        let (guardrail_triggered, exo_absorbed) =
            self.step_steady_guardrail(&obs, &delay, &bwr, &pr, v2, cur_x);
        if exo_absorbed {
            return self.decision();
        }

        let (p_eff, y_cap, y_analytic) = self.step_steady_fec_y(obs.rank_deficit);
        if guardrail_triggered {
            self.abort_probe_on_guardrail();
            return self.decision();
        }

        if raw_app_lim || fc_lim {
            if fc_lim {
                self.pacing.x = self.pacing.x.min(1.0);
            }
            self.pacing.probing_bw = false;
            self.pacing.probe_pending = 0;
            self.pacing.steady_grow_rtts = 0;
            return self.decision();
        }

        if self.step_steady_probe_bw(&obs, &delay, &bwr, &pr, v2, raw_app_lim) {
            return self.decision();
        }

        self.run_slow_loop(
            &obs,
            delay.is_ultra_low_rtt,
            delay.unqueued,
            p_eff,
            y_cap,
            y_analytic,
            delay.cur_avg,
            delay.cur_p95,
            u_now,
        );
        self.decision()
    }
}
