//! 2D Joint Utility Optimizer (`UtilityOptimizer`) for ADTP default FEC Mode (`cid & 1 == 0`).
//!
//! Replaces BBR in FEC mode by jointly optimizing:
//! - `x`: normalized total in-flight budget (including FEC repair packets) relative to estimated BDP
//! - `y`: FEC redundancy ratio (`repair / data`, in `[0.0, 0.65]`)
//!
//! Controlled by a single continuous user knob `dial: i8 ∈ [-100, 100]` (default `0`):
//! - `dial == 0`: delay knee (maximize goodput `G(x,y)` near minimum delay `D0`)
//! - `dial > 0`: shift toward maximizing goodput `G(x,y)` with congestion safety guardrail
//! - `dial < 0`: exponential target recovery failure rate `δ(s) = 10^(-2 + s/25)` + jitter/tail minimization
//! - **Mandatory zero-loss suppression**: on a sustained 0%-loss clean link (`p_hat ≈ 0`), even at
//!   `dial = -100`, redundancy converges to `0%` and ramps up immediately upon real loss or burst.

mod cache;
#[doc(hidden)]
pub mod lab_oracle;
mod model;
mod recovery;
mod spsa;
mod startup;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::time::Duration;

use crate::cc::InitialTrain;
use crate::clock::Instant;
use crate::config::{RecoveryPolicy, Startup, StartupOverrides};
use crate::recovery_model::{PriceBandit, RecoveryPlan};

pub use cache::{
    DEFAULT_PATH_CACHE_CAPACITY, DEFAULT_PATH_CACHE_TTL_SECS, PathProfile, PathProfileCache,
};
pub use model::{
    OptimizerDecision, UtilityObservation, UtilityWeights, analytic_redundancy, delay_deadband_us,
    evaluate_utility, fec_block_fail_prob, simulate_delivery_delay_us, tail_deadband_us,
    target_failure_prob,
};
pub(crate) use recovery::MAX_DATAGRAM_REPAIRS;

use model::{MAX_CWND_BYTES, ULTRA_LOW_RTT_US, dial_redundancy_cap};
use spsa::SpsaState;
use startup::ResumeTrain;

/// Longest interval the engine accumulates before calling `on_observation`.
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
    pub(super) dial: i8,
    pub(super) mss: usize,
    pub(super) window_k: u8,

    // Control variables
    pub(super) x: f64,
    pub(super) y: f64,

    // Channel & baseline estimators
    pub(super) d0_us: f64,
    pub(super) d_avg_us: f64,
    pub(super) d_p95_us: f64,
    pub(super) rtt_window: VecDeque<f64>,
    pub(super) recent_rtts: VecDeque<f64>,
    jitter_spread_ema_us: f64,
    pub(super) has_min_rtt: bool,
    pub(super) has_bw_sample: bool,
    pub(super) g_max_bps: f64,
    pub(super) bw_est_bps: f64,
    pub(super) bw_window: [f64; 12],
    pub(super) bw_window_idx: usize,
    low_bw_rtts: u8,
    pub(super) p_fast: f64,
    pub(super) p_slow: f64,
    /// Baseline random/wireless loss rate `p_0` observed below `W_max` (independent of overload).
    pub(super) p_base: f64,
    /// Estimated normalized maximum inflight `W_max / BDP` before policer/buffer overload cliff.
    pub(super) w_max_ratio: Option<f64>,
    /// Empirical overload loss slope above `w_max_ratio`: `p(w) = p_base + slope * max(0, w - w_max)`.
    pub(super) overload_slope: f64,
    pub(super) l_burst: f64,
    pub(super) clean_rtts: u32,
    pub(super) stable_rtts: u8,
    pub(crate) resumed_full_rate: bool,

    // Phase & timescales
    pub(super) phase: OptPhase,
    pub(super) rtt_count: u64,
    cold_start_plateau: u8,
    cold_start_q_rtts: u8,
    pub(super) latest_srtt_us: f64,
    pub(super) latest_startup_rtt_us: f64,
    pub(super) startup: Startup,
    pub(super) overrides: StartupOverrides,
    pub(super) initial_train: InitialTrain,
    /// How long the peer held back the ACK being processed.
    pub(crate) ack_delay: Duration,
    pub(super) startup_queued: bool,
    /// Startup loss comes without a queue and without slowing delivery: not our doing.
    pub(super) startup_loss_random: bool,
    /// Least loss of any startup window so far: what the path loses at a low rate.
    startup_min_loss: Option<f64>,
    startup_sampled_pkts: u64,
    startup_lost_pkts: u64,
    last_datagram_at: Option<Instant>,
    /// Repairs for sparse datagrams, see `datagram_repair_share`.
    datagram_repairs: recovery::RepairBudget,
    pub(super) startup_cwnd_bytes: f64,
    /// Self-learned ACK-clocked exponential growth factor during ColdStart (`+1.75` -> `2.75x/RTT`).
    pub(super) startup_growth_gain: f64,
    pub(super) sustained_q_rtts: u8,
    draining_queue: bool,
    pub(super) probe_rtt_rtts: u8,
    smoothed_raw_rate_bps: f64,
    /// Standing delay above `d0` that did not respond to a full drain episode (path jitter /
    /// cross-traffic offset, not our own queue). Subtracted from the queue estimate.
    pub(super) exo_delay_us: f64,
    pub(super) drain_rtts: u8,
    pub(super) drain_budget_us: f64,
    pub(super) drain_sent_bps: f64,
    pub(super) drain_rate_bps: f64,
    pub(super) drain_min_excess_us: f64,
    /// Redundancy decision rule and its inputs (see `recovery_model`).
    pub(super) recovery: RecoveryPolicy,
    pub(super) overhead_price: f64,
    pub(super) exo_filter: bool,
    pub(super) app_limited_ema: f64,
    pub(super) traffic_start: Option<Instant>,
    pub(super) traffic_pkts: u64,
    pub(super) short_pkts: u32,
    pub(super) thin_ema: f64,
    /// Seconds the sender has been continuously backlogged.
    pub(super) busy_secs: f64,
    pub(super) traffic_bytes: u64,
    pub(super) src_byte_rate: f64,
    pub(super) traffic_path_limited: bool,
    pub(super) src_pkt_rate: f64,
    pub(super) last_unqueued: bool,
    pub(super) last_feats: Option<[f32; 12]>,
    pub(super) plan: RecoveryPlan,
    pub(super) bandit: PriceBandit,
    last_goodput_bps: f64,
    pub(super) last_utility: f64,
    pub(super) last_high_jitter: bool,
    probe_bw_cooldown: u8,
    pub(super) probing_bw: bool,
    /// Windows left until the acknowledgements of the last upward probe are all in.
    pub(super) probe_pending: u8,
    /// Consecutive successful upward bandwidth probes (drives exponential probe gain `2^streak`).
    probe_streak: u8,
    /// Consecutive ceiling-hit probes (drives self-learned exponential cooldown backoff).
    probe_fail_streak: u8,
    /// Self-learned probe aggressiveness multiplier in `[0.45, 2.50]`.
    pub(super) probe_aggressiveness: f64,
    pub(super) policer_cooldown: u8,
    pub(super) policer_bw_cap_bps: Option<f64>,
    pub(super) policer_cap_rtts: u16,
    pub(super) wmax_cap_rtts: u16,
    pub(super) steady_grow_rtts: u8,
    pub(super) below_cap_loss_rtts: u8,

    // Careful-Resume state (when warm-started from PathProfileCache)
    pub(super) resuming_from_cache: bool,
    resume_train: Option<ResumeTrain>,
    pub(super) resume_pacing_limit: Option<f64>,
    pub(super) resume_cached_d0_us: f64,
    pub(super) resume_validate_rtts: u8,

    // Windowed base-RTT upward route-shift tracker (2 x 40 RTTs = 80..120 RTTs ~ 10s)
    pub(super) d0_win_curr_min: f64,
    pub(super) d0_win_prev_min: f64,
    pub(super) d0_win_rtts: u16,

    // 1-RTT RACK loss causality memory (`loss_delay = 9/8 * RTT` reports RTT k's overshoot
    // tail-drops during RTT k+1 after `x` has already snapped back to ~1.0x)
    pub(super) prev_rtt_x: f64,
    pub(super) prev_rtt_wire_load: f64,
    /// Packets lost in the latest observation, or half of the previous value if larger.
    recent_lost: f64,
    pub(super) prev_rtt_was_cold_start: bool,

    // SPSA slow-loop state
    spsa_state: SpsaState,
    pub(super) spsa_cooldown: u8,
    pub(super) spsa_iter: u64,
    pub(super) spsa_base_x: f64,
    pub(super) spsa_base_y: f64,
    pub(super) spsa_x_first: f64,
    pub(super) spsa_x_second: f64,
    pub(super) spsa_y_first: f64,
    pub(super) spsa_y_second: f64,
    pub(super) spsa_delta_x: f64,
    pub(super) spsa_delta_y: f64,
    pub(super) spsa_sign_first: f64,
    pub(super) spsa_u_accum: f64,
    pub(super) spsa_u_count: u8,
    pub(super) spsa_u_first: f64,
    pub(super) spsa_grad_x_ema: f64,
    pub(super) spsa_grad_y_ema: f64,
    pub(super) spsa_rng: u64,
    pub(super) interval_app_limited: bool,
    pub(super) interval_fc_limited: bool,
    /// The last closed interval was purely application-limited, so the nominal `x` was never
    /// on the wire and loss cannot be blamed on it.
    pub(super) last_app_limited: bool,
    pub(super) clean_pkts: u64,
}

impl UtilityOptimizer {
    pub fn new(dial: i8, mss: usize, window_k: u8) -> Self {
        let dial = dial.clamp(-100, 100);
        Self {
            lab_is_client: false,
            dial,
            mss: mss.max(512),
            window_k: window_k.clamp(4, 64),
            x: 1.0,
            y: 0.0, // Always start clean; ramp immediately if loss is observed
            d0_us: 20_000.0,
            d_avg_us: 20_000.0,
            d_p95_us: 20_000.0,
            rtt_window: VecDeque::with_capacity(64),
            recent_rtts: VecDeque::with_capacity(4),
            jitter_spread_ema_us: 0.0,
            has_min_rtt: false,
            has_bw_sample: false,
            g_max_bps: 16.0 * 1024.0 * 1024.0,
            bw_est_bps: 16.0 * 1024.0 * 1024.0,
            bw_window: [0.0; 12],
            bw_window_idx: 0,
            low_bw_rtts: 0,
            p_fast: 0.0,
            p_slow: 0.0,
            p_base: 0.0,
            w_max_ratio: None,
            overload_slope: 0.0,
            l_burst: 1.0,
            clean_rtts: 0,
            stable_rtts: 0,
            resumed_full_rate: false,
            phase: OptPhase::ColdStart,
            rtt_count: 0,
            cold_start_plateau: 0,
            cold_start_q_rtts: 0,
            latest_srtt_us: 0.0,
            latest_startup_rtt_us: 0.0,
            startup: Startup::Normal,
            overrides: StartupOverrides::default(),
            initial_train: InitialTrain::default(),
            ack_delay: Duration::ZERO,
            startup_queued: false,
            startup_loss_random: false,
            startup_min_loss: None,
            startup_sampled_pkts: 0,
            startup_lost_pkts: 0,
            last_datagram_at: None,
            datagram_repairs: recovery::RepairBudget::default(),
            startup_cwnd_bytes: 0.0,
            startup_growth_gain: Startup::Normal.growth_quarters() as f64 / 4.0,
            sustained_q_rtts: 0,
            draining_queue: false,
            probe_rtt_rtts: 0,
            smoothed_raw_rate_bps: 0.0,
            exo_delay_us: 0.0,
            drain_rtts: 0,
            drain_budget_us: 0.0,
            drain_sent_bps: 0.0,
            drain_rate_bps: 0.0,
            drain_min_excess_us: f64::MAX,
            recovery: RecoveryPolicy::default(),
            overhead_price: 0.25,
            exo_filter: true,
            app_limited_ema: 1.0,
            traffic_start: None,
            traffic_pkts: 0,
            short_pkts: 0,
            thin_ema: 0.0,
            busy_secs: 0.0,
            traffic_bytes: 0,
            src_byte_rate: 0.0,
            traffic_path_limited: false,
            src_pkt_rate: 0.0,
            last_unqueued: true,
            last_feats: None,
            plan: RecoveryPlan::ARQ_ONLY,
            bandit: PriceBandit::new(),
            last_goodput_bps: 0.0,
            last_utility: 0.0,
            last_high_jitter: false,
            probe_bw_cooldown: 3,
            probing_bw: false,
            probe_pending: 0,
            probe_streak: 0,
            probe_fail_streak: 0,
            probe_aggressiveness: 1.10,
            policer_cooldown: 0,
            policer_bw_cap_bps: None,
            policer_cap_rtts: 0,
            wmax_cap_rtts: 0,
            steady_grow_rtts: 0,
            below_cap_loss_rtts: 0,
            resuming_from_cache: false,
            resume_train: None,
            resume_pacing_limit: None,
            resume_cached_d0_us: 0.0,
            resume_validate_rtts: 0,
            d0_win_curr_min: f64::INFINITY,
            d0_win_prev_min: f64::INFINITY,
            d0_win_rtts: 0,
            prev_rtt_x: 1.0,
            prev_rtt_wire_load: 1.0,
            recent_lost: 0.0,
            prev_rtt_was_cold_start: false,
            spsa_state: SpsaState::Idle,
            spsa_cooldown: 6,
            spsa_iter: 0,
            spsa_base_x: 1.0,
            spsa_base_y: 0.0,
            spsa_x_first: 1.0,
            spsa_x_second: 1.0,
            spsa_y_first: 0.0,
            spsa_y_second: 0.0,
            spsa_delta_x: 1.0,
            spsa_delta_y: 1.0,
            spsa_sign_first: 1.0,
            spsa_u_accum: 0.0,
            spsa_u_count: 0,
            spsa_u_first: 0.0,
            spsa_grad_x_ema: 0.0,
            spsa_grad_y_ema: 0.0,
            spsa_rng: 0x9E37_79B9_7F4A_7C15,
            interval_app_limited: false,
            interval_fc_limited: false,
            last_app_limited: false,
            clean_pkts: 0,
        }
    }

    /// Update the user dial at runtime (`DIAL_UPDATE` or local API).
    pub fn set_dial(&mut self, dial: i8) {
        let clamped = dial.clamp(-100, 100);
        if self.dial != clamped {
            self.dial = clamped;
            // Re-evaluate analytic y immediately (respecting zero-loss suppression)
            let p_eff = self.effective_loss();
            self.y = analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial);
            // Reset SPSA probe so it adapts cleanly to the new dial objective
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 2;
            self.spsa_grad_x_ema = 0.0;
            self.spsa_grad_y_ema = 0.0;
        }
    }

    #[inline]
    pub fn dial(&self) -> i8 {
        self.dial
    }

    #[inline]
    pub fn x(&self) -> f64 {
        self.x
    }

    #[inline]
    pub fn y(&self) -> f64 {
        self.y
    }

    #[inline]
    pub fn d0_us(&self) -> f64 {
        self.d0_us
    }

    #[inline]
    pub fn is_ultra_low_rtt(&self) -> bool {
        (self.rtt_count > 0 || self.has_min_rtt) && self.d0_us < ULTRA_LOW_RTT_US
    }

    #[inline]
    fn long_feedback_path(&self) -> bool {
        // Three observation windows normally decide a startup plateau.
        !self.is_legacy() && self.d0_us > 3.0 * OBS_WINDOW_MAX_US
    }

    #[inline]
    pub fn is_high_jitter(&self) -> bool {
        self.last_high_jitter
    }

    #[inline]
    pub fn probe_aggressiveness(&self) -> f64 {
        self.probe_aggressiveness
    }

    #[inline]
    pub fn rtt_count(&self) -> u64 {
        self.rtt_count
    }

    #[inline]
    pub fn is_resuming_from_cache(&self) -> bool {
        self.resuming_from_cache
    }

    #[inline]
    pub(crate) fn bw_est_bps(&self) -> f64 {
        self.bw_est_bps
    }

    #[inline]
    pub(crate) fn p_fast_loss(&self) -> f64 {
        self.p_fast
    }

    #[inline]
    pub(crate) fn p_base_loss(&self) -> f64 {
        self.p_base
    }

    #[inline]
    pub(crate) fn has_policer_cap(&self) -> bool {
        self.policer_bw_cap_bps.is_some()
    }

    #[inline]
    pub(crate) fn has_wmax_cap(&self) -> bool {
        self.w_max_ratio.is_some()
    }

    #[inline]
    pub(crate) fn has_train_cap(&self) -> bool {
        self.initial_train.limit.is_some()
    }

    #[inline]
    pub(crate) fn has_bw_sample(&self) -> bool {
        self.has_bw_sample
    }

    #[inline]
    pub(crate) fn in_cold_start(&self) -> bool {
        self.phase == OptPhase::ColdStart
    }

    #[inline]
    pub(crate) fn initial_startup_window(&self) -> u64 {
        self.overrides.initial_cwnd(self.startup)
    }

    fn clear_policer_caps(&mut self) {
        self.w_max_ratio = None;
        self.wmax_cap_rtts = 0;
        self.overload_slope = 0.0;
        self.policer_bw_cap_bps = None;
        self.policer_cap_rtts = 0;
        self.policer_cooldown = 0;
        self.below_cap_loss_rtts = 0;
    }

    pub(crate) fn trace_state(&self) -> &'static str {
        if self.resuming_from_cache {
            "FEC:Resume"
        } else {
            match self.phase {
                OptPhase::ColdStart => {
                    if self.initial_train.limit.is_some() {
                        "FEC:ColdStart_TrainCap"
                    } else if self.startup_queued {
                        "FEC:ColdStart_Queued"
                    } else {
                        "FEC:ColdStart"
                    }
                }
                OptPhase::Steady => {
                    if self.probe_rtt_rtts > 0 {
                        "FEC:ProbeRTT"
                    } else if self.drain_rtts > 0 || self.draining_queue {
                        "FEC:Drain"
                    } else if self.probing_bw {
                        "FEC:ProbeBW"
                    } else if self.policer_bw_cap_bps.is_some() && self.w_max_ratio.is_some() {
                        "FEC:Steady_PolicerWmax"
                    } else if self.policer_bw_cap_bps.is_some() {
                        "FEC:Steady_PolicerCap"
                    } else if self.w_max_ratio.is_some() {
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

    /// Update the baseline minimum RTT (`D0`) directly from per-ACK `min_rtt_us` measurements
    /// (`RttEstimator::min_rtt_us`, which is a 10-second windowed minimum). Adopts both lower
    /// minimums immediately and genuine 10-second upward route-shift expirations without waiting
    /// >1,000 RTTs for the `0.999` EWMA drift.
    pub fn observe_min_rtt(&mut self, min_rtt_us: f64) {
        if !min_rtt_us.is_finite() || min_rtt_us <= 0.0 {
            return;
        }
        let rtt = min_rtt_us.max(200.0);
        if !self.has_min_rtt || rtt < self.d0_us {
            self.d0_us = rtt;
            self.has_min_rtt = true;
            self.probe_rtt_rtts = 0;
            self.d0_win_curr_min = rtt;
            self.d0_win_prev_min = rtt;
            self.d0_win_rtts = 0;
        } else if rtt > self.d0_us * 1.05 + 1_000.0 {
            if self.phase == OptPhase::ColdStart || self.is_ultra_low_rtt() {
                self.d0_us = rtt;
                self.d0_win_curr_min = rtt;
                self.d0_win_prev_min = rtt;
                self.d0_win_rtts = 0;
            } else if self.probe_rtt_rtts == 0 {
                // Verify whether the expired min_rtt jump is our own standing queue
                // (e.g. a 15ms shallow FIFO) or a genuine upward route shift.
                self.probe_rtt_rtts = 2;
            }
        }
    }

    pub fn observe_srtt(&mut self, srtt_us: f64) {
        if srtt_us.is_finite() && srtt_us > 0.0 {
            self.latest_srtt_us = srtt_us;
        }
    }

    #[inline]
    pub fn on_spurious_losses(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        // Confirmed late physical arrivals prove prior "loss" was pure reordering:
        // decay `p_fast`/`p_slow`/`p_base` immediately so pure-reorder links don't hold stale FEC.
        // Weigh them against all recent losses: a few late arrivals among many real
        // losses must not erase the loss rate of the path.
        let count = count as f64;
        let steps = count.min(6.0 * count / self.recent_lost.max(count));
        self.p_fast *= 0.60_f64.powf(steps);
        self.p_slow *= 0.72_f64.powf(steps);
        self.p_base *= 0.70_f64.powf(steps);
        if self.p_fast < 0.001 && self.p_slow < 0.002 {
            self.p_fast = 0.0;
            self.p_slow = 0.0;
            self.p_base = 0.0;
            self.l_burst = 1.0;
            self.y = 0.0;
        }
    }

    #[inline]
    pub fn effective_loss(&self) -> f64 {
        if self.clean_rtts >= 2 && self.p_fast < 0.0005 && self.p_slow < 0.001 {
            0.0
        } else if self.w_max_ratio.is_some() && self.p_base < 0.015 {
            // Confirmed shallow policer / overload cliff with clean baseline: do not feed
            // overload tail-drops into baseline FEC redundancy.
            self.p_base
        } else {
            self.p_fast.max(self.p_slow)
        }
    }

    #[inline]
    pub(super) fn push_bw_sample(&mut self, bw: f64) {
        if bw <= 0.0 {
            return;
        }
        self.bw_window[self.bw_window_idx] = bw;
        self.bw_window_idx = (self.bw_window_idx + 1) % self.bw_window.len();
        let max_win = self
            .bw_window
            .iter()
            .copied()
            .fold(0.0_f64, f64::max)
            .max(bw);
        self.bw_est_bps = max_win;
    }

    #[inline]
    pub(super) fn clamp_bw_window(&mut self, ceiling: f64) {
        self.bw_est_bps = self.bw_est_bps.min(ceiling);
        for slot in &mut self.bw_window {
            if *slot > ceiling {
                *slot = ceiling;
            }
        }
    }

    /// A short response can mark the next flight application-limited. Once
    /// a full initial window arrives with a queue, use its physical delivery
    /// rate for the startup brake, even if delay variation looks like jitter.
    #[cfg(test)]
    pub(crate) fn queued_startup_window(&self, delivered: u64) -> bool {
        !self.is_legacy()
            && self.phase == OptPhase::ColdStart
            && !self.has_bw_sample
            && self.startup_queued
            && delivered >= self.overrides.initial_cwnd(self.startup)
    }

    /// Feed a new RTT / `FEC_ACK` observation and run the 3-timescale update.
    pub fn on_observation(&mut self, obs: UtilityObservation) -> OptimizerDecision {
        self.last_feats = None;
        self.recent_lost = (self.recent_lost * 0.5).max(obs.phys_lost as f64);
        let _ = self.observe(obs);
        self.refresh_plan();
        self.decision()
    }

    fn observe(&mut self, obs: UtilityObservation) -> OptimizerDecision {
        let v2 = self.recovery != RecoveryPolicy::Legacy;
        let raw_app_lim = v2 && self.interval_app_limited;
        let fc_lim = v2 && self.interval_fc_limited;
        self.interval_app_limited = false;
        self.interval_fc_limited = false;
        self.last_app_limited = raw_app_lim;
        self.record_rtt_sample(obs.rtt_us);

        // Update delay observables (prefer receiver-measured d_avg/d_p95 when non-zero)
        let (win_avg, win_p50, win_p95) = self.window_delay_stats();
        let cur_avg = if obs.d_avg_us > 100.0 {
            obs.d_avg_us
        } else {
            win_avg
        };
        let cur_p95 = if obs.d_p95_us > 100.0 {
            obs.d_p95_us.max(cur_avg)
        } else {
            win_p95.max(cur_avg)
        };
        self.d_avg_us = 0.7 * self.d_avg_us + 0.3 * cur_avg;
        self.d_p95_us = 0.65 * self.d_p95_us + 0.35 * cur_p95;

        // Track wireless/Wi-Fi jitter spread `(D95 - D50)` for adaptive deadband elevation
        let spread_sample = (win_p95 - win_p50).max(cur_p95 - cur_avg).max(0.0);
        if self.rtt_count <= 2 {
            self.jitter_spread_ema_us = spread_sample;
        } else {
            self.jitter_spread_ema_us = 0.80 * self.jitter_spread_ema_us + 0.20 * spread_sample;
        }

        let is_ultra_low_rtt = self.is_ultra_low_rtt();
        let base_deadband_us = delay_deadband_us(self.d0_us);

        // Detect high-jitter wireless/Wi-Fi link: large `(D95 - D50)` spread without monotonic
        // standing-RTT shift (distinguishes zero-mean Wi-Fi jitter / isolated spikes from a
        // 2-RTT step increase in standing bufferbloat).
        let standing_rtt_us = self.recent_median_rtt_us();
        let recent_shift_us = (standing_rtt_us - self.d0_us).max(win_p50 - self.d0_us)
            - if self.exo_filter {
                self.exo_delay_us
            } else {
                0.0
            };
        let jitter_thresh = (5_000.0_f64).max(0.15 * self.d0_us);
        let is_high_jitter = !is_ultra_low_rtt
            && self.jitter_spread_ema_us > jitter_thresh
            && recent_shift_us < self.jitter_spread_ema_us * 1.2;
        self.last_high_jitter = is_high_jitter;
        let adaptive_deadband_us = if is_high_jitter {
            let cap = (120_000.0_f64).max(2.0 * self.d0_us);
            base_deadband_us.max((self.jitter_spread_ema_us * 0.85).min(cap))
        } else {
            base_deadband_us
        };

        // Outlier-resistant standing queuing delay: use 3-point recent median (`med3`) and
        // sliding-window `p50` instead of raw single-sample `obs.rtt_us` so an isolated 400ms
        // Wi-Fi/cellular spike never triggers false congestion backoff or bandwidth collapse.
        let raw_excess_us = (standing_rtt_us - self.d0_us).max(0.0);
        if v2 && self.exo_filter {
            self.exo_delay_us = (self.exo_delay_us * 0.96).min(self.jitter_spread_ema_us * 0.75);
        }
        if raw_excess_us < self.exo_delay_us {
            // The exogenous offset can only shrink as fast as the path shows it did.
            self.exo_delay_us = 0.95 * self.exo_delay_us + 0.05 * raw_excess_us;
        }
        let exo_us = if self.exo_filter {
            self.exo_delay_us
        } else {
            0.0
        };
        let standing_q_us = (standing_rtt_us - self.d0_us - exo_us - adaptive_deadband_us).max(0.0);
        let p50_q_us = (win_p50 - self.d0_us - exo_us - adaptive_deadband_us).max(0.0);
        let eff_q_us = standing_q_us.max(p50_q_us);
        // Sub-queue tolerance (4 ms or 8% of D0): absorbs userspace pacing / delayed-ACK jitter
        // so clean, unqueued links still run ProbeBW and never decay bw_est_bps while self-limited.
        let unqueued = eff_q_us < (4_000.0_f64).max(0.08 * self.d0_us);
        self.last_unqueued = unqueued;
        let hard_q_thresh_us = (15_000.0_f64).max(0.20 * self.d0_us);
        let severe_q_thresh_us = (30_000.0_f64).max(0.50 * self.d0_us);
        let standing_excess_us = (standing_rtt_us - self.d0_us - exo_us).max(0.0);
        if self.phase == OptPhase::ColdStart
            && !is_ultra_low_rtt
            && standing_excess_us > hard_q_thresh_us
        {
            self.cold_start_q_rtts = self.cold_start_q_rtts.saturating_add(1);
        } else {
            self.cold_start_q_rtts = 0;
        }
        let sustained_real_queue_exit = self.phase == OptPhase::ColdStart
            && !is_ultra_low_rtt
            && (self.cold_start_q_rtts >= 2
                || (self.cold_start_q_rtts >= 1 && standing_excess_us > severe_q_thresh_us));
        let non_limited_window = !raw_app_lim && !(fc_lim && unqueued);

        // Update bottleneck capacity (`bw_est_bps`) & `G_max` estimators using a BBRv3-grade
        // 12-RTT sliding max-filter + safe non-congestive random loss compensation.
        let prev_bw = self.bw_est_bps;
        let total_pkts_pre = obs.phys_received + obs.phys_lost;
        let loss_pre = if total_pkts_pre > 0 {
            obs.phys_lost as f64 / total_pkts_pre as f64
        } else {
            0.0
        };
        let raw_rate_sample = obs.delivery_rate_bps.max(obs.goodput_bps);
        let instant_q_us = (obs.rtt_us - self.d0_us - exo_us).max(0.0);
        if self.probe_rtt_rtts > 0 {
            if obs.rtt_us <= self.d0_us * 1.04 + 1_500.0 {
                self.d0_us = self.d0_us.min(obs.rtt_us.max(200.0));
                self.probe_rtt_rtts = 0;
            } else {
                self.probe_rtt_rtts -= 1;
                if self.probe_rtt_rtts == 0 {
                    // Drain completed and RTT remained elevated: genuine upward route shift.
                    self.d0_us = standing_rtt_us.min(obs.rtt_us).max(200.0);
                    self.d0_win_curr_min = self.d0_us;
                    self.d0_win_prev_min = self.d0_us;
                    self.d0_win_rtts = 0;
                    self.sustained_q_rtts = 0;
                }
            }
        }
        let prev_smoothed_raw = self.smoothed_raw_rate_bps;
        if non_limited_window && raw_rate_sample > 1000.0 {
            self.smoothed_raw_rate_bps = if self.smoothed_raw_rate_bps <= 1000.0
                || self.phase == OptPhase::ColdStart
                || self.probing_bw
                || self.probe_pending > 0
            {
                raw_rate_sample
            } else {
                0.50 * self.smoothed_raw_rate_bps + 0.50 * raw_rate_sample
            };
        }
        if !v2
            || self.is_ultra_low_rtt()
            || self.phase != OptPhase::ColdStart
            || non_limited_window
            || self.rtt_count == 0
        {
            self.rtt_count = self.rtt_count.saturating_add(1);
        }
        let base_p = self
            .p_base
            .max(self.p_slow * 0.90)
            .max(if self.startup_loss_random {
                self.startup_min_loss.unwrap_or(0.0)
            } else {
                0.0
            });
        // Compensate non-congestive random WAN loss only when queueing is absent (or bounded
        // strictly to smoothed baseline random loss `p_comp` under a mild queue), so shallow
        // tail-drop queues never inflate `bw_est_bps` and high-loss links cruise smoothly without
        // sawing between 20 and 115 Mbit/s.
        let p_comp = self.p_base.max(self.p_slow * 0.92).min(0.50);
        let cold_loss_ok = self.startup_min_loss.is_none_or(|m| m >= 0.015)
            || (obs.burst_len >= 3.0 && instant_q_us < 4_500.0);
        let rate_sample = if v2
            && self.policer_cooldown == 0
            && self.w_max_ratio.is_none()
            && loss_pre > 0.0
            && loss_pre < 0.60
        {
            if self.phase == OptPhase::ColdStart
                && cold_loss_ok
                && raw_excess_us < 5_000.0
                && instant_q_us < 6_000.0
                && !is_high_jitter
            {
                let max_comp = (base_p * 1.25 + 0.04)
                    .max(if self.rtt_count <= 2 { 0.35 } else { 0.0 })
                    .min(0.45);
                let comp = loss_pre.min(max_comp);
                raw_rate_sample / (1.0 - comp)
            } else if unqueued && base_p >= 0.02 && (!is_high_jitter || base_p >= 0.03) {
                if base_p >= 0.08 {
                    let direct_sample = raw_rate_sample / (1.0 - loss_pre.min(p_comp));
                    if !self.probing_bw
                        && self.probe_pending == 0
                        && self.smoothed_raw_rate_bps > 1000.0
                    {
                        let capped_cruise = raw_rate_sample.min(self.smoothed_raw_rate_bps * 1.015)
                            / (1.0 - p_comp);
                        capped_cruise.max(direct_sample)
                    } else {
                        (raw_rate_sample / (1.0 - p_comp)).max(direct_sample)
                    }
                } else {
                    let comp = loss_pre
                        .clamp(p_comp * 0.80, (p_comp * 1.05 + 0.01).min(0.50))
                        .min(loss_pre.max(p_comp));
                    raw_rate_sample / (1.0 - comp)
                }
            } else if base_p >= 0.03 && raw_excess_us <= (15_000.0_f64).max(0.15 * self.d0_us) {
                let comp = loss_pre.min(p_comp * 0.95);
                raw_rate_sample / (1.0 - comp)
            } else if unqueued
                && loss_pre < 0.10
                && base_p < 0.02
                && raw_excess_us < 3_500.0
                && instant_q_us < 4_500.0
            {
                let comp = if loss_pre <= 0.05 {
                    loss_pre
                } else {
                    0.05 * ((0.10 - loss_pre) / 0.05)
                };
                raw_rate_sample / (1.0 - comp)
            } else {
                raw_rate_sample
            }
        } else if !v2 && unqueued && loss_pre > 0.0 && loss_pre < 0.18 {
            let comp = if loss_pre <= 0.10 {
                loss_pre
            } else {
                0.10 * ((0.18 - loss_pre) / 0.08)
            };
            raw_rate_sample / (1.0 - comp)
        } else {
            raw_rate_sample
        };
        // Require sustained physical delivery near the measured peak. Short
        // application-limited or ACK-compressed samples cannot qualify alone.
        // A fixed-rate link may carry a small standing queue from pacing.
        // Bound both the recent median and the current RTT against the base.
        let queue_limit = (self.d0_us * 0.25).clamp(2_000.0, 10_000.0);
        if !is_high_jitter
            && !self.resuming_from_cache
            && self.policer_cooldown == 0
            && obs.phys_lost == 0
            && obs.rank_deficit == 0
            && obs.phys_received >= 16
            && obs.goodput_bps >= prev_bw * 0.80
            && raw_rate_sample <= prev_bw * 1.15
            && recent_shift_us <= queue_limit
            && obs.rtt_us <= self.d0_us + queue_limit * 1.5
        {
            self.stable_rtts = self.stable_rtts.saturating_add(1);
        } else {
            self.stable_rtts = 0;
        }
        let rate_growing = !self.has_bw_sample || rate_sample > prev_bw * 1.05;
        if rate_sample > 1000.0 {
            if !non_limited_window && !sustained_real_queue_exit && !is_ultra_low_rtt {
                // App-limited or unqueued flow-control-limited window: never shrink `bw_est_bps`.
                if self.has_bw_sample {
                    if rate_sample > self.bw_est_bps {
                        self.push_bw_sample(rate_sample);
                        self.g_max_bps = self.g_max_bps.max(rate_sample);
                    }
                } else if rate_sample > self.bw_est_bps {
                    self.bw_est_bps = rate_sample;
                    self.g_max_bps = self.g_max_bps.max(rate_sample);
                }
            } else if !self.has_bw_sample {
                self.bw_window = [0.0; 12];
                self.push_bw_sample(rate_sample);
                self.g_max_bps = rate_sample;
                self.has_bw_sample = true;
                self.low_bw_rtts = 0;
            } else {
                if rate_sample >= self.bw_est_bps {
                    self.low_bw_rtts = 0;
                    self.push_bw_sample(rate_sample);
                } else if !is_ultra_low_rtt && !self.probing_bw && (self.x >= 0.90 || !unqueued) {
                    let exp_phys_bw = if v2 {
                        self.bw_est_bps * self.x.clamp(0.65, 1.0) * (1.0 - p_comp.min(0.50))
                    } else {
                        self.bw_est_bps
                    };
                    let drop_cond = if v2 {
                        !is_high_jitter
                            && raw_rate_sample < exp_phys_bw * 0.65
                            && (loss_pre > p_comp * 1.6 + 0.08 || eff_q_us > 15_000.0)
                    } else {
                        raw_rate_sample < self.bw_est_bps * 0.65
                            && (loss_pre > 0.08 || eff_q_us > 5_000.0)
                    };
                    if drop_cond {
                        self.low_bw_rtts = self.low_bw_rtts.saturating_add(1);
                        let trigger = if v2 {
                            self.low_bw_rtts >= 2
                                || (self.low_bw_rtts >= 1
                                    && eff_q_us > 25_000.0
                                    && raw_rate_sample < exp_phys_bw * 0.50)
                        } else {
                            self.low_bw_rtts >= 3
                        };
                        if trigger {
                            let bw_floor = (self.g_max_bps * 0.18).max(128.0 * 1024.0);
                            let w = if v2 { 0.60 } else { 0.30 };
                            let target_sample = if v2 && p_comp >= 0.02 {
                                raw_rate_sample / (1.0 - p_comp.min(0.45))
                            } else {
                                raw_rate_sample
                            };
                            let lowered =
                                ((1.0 - w) * self.bw_est_bps + w * target_sample).max(bw_floor);
                            self.clamp_bw_window(lowered);
                        }
                    } else {
                        self.low_bw_rtts = 0;
                        let in_deep_backoff = (self.exo_filter || v2) && self.x < 0.92;
                        if (self.x >= 1.00 && self.prev_rtt_x >= 1.00)
                            || (!unqueued
                                && (!in_deep_backoff
                                    || raw_rate_sample < 0.94 * self.x * self.bw_est_bps))
                        {
                            // Push into 12-RTT sliding max-filter (no per-RTT 0.96x erosion!).
                            // Below x = 0.98 a sample only counts when the path delivered less
                            // than we paced; otherwise it measures our own pacing, not capacity.
                            self.push_bw_sample(rate_sample);
                        }
                    }
                } else {
                    self.low_bw_rtts = 0;
                }
                if rate_sample > self.g_max_bps {
                    self.g_max_bps = rate_sample;
                } else if !is_ultra_low_rtt && (self.x >= 1.02 || !unqueued) {
                    self.g_max_bps = self.g_max_bps * 0.997 + rate_sample * 0.003;
                }
            }
        }

        if self.has_bw_sample
            && self.phase == OptPhase::ColdStart
            && !is_ultra_low_rtt
            && (self.startup_queued
                || self.cold_start_plateau > 0
                || standing_excess_us > (10_000.0_f64).max(0.10 * self.d0_us))
        {
            let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
            let cwnd_cap = (bdp_bytes * 3.5).clamp(self.initial_window() * 4.0, MAX_CWND_BYTES);
            self.startup_cwnd_bytes = self.startup_cwnd_bytes.min(cwnd_cap);
        }

        // Update physical loss (RFC 9265) & Gilbert-Elliott burst length
        let total_pkts = obs.phys_received + obs.phys_lost;
        let instant_loss = if total_pkts > 0 {
            obs.phys_lost as f64 / total_pkts as f64
        } else {
            0.0
        };
        // An application-limited sender did not put `x > 1` on the wire: judging its losses as
        // overshoot would misread random loss as a policer cliff and hold FEC off for 6 RTTs.
        let cur_x = self.x;
        let sent_y = self.output_y();
        let pushed_x = if raw_app_lim { cur_x.min(1.0) } else { cur_x };
        let wire_load = pushed_x * (1.0 + self.y);
        let cold_sent_load = pushed_x * (1.0 + sent_y);
        let prev_overpushed = self.prev_rtt_x > 1.12;
        let eff_pushed_x = if prev_overpushed {
            pushed_x.max(self.prev_rtt_x)
        } else {
            pushed_x
        };
        let eff_wire_load = if prev_overpushed {
            cold_sent_load.max(self.prev_rtt_wire_load)
        } else {
            cold_sent_load
        };
        let was_cold_start_prev = self.prev_rtt_was_cold_start;
        self.prev_rtt_x = pushed_x;
        self.prev_rtt_wire_load = cold_sent_load;
        self.prev_rtt_was_cold_start = self.phase == OptPhase::ColdStart;

        // Check if this RTT hit a shallow policer / overload cliff BEFORE polluting `p_base`:
        // clean baseline (`p_base < 0.03`) + unqueued (`eff_q < 8ms`) + sudden loss when
        // pushing above BDP or 1 RTT after ColdStart/ProbeBW burst overshoot (RACK 9/8*RTT lag).
        let bw_collapsed = rate_sample > 1000.0 && rate_sample < prev_bw * 0.65;
        let avg_startup_loss = if self.startup_sampled_pkts >= 32 {
            self.startup_lost_pkts as f64 / self.startup_sampled_pkts as f64
        } else {
            0.0
        };
        let base_loss_ref = self
            .p_base
            .max(self.p_slow * 0.85)
            .max(avg_startup_loss * 0.75)
            .max(self.startup_min_loss.unwrap_or(0.0));
        let throughput_capped = !rate_growing
            && (prev_smoothed_raw <= 1_000.0 || raw_rate_sample <= prev_smoothed_raw * 1.05);
        let clean_history = self.clean_rtts >= 2 && base_loss_ref < 0.010;
        let shallow_q_cap_us = (8_000.0_f64).max(0.14 * self.d0_us).min(18_000.0);
        let cold_burst_clustered = self.phase == OptPhase::ColdStart
            && instant_q_us < 4_500.0
            && eff_q_us < 4_000.0
            && obs.burst_len > 1.32 / (1.0 - instant_loss.min(0.75));
        let policer_cliff = !is_ultra_low_rtt
            && !raw_app_lim
            && !is_high_jitter
            && !cold_burst_clustered
            && self.has_bw_sample
            && self.rtt_count >= 3
            && prev_bw >= 1_200_000.0
            && eff_q_us < shallow_q_cap_us
            && raw_excess_us < shallow_q_cap_us + base_deadband_us
            && ((clean_history
                && (((throughput_capped || prev_overpushed)
                    && eff_pushed_x > 1.10
                    && instant_loss > 0.06)
                    || ((self.phase == OptPhase::ColdStart || was_cold_start_prev)
                        && throughput_capped
                        && eff_wire_load > 1.30
                        && instant_loss > 0.045)))
                || (self.phase == OptPhase::Steady
                    && base_loss_ref < 0.012
                    && (((throughput_capped || prev_overpushed)
                        && eff_pushed_x > 1.10
                        && instant_loss > 0.06)
                        || (bw_collapsed && eff_pushed_x > 1.03 && instant_loss > 0.10)
                        || (self.w_max_ratio.is_some()
                            && throughput_capped
                            && eff_pushed_x > 1.02
                            && instant_loss > 0.04))));
        let raw_wall_cliff = !is_ultra_low_rtt
            && !raw_app_lim
            && !is_high_jitter
            && self.phase == OptPhase::Steady
            && self.has_bw_sample
            && self.rtt_count >= 3
            && self.l_burst < 1.55
            && obs.burst_len < 1.45
            && eff_q_us < 4_500.0
            && raw_excess_us < (8_000.0_f64).max(base_deadband_us * 1.5)
            && eff_pushed_x > 1.12
            && self.startup_min_loss.is_some_and(|m| m < 0.045)
            && base_loss_ref < 0.045
            && instant_loss > (base_loss_ref * 3.0 + 0.08).max(0.14)
            && !rate_growing
            && prev_smoothed_raw > 1_200_000.0
            && raw_rate_sample <= prev_smoothed_raw * 1.03;
        // Short responses can leave the first bulk flight marked app-limited.
        // If most of that large flight disappears in long runs without a queue,
        // the initial pacer has likely overrun a shallow bucket. No measured
        // bandwidth exists yet to support the usual relative-rate checks.
        let startup_overrun = v2
            && self.phase == OptPhase::ColdStart
            && !self.has_bw_sample
            && !self.resuming_from_cache
            && !is_ultra_low_rtt
            && !is_high_jitter
            && clean_history
            && self.clean_pkts >= 128
            && unqueued
            && instant_q_us < 4_500.0
            && obs.phys_received >= 128
            && instant_loss >= 0.50
            && obs.burst_len >= 4.0
            && obs.delivery_rate_bps >= 1_200_000.0;
        let policer_cliff = policer_cliff || raw_wall_cliff || startup_overrun;

        let startup_random_high = eff_q_us < 4_000.0
            && rate_growing
            && (self.p_base >= 0.015
                || self.l_burst >= 1.8
                || self.startup_min_loss.is_some_and(|m| m >= 0.02));
        let cold_start_ceiling_hit = !is_ultra_low_rtt
            && !raw_app_lim
            && !startup_random_high
            && (self.phase == OptPhase::ColdStart || was_cold_start_prev)
            && self.rtt_count >= 3
            && total_pkts >= 48
            && prev_bw >= 1_200_000.0
            && eff_wire_load > 1.25
            && instant_loss > (self.p_base * 2.5 + 0.08).max(0.12);

        if obs.phys_lost == 0 && obs.rank_deficit == 0 {
            self.below_cap_loss_rtts = 0;
            self.clean_rtts = self.clean_rtts.saturating_add(1);
            if raw_app_lim {
                // Sparse traffic: a few clean packets say little about the path, so forget
                // slowly. A backlogged sender must forget fast, or the losses of its own queue
                // overflow linger as "random loss" and keep it pushing into the full queue.
                self.clean_pkts = self.clean_pkts.saturating_add(total_pkts);
                let burst_hold = if self.l_burst >= 1.8 {
                    self.l_burst.clamp(1.0, 6.0)
                } else {
                    1.0
                };
                let w =
                    (total_pkts as f64 / (total_pkts as f64 + 40.0)).clamp(0.05, 0.85) / burst_hold;
                self.p_fast *= 1.0 - 0.60 * w;
                self.p_slow *= 1.0 - (if self.clean_rtts >= 2 { 0.38 } else { 0.22 }) * w;
                self.p_base *= 1.0 - (if self.clean_rtts >= 2 { 0.45 } else { 0.25 }) * w;
                if ((self.clean_rtts >= 2 && self.clean_pkts >= 150) || self.clean_rtts >= 6)
                    && self.p_fast < 0.0005
                    && self.p_slow < 0.001
                {
                    self.p_fast = 0.0;
                    self.p_slow = 0.0;
                    self.p_base = 0.0;
                    self.l_burst = 1.0;
                }
            } else {
                self.p_fast *= 0.40;
                self.p_slow *= if self.clean_rtts >= 2 { 0.62 } else { 0.78 };
                self.p_base *= if self.clean_rtts >= 2 { 0.55 } else { 0.75 };
                if self.clean_rtts >= 2 && self.p_fast < 0.0005 && self.p_slow < 0.001 {
                    self.p_fast = 0.0;
                    self.p_slow = 0.0;
                    self.p_base = 0.0;
                    self.l_burst = 1.0;
                }
            }
        } else {
            self.clean_rtts = 0;
            self.clean_pkts = 0;
            // Skip updating wireless loss estimators during the first 2 RTTs of RACK drain
            // immediately following a shallow-policer cliff (`policer_cooldown >= 5`).
            if !policer_cliff && self.policer_cooldown < 5 {
                // `EdtPacer` already accounts for source + repair packets under `x * bw_est_bps`,
                // so overshoot deduction applies only when `eff_pushed_x` actually pushed above BDP.
                let loss_for_fec = if cold_start_ceiling_hit {
                    self.p_base.max(0.01)
                } else if !is_ultra_low_rtt
                    && eff_q_us < 8_000.0
                    && (!rate_growing || prev_overpushed)
                    && eff_pushed_x > 1.12
                    && prev_bw >= 1_200_000.0
                {
                    let overshoot = ((eff_pushed_x - 1.05) / eff_pushed_x).max(0.0);
                    (instant_loss - overshoot).max(self.p_base)
                } else {
                    instant_loss
                };
                if loss_for_fec > self.p_fast * 2.0 + 0.02 {
                    self.p_fast =
                        (0.45 * self.p_fast + 0.55 * loss_for_fec).max(loss_for_fec * 0.85);
                } else {
                    self.p_fast = 0.65 * self.p_fast + 0.35 * loss_for_fec;
                }
                self.p_slow = 0.85 * self.p_slow + 0.15 * loss_for_fec;
                if self.w_max_ratio.is_some() {
                    let cruising = !self.probing_bw
                        && self.probe_pending == 0
                        && !prev_overpushed
                        && pushed_x <= 1.03;
                    if cruising && unqueued && !is_high_jitter && instant_loss >= 0.035 {
                        self.below_cap_loss_rtts = self.below_cap_loss_rtts.saturating_add(1);
                    } else if cruising && instant_loss < 0.02 {
                        self.below_cap_loss_rtts = 0;
                    }
                    if cruising && self.policer_cooldown <= 4 {
                        self.p_base = 0.65 * self.p_base + 0.35 * loss_for_fec;
                        let b = obs.burst_len.clamp(1.0, 8.0);
                        self.l_burst = 0.75 * self.l_burst + 0.25 * b;
                        let below_cap_burst = obs.burst_len >= 2.2
                            && instant_loss >= 0.025
                            && self
                                .policer_bw_cap_bps
                                .is_none_or(|cap| raw_rate_sample < cap * 0.92);
                        if self.p_base >= 0.022 || below_cap_burst {
                            self.clear_policer_caps();
                        }
                    }
                    if self.below_cap_loss_rtts >= 2 {
                        self.clear_policer_caps();
                    }
                } else if (eff_pushed_x <= 1.08
                    || (self.phase == OptPhase::ColdStart
                        && !cold_start_ceiling_hit
                        && prev_bw < 1_500_000.0))
                    && self.policer_cooldown <= 4
                {
                    self.p_base = 0.65 * self.p_base + 0.35 * loss_for_fec;
                    let b = obs.burst_len.clamp(1.0, 8.0);
                    self.l_burst = 0.75 * self.l_burst + 0.25 * b;
                } else if self.policer_cooldown == 0 {
                    self.p_base = 0.88 * self.p_base + 0.12 * loss_for_fec;
                    let b = obs.burst_len.clamp(1.0, 8.0);
                    self.l_burst = 0.75 * self.l_burst + 0.25 * b;
                }
            }
        }

        // Evaluate utility using LOSS-SIMULATED delivery delay `(d_avg_sim, d_p95_sim)` rather
        // than raw link-layer RTT P95, so uncontrollable Wi-Fi jitter never distorts `U(x, y)`.
        let p_cur_fail =
            fec_block_fail_prob(self.effective_loss(), self.l_burst, self.window_k, self.y);
        let q_model_now_us = if is_high_jitter && self.dial >= 0 {
            self.d0_us * (wire_load - 1.0).max(0.0)
        } else {
            eff_q_us
        };
        let (d_avg_sim, d_p95_sim) =
            simulate_delivery_delay_us(self.d0_us, q_model_now_us, p_cur_fail);
        let u_now = evaluate_utility(
            obs.goodput_bps,
            self.g_max_bps.max(obs.goodput_bps),
            self.d0_us,
            d_avg_sim,
            d_p95_sim,
            self.dial,
        );
        self.last_utility = u_now;

        // Careful-Resume validation guard
        if self.resuming_from_cache {
            let cached_d0 = self.resume_cached_d0_us.max(200.0);
            let rtt_diverged =
                obs.rtt_us > cached_d0 * 2.0 + 15_000.0 || obs.rtt_us < cached_d0 * 0.45;
            let severe_loss = instant_loss > (self.p_base * 2.5).max(0.08);
            if rtt_diverged || severe_loss {
                self.resuming_from_cache = false;
                self.resume_validate_rtts = 0;
                self.resume_train = None;
                self.clear_policer_caps();
                let safe_bw = if rate_sample > 16_000.0 {
                    rate_sample.min(self.bw_est_bps * 0.70)
                } else {
                    (self.bw_est_bps * 0.50).max(64_000.0)
                };
                self.bw_window = [0.0; 12];
                self.push_bw_sample(safe_bw);
                self.g_max_bps = safe_bw;
                self.x = 0.92;
                let safe_bdp = safe_bw * (self.d0_us / 1_000_000.0);
                self.startup_cwnd_bytes = safe_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
                self.phase = OptPhase::Steady;
                self.probe_bw_cooldown = 4;
                return self.decision();
            }
            if self.resume_validate_rtts > 1 {
                self.resume_validate_rtts -= 1;
                if rate_sample > self.bw_est_bps {
                    let updated_bw = 0.30 * self.bw_est_bps + 0.70 * rate_sample;
                    self.push_bw_sample(updated_bw);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                }
                return self.decision();
            } else {
                self.resuming_from_cache = false;
                self.resume_validate_rtts = 0;
                self.resume_train = None;
                self.phase = OptPhase::Steady;
                if rate_sample > self.bw_est_bps {
                    let updated_bw = 0.25 * self.bw_est_bps + 0.75 * rate_sample;
                    self.push_bw_sample(updated_bw);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                } else if self.g_max_bps > self.bw_est_bps && unqueued {
                    let updated_bw = 0.50 * self.bw_est_bps + 0.50 * self.g_max_bps;
                    self.push_bw_sample(updated_bw);
                }
                self.x = if self.w_max_ratio.is_some() {
                    0.98
                } else {
                    1.05
                };
                self.probe_bw_cooldown = 2;
                return self.decision();
            }
        }

        if policer_cliff {
            self.phase = OptPhase::Steady;
            if raw_wall_cliff {
                self.p_base *= 0.25;
                self.p_slow *= 0.35;
                self.p_fast *= 0.35;
            }
            if rate_sample > 1000.0 {
                let base_delivery = if raw_rate_sample > 1000.0 {
                    raw_rate_sample
                } else {
                    rate_sample
                };
                let cap = if startup_overrun {
                    // The initial estimate is a preset, so it cannot floor the cap.
                    self.push_bw_sample(obs.delivery_rate_bps);
                    self.g_max_bps = obs.delivery_rate_bps;
                    self.has_bw_sample = true;
                    obs.delivery_rate_bps * 0.992
                } else {
                    (base_delivery * 0.992).max(prev_bw * 0.85)
                };
                self.clamp_bw_window(cap);
                self.policer_bw_cap_bps = Some(cap);
                self.policer_cap_rtts = 40;
            }
            let learned_wmax = (wire_load * 0.94).clamp(0.98, 1.25);
            self.w_max_ratio = Some(
                self.w_max_ratio
                    .map_or(learned_wmax, |cur| 0.5 * cur + 0.5 * learned_wmax),
            );
            self.wmax_cap_rtts = 48;
            self.below_cap_loss_rtts = 0;
            self.steady_grow_rtts = 0;
            self.overload_slope = self
                .overload_slope
                .max((instant_loss / 0.15).clamp(1.0, 4.0));
            self.x = if self.dial >= 0 { 1.00 } else { 0.96 };
            self.y = if self.p_base < 0.015 {
                0.0
            } else {
                (self.y * 0.40).min(0.10)
            };
            self.policer_cooldown = 6;
            self.probing_bw = false;
            self.probe_pending = 0;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.72).max(0.45);
            self.probe_bw_cooldown = (3u16 << self.probe_fail_streak.min(3)).min(24) as u8;
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 4;
            return self.decision();
        }
        if self.policer_cooldown > 0 {
            self.policer_cooldown -= 1;
        }
        if self.policer_cap_rtts > 0 {
            self.policer_cap_rtts -= 1;
            if let Some(cap) = self.policer_bw_cap_bps
                && self.clean_rtts >= 2
                && unqueued
            {
                if rate_sample > cap * 1.06 {
                    self.policer_bw_cap_bps = None;
                    self.policer_cap_rtts = 0;
                } else if cap < self.g_max_bps * 0.75 {
                    let lifted = (cap * 1.35).min(self.g_max_bps);
                    self.policer_bw_cap_bps = Some(lifted);
                    self.bw_est_bps = self.bw_est_bps.max(lifted);
                } else if self.clean_rtts.is_multiple_of(6) {
                    let nudged = cap * 1.015;
                    self.policer_bw_cap_bps = Some(nudged);
                    self.bw_est_bps = self.bw_est_bps.max(nudged);
                    self.prev_rtt_wire_load = self.prev_rtt_wire_load.max(1.04);
                }
            }
            if self.policer_cap_rtts == 0 {
                self.policer_bw_cap_bps = None;
            }
        }
        if self.w_max_ratio.is_some() {
            if self.wmax_cap_rtts == 0 {
                self.wmax_cap_rtts = 48;
            }
            self.wmax_cap_rtts -= 1;
            let unqueued_clean_lift = self.policer_cooldown == 0
                && self.clean_rtts >= 3
                && unqueued
                && !is_high_jitter
                && !raw_app_lim
                && rate_sample > prev_bw.max(self.g_max_bps) * 1.08;
            if self.wmax_cap_rtts == 0 || unqueued_clean_lift {
                self.clear_policer_caps();
            }
        } else {
            self.wmax_cap_rtts = 0;
            self.below_cap_loss_rtts = 0;
        }

        // 1) COLD START + FAST LOOP (every RTT)
        if self.phase == OptPhase::ColdStart {
            // The first ACK train may span gaps in a short response. Keeping
            // that ceiling after clean feedback limits growth to 5% per RTT,
            // below the 8% required to keep startup alive.
            if v2
                && self.clean_rtts >= 2
                && unqueued
                && !self.startup_queued
                && !is_high_jitter
                && self.w_max_ratio.is_none()
                && self.overrides.probe_limit_percent.is_none()
                && self.startup != Startup::Conservative
            {
                self.initial_train.limit = None;
            }
            let rate_grew = rate_sample > self.last_goodput_bps * 1.08;
            if non_limited_window && !rate_grew && self.rtt_count >= 3 {
                self.cold_start_plateau = self.cold_start_plateau.saturating_add(1);
            } else if non_limited_window && rate_grew {
                self.cold_start_plateau = 0;
            }
            if non_limited_window {
                self.last_goodput_bps = self.last_goodput_bps.max(rate_sample);
            }
            self.startup_sampled_pkts = self.startup_sampled_pkts.saturating_add(total_pkts);
            self.startup_lost_pkts = self.startup_lost_pkts.saturating_add(obs.phys_lost);
            if total_pkts >= 18 {
                let min = self.startup_min_loss.unwrap_or(1.0);
                self.startup_min_loss = Some(min.min(instant_loss));
            }
            // A shallow queue or policer drops what exceeds its rate, so delivery stops
            // following. Loss that leaves delivery growing is the path's own: repair it,
            // but keep opening up as on a clean path.
            // However high it is, as long as it was there at a lower rate already.
            let ge_burst_unqueued = obs.burst_len >= 3.0
                && instant_q_us < 4_500.0
                && eff_q_us < 4_000.0
                && self.startup_sampled_pkts > 0;
            let base_min_loss = if ge_burst_unqueued {
                let avg_startup_loss =
                    self.startup_lost_pkts as f64 / self.startup_sampled_pkts as f64;
                self.startup_min_loss
                    .unwrap_or(avg_startup_loss)
                    .max(avg_startup_loss * 0.75)
            } else {
                self.startup_min_loss.unwrap_or(0.05)
            };
            let loss_ceiling = if base_min_loss >= 0.08 {
                (1.85 * base_min_loss + 0.12).min(0.50)
            } else {
                (1.5 * base_min_loss + 0.05).max(0.12)
            };
            let burst_hold_random =
                self.startup_loss_random && obs.burst_len >= 3.0 && self.cold_start_plateau <= 1;
            let app_lim_random_loss = raw_app_lim && instant_loss > 0.0 && self.p_base >= 0.015;
            self.startup_loss_random = (rate_grew || burst_hold_random || app_lim_random_loss)
                && eff_q_us < 4_000.0
                && instant_q_us < 6_000.0
                && instant_loss < loss_ceiling;

            let p_eff = self.effective_loss();
            self.y = analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial);
            self.refresh_plan();

            let q_exit_us = (4_000.0_f64).max(0.10 * self.d0_us);
            let queue_exit = !is_ultra_low_rtt
                && !is_high_jitter
                && (standing_q_us > q_exit_us
                    || (instant_q_us > q_exit_us
                        && instant_loss > 0.05
                        && self.startup_min_loss.is_some_and(|m| m < 0.01)));
            let plateau_limit = if p_eff >= 0.015 && eff_q_us < 8_000.0 {
                4
            } else {
                3
            };

            // On a long path several observations can close before the next
            // flight is acknowledged. Queue and loss exits still apply immediately.
            let plateau_limit = if v2 {
                plateau_limit.max((self.d0_us / OBS_WINDOW_MAX_US).ceil() as u8)
            } else {
                plateau_limit
            };
            let preset_gain = self.overrides.growth_percent(self.startup) as f64 / 100.0;
            if rate_grew && eff_q_us < 4_000.0 && instant_loss < 0.02 {
                self.startup_growth_gain = (self.startup_growth_gain + 0.08).min(preset_gain);
                self.probe_aggressiveness = (self.probe_aggressiveness * 1.06).min(1.40);
            } else if instant_loss >= 0.03
                && !self.startup_loss_random
                && !(self.rtt_count <= 1 && eff_q_us < 4_000.0)
            {
                self.startup_growth_gain =
                    (self.startup_growth_gain * 0.75).max(0.85_f64.min(preset_gain));
            }
            let loss_exit = cold_start_ceiling_hit
                || (!is_ultra_low_rtt
                    && self.rtt_count >= 3
                    && total_pkts >= 64
                    && prev_bw >= 1_200_000.0
                    && !rate_grew
                    && instant_loss > loss_ceiling.max(0.15));

            let resume_plateau = self.resume_pacing_limit.is_some()
                && (instant_loss > 0.0 || !unqueued || (self.rtt_count >= 3 && !rate_growing));
            // Leave room for four feedback cycles, bounded even on extreme
            // paths. An explicit round limit always wins.
            let default_rounds = if self.startup == Startup::Conservative {
                18
            } else {
                10
            };
            let default_rounds = if self.long_feedback_path() {
                default_rounds.max((4.0 * self.d0_us / OBS_WINDOW_MAX_US).ceil().min(32.0) as u16)
            } else {
                default_rounds
            };
            // Without a queue the plateau decides when the rate stopped growing: loss slows
            // the opening, and ending it halfway leaves only slow probes to climb the rest.
            let default_rounds = if eff_q_us < 4_000.0 {
                default_rounds * 2
            } else {
                default_rounds
            };
            let max_rounds = self.overrides.fec_max_rounds.unwrap_or(default_rounds);
            let regular_exit = non_limited_window
                && (resume_plateau
                    || queue_exit
                    || loss_exit
                    || self.cold_start_plateau >= plateau_limit
                    || self.rtt_count >= u64::from(max_rounds));
            if sustained_real_queue_exit || regular_exit {
                if loss_exit && rate_sample > 1000.0 {
                    self.clamp_bw_window(rate_sample.max(prev_bw * 0.94));
                }
                self.phase = OptPhase::Steady;
                self.cold_start_q_rtts = 0;
                let still_rising_unqueued = !queue_exit
                    && !sustained_real_queue_exit
                    && !loss_exit
                    && unqueued
                    && rate_grew;
                let drain_on_exit = (queue_exit || sustained_real_queue_exit)
                    && standing_excess_us > (20_000.0_f64).max(0.25 * self.d0_us);
                let clean_link = p_eff < 0.001 && eff_q_us < 4_000.0;
                self.x = if self.dial < 0 {
                    0.98
                } else if drain_on_exit {
                    0.86
                } else if still_rising_unqueued {
                    1.60
                } else if clean_link {
                    1.00 + 0.03 * (f64::from(self.dial) / 100.0)
                } else if self.dial > 0 {
                    1.02 + 0.06 * (f64::from(self.dial) / 100.0)
                } else {
                    1.00
                };
                self.draining_queue = drain_on_exit;
                self.probe_aggressiveness = self.probe_aggressiveness.min(1.15);
                self.steady_grow_rtts = if still_rising_unqueued { 2 } else { 0 };
                self.probing_bw = still_rising_unqueued;
                self.probe_bw_cooldown = if still_rising_unqueued { 0 } else { 3 };
                self.spsa_cooldown = 4;
                self.sustained_q_rtts = 0;
            } else if raw_app_lim || fc_lim || self.latest_srtt_us >= self.d0_us * 2.0 {
                if self.latest_srtt_us >= self.d0_us * 2.0 || fc_lim {
                    self.x = self.x.min(1.0);
                }
            } else if self.startup_loss_random {
                // `EdtPacer` already accounts for repairs inside `x * bw_est_bps`.
                let gain = 1.0 + self.startup_growth_gain;
                self.x = (self.x * gain).min(gain).max(1.0);
            } else if instant_loss >= 0.03 || self.p_base >= 0.02 {
                let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
                let wire_push = 2.15 + 0.50 * dial_pos;
                let wire_y = self.output_y();
                let x_loss_cap = (wire_push / (1.0 + wire_y)).clamp(1.35, 2.45);
                let x_step = 1.35 + 0.35 * dial_pos;
                self.x = (self.x * x_step).min(x_loss_cap);
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                let cwnd_cap = (self.x * bdp_bytes * (1.55 + 0.45 * dial_pos))
                    .max(self.initial_window() * 2.0);
                self.startup_cwnd_bytes = self.startup_cwnd_bytes.min(cwnd_cap);
            } else {
                let gain = 1.0 + self.startup_growth_gain;
                self.x = (self.x * gain).min(gain);
            }
            return self.decision();
        }

        // Steady-state Fast Congestion Guardrail
        let dial_u = f64::from(self.dial) / 100.0;
        let q_frac = if dial_u <= 0.0 {
            0.25 + 0.10 * dial_u
        } else {
            0.25 + 0.25 * dial_u
        };
        let q_thresh_us = if dial_u < 0.0 {
            (7_500.0_f64).max(q_frac * self.d0_us)
        } else {
            (10_000.0_f64).max(q_frac * self.d0_us)
        };

        // Bound standing delay by one observation interval's queue budget.
        // A fraction of a long RTT can exceed the entire bottleneck buffer.
        let q_thresh_us = if self.long_feedback_path() {
            q_thresh_us.min(q_frac * OBS_WINDOW_MAX_US)
        } else {
            q_thresh_us
        };
        let instant_net_q_us = (obs.rtt_us - self.d0_us - exo_us - adaptive_deadband_us).max(0.0);
        let live_queue_drained =
            self.draining_queue && !is_ultra_low_rtt && instant_net_q_us <= q_thresh_us * 0.45;
        let queue_inflated = if is_ultra_low_rtt {
            eff_q_us > 15_000.0 && !rate_growing
        } else if live_queue_drained && instant_loss <= 0.15 {
            false
        } else {
            standing_q_us > q_thresh_us && !rate_growing
        };

        if queue_inflated {
            self.sustained_q_rtts = self.sustained_q_rtts.saturating_add(1);
        } else {
            self.sustained_q_rtts = 0;
        }

        let sudden_severe_queue = !is_ultra_low_rtt
            && !is_high_jitter
            && !live_queue_drained
            && standing_q_us > q_thresh_us * 2.0
            && !rate_growing;
        let congestive_loss_surge =
            !is_ultra_low_rtt && instant_loss > 0.15 && eff_q_us > q_thresh_us;
        let delay_backoff = if is_high_jitter && self.dial >= 0 {
            false
        } else if is_high_jitter {
            self.sustained_q_rtts >= 2
        } else {
            self.sustained_q_rtts >= 1
        };
        let guardrail_triggered = delay_backoff || sudden_severe_queue || congestive_loss_surge;

        // Drain test (controllability of the standing delay): a queue we built must shrink by
        // `(1 - x) * d0` per RTT while we send below the bottleneck rate and the path delivers
        // what we send. If a whole drain budget was spent and the excess is still there, the
        // excess is exogenous (jitter floor / cross traffic) and backing off cannot remove it.
        if self.exo_filter
            && (!v2 || self.jitter_spread_ema_us > 8_000.0)
            && delay_backoff
            && !congestive_loss_surge
            && cur_x < 0.95
        {
            self.drain_rtts = self.drain_rtts.saturating_add(1);
            // Observation windows are capped at 120 ms, so on long paths one window is only a
            // fraction of an RTT: count real time, or the test ends before our own queue could
            // have responded to the backoff.
            let window_us = standing_rtt_us.min(OBS_WINDOW_MAX_US);
            self.drain_budget_us += (1.0 - cur_x) * window_us.min(self.d0_us);
            let drained_rtts = f64::from(self.drain_rtts) * window_us / standing_rtt_us.max(1.0);
            self.drain_sent_bps += cur_x * prev_bw;
            self.drain_rate_bps += raw_rate_sample;
            self.drain_min_excess_us = self.drain_min_excess_us.min(raw_excess_us);
            let delivered_ok = self.drain_rate_bps >= 0.90 * self.drain_sent_bps;
            if drained_rtts >= 3.0 - 1e-9
                && delivered_ok
                && self.drain_budget_us >= 1.5 * raw_excess_us.max(self.drain_min_excess_us)
            {
                self.exo_delay_us = self.exo_delay_us.max(self.drain_min_excess_us);
                self.reset_drain_test();
                self.sustained_q_rtts = 0;
                self.x = self.x.max(1.0);
                self.probe_bw_cooldown = 0;
                return self.decision();
            }
        } else if !guardrail_triggered {
            self.reset_drain_test();
        }

        if guardrail_triggered {
            // Keep draining a standing queue, but reserve repeated multiplicative
            // cuts for loss above the pre-window baseline. On a path already
            // losing 20%, the absolute 15% trigger fires on every queued RTT.
            let baseline_loss = self.startup_min_loss.is_some_and(|loss| loss >= 0.015)
                && self.w_max_ratio.is_none()
                && p_comp >= 0.15
                && instant_loss <= p_comp + 0.05;
            if v2 && (!congestive_loss_surge || baseline_loss) {
                let target_x = if standing_q_us > q_thresh_us * 1.8 {
                    0.85
                } else {
                    0.92
                };
                self.x = self.x.min(target_x).max(0.80);
            } else {
                let backoff = if standing_q_us > q_thresh_us * 1.8 {
                    0.80
                } else {
                    0.90
                };
                self.x = (self.x * backoff).clamp(0.65, 2.00);
            }
            self.draining_queue = true;
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 4;
        } else if self.draining_queue
            && (unqueued || standing_q_us <= q_thresh_us * 0.55 || live_queue_drained)
        {
            self.draining_queue = false;
            if self.dial >= 0 && self.policer_cooldown == 0 {
                let cruise_x = if self.w_max_ratio.is_some() {
                    0.99
                } else if self.p_base >= 0.03 {
                    1.01
                } else {
                    1.00
                };
                self.x = self.x.max(cruise_x);
            }
        }

        // 2) MEDIUM LOOP: Dial-anchored analytic `y*(p_hat, dial)` + model solver
        let p_eff = self.effective_loss();
        let y_cap =
            if self.policer_cooldown > 0 || (self.w_max_ratio.is_some() && self.p_base < 0.015) {
                0.0
            } else {
                dial_redundancy_cap(self.dial)
            };
        let y_analytic =
            analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial).min(y_cap);
        let (_x_model, y_model, _u_model) = self.solve_model_xy(y_cap);
        let y_target = if self.w_max_ratio.is_some() {
            y_model.min(y_cap)
        } else if self.dial < 0 {
            y_analytic.max(y_model).min(y_cap)
        } else {
            let model_clamped = y_model.clamp(y_analytic * 0.90, y_analytic * 1.10);
            (0.85 * y_analytic + 0.15 * model_clamped).min(y_cap)
        };

        if p_eff == 0.0 || y_cap == 0.0 {
            self.y = 0.0;
        } else if obs.rank_deficit > 0 || y_target > self.y + 0.015 {
            self.y = (0.25 * self.y + 0.75 * y_target).clamp(0.0, y_cap);
        } else if (self.y - y_target).abs() > 0.005 || matches!(self.spsa_state, SpsaState::Idle) {
            self.y = (0.45 * self.y + 0.55 * y_target).clamp(0.0, y_cap);
        } else if self.y > y_cap {
            self.y = y_cap;
        }

        if guardrail_triggered {
            self.steady_grow_rtts = 0;
            self.probing_bw = false;
            self.probe_pending = 0;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
            self.probe_bw_cooldown = if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                5
            } else {
                (3u16 << self.probe_fail_streak.min(3)).min(24) as u8
            };
            return self.decision();
        }

        if raw_app_lim || fc_lim {
            if fc_lim {
                self.x = self.x.min(1.0);
            }
            self.probing_bw = false;
            self.probe_pending = 0;
            self.steady_grow_rtts = 0;
            return self.decision();
        }

        let steady_loss_ok =
            obs.phys_lost == 0 || (base_p >= 0.015 && instant_loss <= base_p * 1.85 + 0.05);
        if !raw_app_lim
            && unqueued
            && !is_high_jitter
            && self.w_max_ratio.is_none()
            && steady_loss_ok
            && prev_bw > 1_000.0
        {
            if rate_sample > prev_bw * 1.03 {
                self.steady_grow_rtts = self.steady_grow_rtts.saturating_add(1).min(8);
            } else if !self.probing_bw && self.probe_pending == 0 && self.prev_rtt_x <= 1.05 {
                self.steady_grow_rtts = 0;
            }
        } else if !unqueued || !steady_loss_ok {
            self.steady_grow_rtts = 0;
        }

        // Steady-state self-learning exponential bandwidth probe on unqueued links
        let near_policer_cap = self.policer_bw_cap_bps.is_some()
            && self.policer_cap_rtts > 0
            && self.bw_est_bps >= self.g_max_bps * 0.70;
        if !is_ultra_low_rtt
            && self.policer_cooldown == 0
            && unqueued
            && !near_policer_cap
            && self.dial >= 0
            && (!self.has_min_rtt || self.latest_srtt_us < self.d0_us * 2.0)
        {
            let depressed_bw = self.bw_est_bps < self.g_max_bps * 0.70;
            let rising_unqueued = self.steady_grow_rtts >= 2 && self.w_max_ratio.is_none();
            if (depressed_bw || rising_unqueued) && !matches!(self.spsa_state, SpsaState::Idle) {
                self.spsa_state = SpsaState::Idle;
                self.spsa_cooldown = 4;
            }
            if rising_unqueued {
                self.probe_bw_cooldown = 0;
            }
            if self.probing_bw || self.probe_pending > 0 {
                let growth_bar = if self.p_base >= 0.04 { 1.06 } else { 1.08 };
                let probe_loss_ok = obs.phys_lost == 0
                    || (self.p_base >= 0.015 && instant_loss <= self.p_base * 1.8 + 0.05);
                let exp_prev_raw = if prev_smoothed_raw > 1000.0 {
                    prev_smoothed_raw.min(prev_bw * (1.0 - p_comp.min(0.45)))
                } else {
                    prev_bw * (1.0 - p_comp.min(0.45))
                };
                let raw_probe_grew = obs.phys_lost == 0 || raw_rate_sample > exp_prev_raw * 1.045;
                if rate_sample > prev_bw * growth_bar && raw_probe_grew && probe_loss_ok {
                    self.probe_streak = self.probe_streak.saturating_add(1).min(5);
                    self.probe_fail_streak = 0;
                    self.probe_aggressiveness = (self.probe_aggressiveness * 1.35).min(2.50);
                    self.push_bw_sample(rate_sample);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                    let exp_step = 0.20
                        * self.probe_aggressiveness
                        * 2.0_f64.powi(i32::from(self.probe_streak.min(3)));
                    let x_hi = if self.p_base >= 0.02 { 1.95 } else { 2.10 };
                    let mult_floor = if rising_unqueued {
                        (1.40 + 0.18 * f64::from(self.steady_grow_rtts.min(3))).min(x_hi)
                    } else {
                        1.18
                    };
                    self.x = (1.0 + exp_step).clamp(mult_floor, x_hi);
                    self.probing_bw = true;
                    self.probe_pending = 0;
                    return self.decision();
                }
                let nominal = if self.w_max_ratio.is_some() {
                    1.00
                } else {
                    1.00 + 0.03 * (f64::from(self.dial.max(0)) / 100.0)
                };
                // What was sent faster in this window is acknowledged a round trip later:
                // judge the probe by those windows, back at the nominal rate meanwhile.
                if v2 && (self.probing_bw || self.probe_pending > 1) {
                    let fec_grace_us = if self.p_base >= 0.015 { 25_000.0 } else { 0.0 };
                    self.probe_pending = if self.probing_bw {
                        ((self.d0_us + fec_grace_us) / OBS_WINDOW_MAX_US)
                            .ceil()
                            .clamp(1.0, 16.0) as u8
                    } else {
                        self.probe_pending - 1
                    };
                    self.probing_bw = false;
                    self.x = self.x.min(nominal);
                    return self.decision();
                }
                self.probe_pending = 0;
                self.probing_bw = false;
                self.probe_streak = 0;
                self.steady_grow_rtts = 0;
                self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
                self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
                self.probe_bw_cooldown = if depressed_bw {
                    0
                } else if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                    4
                } else {
                    (3u16 << self.probe_fail_streak.min(3)).min(20) as u8
                };
                if !depressed_bw
                    && !rising_unqueued
                    && self.w_max_ratio.is_none()
                    && obs.rtt_us > self.d0_us + exo_us + base_deadband_us
                {
                    self.x = 0.88;
                    return self.decision();
                }
                self.x = self.x.min(nominal);
            } else if matches!(self.spsa_state, SpsaState::Idle) {
                if self.clean_rtts >= 6 {
                    self.probe_aggressiveness = 0.92 * self.probe_aggressiveness + 0.08 * 1.15;
                }
                if self.probe_bw_cooldown > 0 {
                    self.probe_bw_cooldown -= 1;
                } else {
                    self.probing_bw = true;
                    if depressed_bw {
                        let lifted = (self.bw_est_bps * 1.65).min(self.g_max_bps);
                        self.push_bw_sample(lifted);
                        self.x = (1.0 + 0.35 * self.probe_aggressiveness).clamp(1.25, 2.40);
                    } else if rising_unqueued {
                        self.x = (1.35 + 0.18 * f64::from(self.steady_grow_rtts.min(4)))
                            .clamp(1.55, 1.95);
                    } else if self.w_max_ratio.is_some() {
                        let base_step = 0.04;
                        self.x = (1.0 + base_step * self.probe_aggressiveness.min(1.10))
                            .clamp(1.03, 1.07);
                    } else if self.p_base >= 0.02 {
                        self.x =
                            (1.0 + 0.24 * self.probe_aggressiveness.min(1.25)).clamp(1.22, 1.35);
                    } else {
                        let base_step = if self.dial > 0 { 0.18 } else { 0.15 };
                        self.x = (1.0 + base_step * self.probe_aggressiveness.min(1.20))
                            .clamp(1.15, 1.30);
                    }
                    return self.decision();
                }
            }
        } else if self.probing_bw || self.probe_pending > 0 {
            self.steady_grow_rtts = 0;
            self.probing_bw = false;
            self.probe_pending = 0;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
            self.probe_bw_cooldown = if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                4
            } else {
                (3u16 << self.probe_fail_streak.min(3)).min(20) as u8
            };
            self.x = self.x.min(1.00);
        }

        // 3) SLOW LOOP (Live Residual ML v3 Micro-Compensation + SPSA 2D tuning)
        self.run_slow_loop(
            &obs,
            is_ultra_low_rtt,
            unqueued,
            p_eff,
            y_cap,
            y_analytic,
            cur_avg,
            cur_p95,
            u_now,
        );

        self.decision()
    }
}
