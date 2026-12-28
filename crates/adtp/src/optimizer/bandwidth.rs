//! Bottleneck capacity estimator (`BandwidthEstimator`): 12-RTT sliding max-filter,
//! unified continuous random-loss compensation, and congestive capacity-drop decay.

use super::delay::DelaySnapshot;
use super::model::UtilityObservation;
use super::policer::LossPolicerModel;

#[derive(Clone, Copy, Debug)]
pub(super) struct BwSampleReport {
    pub(super) prev_bw: f64,
    pub(super) prev_smoothed_raw: f64,
    pub(super) raw_rate_sample: f64,
    pub(super) rate_sample: f64,
    pub(super) p_comp: f64,
    pub(super) base_p: f64,
    pub(super) rate_growing: bool,
}

#[derive(Clone, Debug)]
pub(super) struct BandwidthEstimator {
    pub(super) has_bw_sample: bool,
    pub(super) g_max_bps: f64,
    pub(super) bw_est_bps: f64,
    pub(super) bw_window: [f64; 12],
    pub(super) bw_window_idx: usize,
    pub(super) low_bw_rtts: u8,
    pub(super) smoothed_raw_rate_bps: f64,
    pub(super) last_goodput_bps: f64,
    pub(super) stable_rtts: u8,
}

impl BandwidthEstimator {
    pub(super) fn new() -> Self {
        Self {
            has_bw_sample: false,
            g_max_bps: 16.0 * 1024.0 * 1024.0,
            bw_est_bps: 16.0 * 1024.0 * 1024.0,
            bw_window: [0.0; 12],
            bw_window_idx: 0,
            low_bw_rtts: 0,
            smoothed_raw_rate_bps: 0.0,
            last_goodput_bps: 0.0,
            stable_rtts: 0,
        }
    }

    #[inline]
    pub(super) fn push_sample(&mut self, bw: f64) {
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
    pub(super) fn clamp_window(&mut self, ceiling: f64) {
        self.bw_est_bps = self.bw_est_bps.min(ceiling);
        for slot in &mut self.bw_window {
            if *slot > ceiling {
                *slot = ceiling;
            }
        }
    }

    #[inline]
    pub(super) fn seed(&mut self, seeded_bw: f64, g_max: f64) {
        self.bw_est_bps = seeded_bw;
        self.g_max_bps = g_max;
        self.bw_window = [0.0; 12];
        self.bw_window[0] = seeded_bw;
        self.bw_window_idx = 1;
        self.has_bw_sample = true;
        self.low_bw_rtts = 0;
    }

    #[allow(clippy::too_many_arguments)]
    fn compensate_random_loss(
        &self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        d0_us: f64,
        policer: &LossPolicerModel,
        v2: bool,
        in_cold_start: bool,
        probing_bw: bool,
        probe_pending: u8,
        rtt_count: u64,
        raw_rate_sample: f64,
        loss_pre: f64,
        base_p: f64,
        p_comp: f64,
    ) -> f64 {
        let cold_loss_ok = policer.startup_min_loss.is_none_or(|m| m >= 0.015)
            || (obs.burst_len >= 3.0 && delay.instant_q_us < 4_500.0);
        if v2
            && policer.policer_cooldown == 0
            && policer.w_max_ratio.is_none()
            && loss_pre > 0.0
            && loss_pre < 0.60
        {
            if in_cold_start
                && cold_loss_ok
                && delay.raw_excess_us < 5_000.0
                && delay.instant_q_us < 6_000.0
                && !delay.is_high_jitter
            {
                let max_comp = (base_p * 1.25 + 0.04)
                    .max(if rtt_count <= 2 { 0.35 } else { 0.0 })
                    .min(0.45);
                let comp = loss_pre.min(max_comp);
                raw_rate_sample / (1.0 - comp)
            } else if delay.unqueued && base_p >= 0.005 && (!delay.is_high_jitter || base_p >= 0.03)
            {
                if base_p >= 0.08 {
                    let direct_sample = raw_rate_sample / (1.0 - loss_pre.min(p_comp));
                    if !probing_bw && probe_pending == 0 && self.smoothed_raw_rate_bps > 1000.0 {
                        let capped_cruise = raw_rate_sample.min(self.smoothed_raw_rate_bps * 1.015)
                            / (1.0 - p_comp);
                        capped_cruise.max(direct_sample)
                    } else {
                        (raw_rate_sample / (1.0 - p_comp)).max(direct_sample)
                    }
                } else {
                    let hi_comp = (p_comp * 1.15 + 0.015).min(0.50);
                    let comp = loss_pre
                        .clamp(p_comp * 0.85, hi_comp)
                        .min(loss_pre.max(p_comp));
                    raw_rate_sample / (1.0 - comp)
                }
            } else if base_p >= 0.008 && delay.raw_excess_us <= (15_000.0_f64).max(0.15 * d0_us) {
                let comp = loss_pre.min(p_comp);
                raw_rate_sample / (1.0 - comp)
            } else if delay.unqueued
                && loss_pre < 0.10
                && delay.raw_excess_us < 3_500.0
                && delay.instant_q_us < 4_500.0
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
        } else if !v2 && delay.unqueued && loss_pre > 0.0 && loss_pre < 0.18 {
            let comp = if loss_pre <= 0.10 {
                loss_pre
            } else {
                0.10 * ((0.18 - loss_pre) / 0.08)
            };
            raw_rate_sample / (1.0 - comp)
        } else {
            raw_rate_sample
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn update(
        &mut self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        d0_us: f64,
        exo_filter: bool,
        policer: &LossPolicerModel,
        v2: bool,
        in_cold_start: bool,
        probing_bw: bool,
        probe_pending: u8,
        cur_x: f64,
        resuming_from_cache: bool,
        non_limited_window: bool,
        sustained_real_queue_exit: bool,
        rtt_count: u64,
    ) -> BwSampleReport {
        let prev_bw = self.bw_est_bps;
        let total_pkts_pre = obs.phys_received + obs.phys_lost;
        let loss_pre = if total_pkts_pre > 0 {
            obs.phys_lost as f64 / total_pkts_pre as f64
        } else {
            0.0
        };
        let raw_rate_sample = obs.delivery_rate_bps.max(obs.goodput_bps);
        let prev_smoothed_raw = self.smoothed_raw_rate_bps;
        if non_limited_window && raw_rate_sample > 1000.0 {
            self.smoothed_raw_rate_bps = if self.smoothed_raw_rate_bps <= 1000.0
                || in_cold_start
                || probing_bw
                || probe_pending > 0
            {
                raw_rate_sample
            } else {
                0.50 * self.smoothed_raw_rate_bps + 0.50 * raw_rate_sample
            };
        }

        let base_p = policer.base_p();
        let p_comp = policer.p_comp();
        let rate_sample = self.compensate_random_loss(
            obs,
            delay,
            d0_us,
            policer,
            v2,
            in_cold_start,
            probing_bw,
            probe_pending,
            rtt_count,
            raw_rate_sample,
            loss_pre,
            base_p,
            p_comp,
        );

        let queue_limit = (d0_us * 0.25).clamp(2_000.0, 10_000.0);
        if !delay.is_high_jitter
            && !resuming_from_cache
            && policer.policer_cooldown == 0
            && obs.phys_lost == 0
            && obs.rank_deficit == 0
            && obs.phys_received >= 16
            && obs.goodput_bps >= prev_bw * 0.80
            && raw_rate_sample <= prev_bw * 1.15
            && delay.recent_shift_us <= queue_limit
            && obs.rtt_us <= d0_us + queue_limit * 1.5
        {
            self.stable_rtts = self.stable_rtts.saturating_add(1);
        } else {
            self.stable_rtts = 0;
        }

        let rate_growing = !self.has_bw_sample || rate_sample > prev_bw * 1.05;
        if rate_sample > 1000.0 {
            if !non_limited_window && !sustained_real_queue_exit && !delay.is_ultra_low_rtt {
                if self.has_bw_sample {
                    if rate_sample > self.bw_est_bps {
                        self.push_sample(rate_sample);
                        self.g_max_bps = self.g_max_bps.max(rate_sample);
                    }
                } else if rate_sample > self.bw_est_bps {
                    self.bw_est_bps = rate_sample;
                    self.g_max_bps = self.g_max_bps.max(rate_sample);
                }
            } else if !self.has_bw_sample {
                self.bw_window = [0.0; 12];
                self.push_sample(rate_sample);
                self.g_max_bps = rate_sample;
                self.has_bw_sample = true;
                self.low_bw_rtts = 0;
            } else {
                if rate_sample >= self.bw_est_bps {
                    self.low_bw_rtts = 0;
                    self.push_sample(rate_sample);
                } else if !delay.is_ultra_low_rtt
                    && !probing_bw
                    && (cur_x >= 0.90 || !delay.unqueued)
                {
                    let exp_phys_bw = if v2 {
                        self.bw_est_bps * cur_x.clamp(0.65, 1.0) * (1.0 - p_comp.min(0.50))
                    } else {
                        self.bw_est_bps
                    };
                    let drop_cond = if v2 {
                        !delay.is_high_jitter
                            && raw_rate_sample < exp_phys_bw * 0.65
                            && (loss_pre > p_comp * 1.6 + 0.08 || delay.eff_q_us > 15_000.0)
                    } else {
                        raw_rate_sample < self.bw_est_bps * 0.65
                            && (loss_pre > 0.08 || delay.eff_q_us > 5_000.0)
                    };
                    if drop_cond {
                        self.low_bw_rtts = self.low_bw_rtts.saturating_add(1);
                        let trigger = if v2 {
                            self.low_bw_rtts >= 2
                                || (self.low_bw_rtts >= 1
                                    && delay.eff_q_us > 25_000.0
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
                            self.clamp_window(lowered);
                        }
                    } else {
                        self.low_bw_rtts = 0;
                        let in_deep_backoff = (exo_filter || v2) && cur_x < 0.92;
                        if (cur_x >= 1.00 && policer.prev_rtt_x >= 1.00)
                            || (!delay.unqueued
                                && (!in_deep_backoff
                                    || raw_rate_sample < 0.94 * cur_x * self.bw_est_bps))
                        {
                            self.push_sample(rate_sample);
                        }
                    }
                } else {
                    self.low_bw_rtts = 0;
                }
                if rate_sample > self.g_max_bps {
                    self.g_max_bps = rate_sample;
                } else if !delay.is_ultra_low_rtt && (cur_x >= 1.02 || !delay.unqueued) {
                    self.g_max_bps = self.g_max_bps * 0.997 + rate_sample * 0.003;
                }
            }
        }

        BwSampleReport {
            prev_bw,
            prev_smoothed_raw,
            raw_rate_sample,
            rate_sample,
            p_comp,
            base_p,
            rate_growing,
        }
    }
}
