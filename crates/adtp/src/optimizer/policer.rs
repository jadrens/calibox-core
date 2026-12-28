//! Physical loss estimator (RFC 9265) and shallow-policer / token-bucket cliff classifier.

use super::OptPhase;
use super::bandwidth::{BandwidthEstimator, BwSampleReport};
use super::delay::DelaySnapshot;
use super::model::UtilityObservation;

#[derive(Clone, Copy, Debug)]
pub(super) struct PolicerReport {
    pub(super) total_pkts: u64,
    pub(super) instant_loss: f64,
    pub(super) wire_load: f64,
    pub(super) policer_cliff: bool,
    pub(super) raw_wall_cliff: bool,
    pub(super) startup_overrun: bool,
    pub(super) cold_start_ceiling_hit: bool,
}

#[derive(Clone, Debug)]
pub(super) struct LossPolicerModel {
    pub(super) p_fast: f64,
    pub(super) p_slow: f64,
    pub(super) p_base: f64,
    pub(super) l_burst: f64,
    pub(super) clean_rtts: u32,
    pub(super) clean_pkts: u64,
    pub(super) recent_lost: f64,
    pub(super) startup_loss_random: bool,
    pub(super) startup_min_loss: Option<f64>,
    pub(super) startup_sampled_pkts: u64,
    pub(super) startup_lost_pkts: u64,
    pub(super) w_max_ratio: Option<f64>,
    pub(super) overload_slope: f64,
    pub(super) policer_cooldown: u8,
    pub(super) policer_bw_cap_bps: Option<f64>,
    pub(super) policer_cap_rtts: u16,
    pub(super) wmax_cap_rtts: u16,
    pub(super) below_cap_loss_rtts: u8,
    pub(super) prev_rtt_x: f64,
    pub(super) prev_rtt_wire_load: f64,
    pub(super) prev_rtt_was_cold_start: bool,
}

impl LossPolicerModel {
    pub(super) fn new() -> Self {
        Self {
            p_fast: 0.0,
            p_slow: 0.0,
            p_base: 0.0,
            l_burst: 1.0,
            clean_rtts: 0,
            clean_pkts: 0,
            recent_lost: 0.0,
            startup_loss_random: false,
            startup_min_loss: None,
            startup_sampled_pkts: 0,
            startup_lost_pkts: 0,
            w_max_ratio: None,
            overload_slope: 0.0,
            policer_cooldown: 0,
            policer_bw_cap_bps: None,
            policer_cap_rtts: 0,
            wmax_cap_rtts: 0,
            below_cap_loss_rtts: 0,
            prev_rtt_x: 1.0,
            prev_rtt_wire_load: 1.0,
            prev_rtt_was_cold_start: false,
        }
    }

    pub(super) fn clear_caps(&mut self) {
        self.w_max_ratio = None;
        self.wmax_cap_rtts = 0;
        self.overload_slope = 0.0;
        self.policer_bw_cap_bps = None;
        self.policer_cap_rtts = 0;
        self.policer_cooldown = 0;
        self.below_cap_loss_rtts = 0;
    }

    #[inline]
    pub(super) fn base_p(&self) -> f64 {
        self.p_base
            .max(self.p_slow * 0.90)
            .max(if self.startup_loss_random {
                self.startup_min_loss.unwrap_or(0.0)
            } else {
                0.0
            })
    }

    #[inline]
    pub(super) fn p_comp(&self) -> f64 {
        self.p_base.max(self.p_slow * 0.92).min(0.50)
    }

    #[inline]
    pub(super) fn effective_loss(&self) -> f64 {
        if self.clean_rtts >= 2 && self.p_fast < 0.0005 && self.p_slow < 0.001 {
            0.0
        } else if self.w_max_ratio.is_some() && self.p_base < 0.015 {
            self.p_base
        } else {
            self.p_fast.max(self.p_slow)
        }
    }

    #[inline]
    pub(super) fn loss_curve(&self, wire_load: f64) -> f64 {
        let overload = if let Some(w_max) = self.w_max_ratio {
            self.overload_slope * (wire_load - w_max).max(0.0)
        } else {
            0.0
        };
        (self.p_base + overload).clamp(0.0, 0.80)
    }

    #[inline]
    pub(super) fn on_spurious_losses(&mut self, count: u64) -> bool {
        if count == 0 {
            return false;
        }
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
            return true;
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe_loss_and_detect_cliff(
        &mut self,
        obs: &UtilityObservation,
        delay: &DelaySnapshot,
        d0_us: f64,
        bwr: &BwSampleReport,
        has_bw_sample: bool,
        v2: bool,
        raw_app_lim: bool,
        phase: OptPhase,
        rtt_count: u64,
        cur_x: f64,
        cur_y: f64,
        sent_y: f64,
        probing_bw: bool,
        probe_pending: u8,
        resuming_from_cache: bool,
    ) -> PolicerReport {
        let total_pkts = obs.phys_received + obs.phys_lost;
        let instant_loss = if total_pkts > 0 {
            obs.phys_lost as f64 / total_pkts as f64
        } else {
            0.0
        };
        let pushed_x = if raw_app_lim { cur_x.min(1.0) } else { cur_x };
        let wire_load = pushed_x * (1.0 + cur_y);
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
        self.prev_rtt_was_cold_start = phase == OptPhase::ColdStart;

        let bw_collapsed = bwr.rate_sample > 1000.0 && bwr.rate_sample < bwr.prev_bw * 0.65;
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
        let throughput_capped = !bwr.rate_growing
            && (bwr.prev_smoothed_raw <= 1_000.0
                || bwr.raw_rate_sample <= bwr.prev_smoothed_raw * 1.05);
        let clean_history = self.clean_rtts >= 2 && base_loss_ref < 0.010;
        let shallow_q_cap_us = (8_000.0_f64).max(0.14 * d0_us).min(18_000.0);
        let cold_burst_clustered = phase == OptPhase::ColdStart
            && delay.instant_q_us < 4_500.0
            && delay.eff_q_us < 4_000.0
            && obs.burst_len > 1.32 / (1.0 - instant_loss.min(0.75));
        let base_cliff = !delay.is_ultra_low_rtt
            && !raw_app_lim
            && !delay.is_high_jitter
            && !cold_burst_clustered
            && has_bw_sample
            && rtt_count >= 3
            && bwr.prev_bw >= 1_200_000.0
            && delay.eff_q_us < shallow_q_cap_us
            && delay.raw_excess_us < shallow_q_cap_us + delay.base_deadband_us
            && ((clean_history
                && (((throughput_capped || prev_overpushed)
                    && eff_pushed_x > 1.10
                    && instant_loss > 0.06)
                    || ((phase == OptPhase::ColdStart || was_cold_start_prev)
                        && throughput_capped
                        && eff_wire_load > 1.30
                        && instant_loss > 0.045)))
                || (phase == OptPhase::Steady
                    && base_loss_ref < 0.012
                    && (((throughput_capped || prev_overpushed)
                        && eff_pushed_x > 1.10
                        && instant_loss > 0.06)
                        || (bw_collapsed && eff_pushed_x > 1.03 && instant_loss > 0.10)
                        || (self.w_max_ratio.is_some()
                            && throughput_capped
                            && eff_pushed_x > 1.02
                            && instant_loss > 0.04))));
        let raw_wall_cliff = !delay.is_ultra_low_rtt
            && !raw_app_lim
            && !delay.is_high_jitter
            && phase == OptPhase::Steady
            && has_bw_sample
            && rtt_count >= 3
            && self.l_burst < 1.55
            && obs.burst_len < 1.45
            && delay.eff_q_us < 4_500.0
            && delay.raw_excess_us < (8_000.0_f64).max(delay.base_deadband_us * 1.5)
            && eff_pushed_x > 1.12
            && self.startup_min_loss.is_some_and(|m| m < 0.045)
            && base_loss_ref < 0.045
            && instant_loss > (base_loss_ref * 3.0 + 0.08).max(0.14)
            && !bwr.rate_growing
            && bwr.prev_smoothed_raw > 1_200_000.0
            && bwr.raw_rate_sample <= bwr.prev_smoothed_raw * 1.03;
        let startup_overrun = v2
            && phase == OptPhase::ColdStart
            && !has_bw_sample
            && !resuming_from_cache
            && !delay.is_ultra_low_rtt
            && !delay.is_high_jitter
            && clean_history
            && self.clean_pkts >= 128
            && delay.unqueued
            && delay.instant_q_us < 4_500.0
            && obs.phys_received >= 128
            && instant_loss >= 0.50
            && obs.burst_len >= 4.0
            && obs.delivery_rate_bps >= 1_200_000.0;
        let policer_cliff = base_cliff || raw_wall_cliff || startup_overrun;

        let startup_random_high = delay.eff_q_us < 4_000.0
            && bwr.rate_growing
            && (self.p_base >= 0.015
                || self.l_burst >= 1.8
                || self.startup_min_loss.is_some_and(|m| m >= 0.02));
        let cold_start_ceiling_hit = !delay.is_ultra_low_rtt
            && !raw_app_lim
            && !startup_random_high
            && (phase == OptPhase::ColdStart || was_cold_start_prev)
            && rtt_count >= 3
            && total_pkts >= 48
            && bwr.prev_bw >= 1_200_000.0
            && eff_wire_load > 1.25
            && instant_loss > (self.p_base * 2.5 + 0.08).max(0.12);

        if obs.phys_lost == 0 && obs.rank_deficit == 0 {
            self.below_cap_loss_rtts = 0;
            self.clean_rtts = self.clean_rtts.saturating_add(1);
            if raw_app_lim {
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
            if !policer_cliff && self.policer_cooldown < 5 {
                let loss_for_fec = if cold_start_ceiling_hit {
                    self.p_base.max(0.01)
                } else if !delay.is_ultra_low_rtt
                    && delay.eff_q_us < 8_000.0
                    && (!bwr.rate_growing || prev_overpushed)
                    && eff_pushed_x > 1.12
                    && bwr.prev_bw >= 1_200_000.0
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
                    let cruising =
                        !probing_bw && probe_pending == 0 && !prev_overpushed && pushed_x <= 1.03;
                    if cruising && delay.unqueued && !delay.is_high_jitter && instant_loss >= 0.035
                    {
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
                                .is_none_or(|cap| bwr.raw_rate_sample < cap * 0.92);
                        if self.p_base >= 0.022 || below_cap_burst {
                            self.clear_caps();
                        }
                    }
                    if self.below_cap_loss_rtts >= 2 {
                        self.clear_caps();
                    }
                } else if (eff_pushed_x <= 1.08
                    || (phase == OptPhase::ColdStart
                        && !cold_start_ceiling_hit
                        && bwr.prev_bw < 1_500_000.0))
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

        PolicerReport {
            total_pkts,
            instant_loss,
            wire_load,
            policer_cliff,
            raw_wall_cliff,
            startup_overrun,
            cold_start_ceiling_hit,
        }
    }

    pub(super) fn apply_cliff(
        &mut self,
        obs: &UtilityObservation,
        bw: &mut BandwidthEstimator,
        bwr: &BwSampleReport,
        report: &PolicerReport,
        cur_y: &mut f64,
    ) {
        if report.raw_wall_cliff {
            self.p_base *= 0.25;
            self.p_slow *= 0.35;
            self.p_fast *= 0.35;
        }
        if bwr.rate_sample > 1000.0 {
            let base_delivery = if bwr.raw_rate_sample > 1000.0 {
                bwr.raw_rate_sample
            } else {
                bwr.rate_sample
            };
            let cap = if report.startup_overrun {
                bw.push_sample(obs.delivery_rate_bps);
                bw.g_max_bps = obs.delivery_rate_bps;
                bw.has_bw_sample = true;
                obs.delivery_rate_bps * 0.992
            } else {
                (base_delivery * 0.992).max(bwr.prev_bw * 0.85)
            };
            bw.clamp_window(cap);
            self.policer_bw_cap_bps = Some(cap);
            self.policer_cap_rtts = 40;
        }
        let learned_wmax = (report.wire_load * 0.94).clamp(0.98, 1.25);
        self.w_max_ratio = Some(
            self.w_max_ratio
                .map_or(learned_wmax, |cur| 0.5 * cur + 0.5 * learned_wmax),
        );
        self.wmax_cap_rtts = 48;
        self.below_cap_loss_rtts = 0;
        self.overload_slope = self
            .overload_slope
            .max((report.instant_loss / 0.15).clamp(1.0, 4.0));
        *cur_y = if self.p_base < 0.015 {
            0.0
        } else {
            (*cur_y * 0.40).min(0.10)
        };
        self.policer_cooldown = 6;
    }

    pub(super) fn tick_timers_and_probe_lift(
        &mut self,
        bw: &mut BandwidthEstimator,
        bwr: &BwSampleReport,
        delay: &DelaySnapshot,
        raw_app_lim: bool,
    ) {
        if self.policer_cooldown > 0 {
            self.policer_cooldown -= 1;
        }
        if self.policer_cap_rtts > 0 {
            self.policer_cap_rtts -= 1;
            if let Some(cap) = self.policer_bw_cap_bps
                && self.clean_rtts >= 2
                && delay.unqueued
            {
                if bwr.rate_sample > cap * 1.06 {
                    self.policer_bw_cap_bps = None;
                    self.policer_cap_rtts = 0;
                } else if cap < bw.g_max_bps * 0.75 {
                    let lifted = (cap * 1.35).min(bw.g_max_bps);
                    self.policer_bw_cap_bps = Some(lifted);
                    bw.bw_est_bps = bw.bw_est_bps.max(lifted);
                } else if self.clean_rtts.is_multiple_of(6) {
                    let nudged = cap * 1.015;
                    self.policer_bw_cap_bps = Some(nudged);
                    bw.bw_est_bps = bw.bw_est_bps.max(nudged);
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
                && delay.unqueued
                && !delay.is_high_jitter
                && !raw_app_lim
                && bwr.rate_sample > bwr.prev_bw.max(bw.g_max_bps) * 1.08;
            if self.wmax_cap_rtts == 0 || unqueued_clean_lift {
                self.clear_caps();
            }
        } else {
            self.wmax_cap_rtts = 0;
            self.below_cap_loss_rtts = 0;
        }
    }
}
