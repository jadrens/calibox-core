//! Delay, jitter, route-shift, and controllable-queue estimation for `UtilityOptimizer`.

use std::collections::VecDeque;

use super::OBS_WINDOW_MAX_US;
use super::model::{ULTRA_LOW_RTT_US, UtilityObservation, delay_deadband_us};

#[derive(Clone, Copy, Debug)]
pub(super) struct DelaySnapshot {
    pub(super) cur_avg: f64,
    pub(super) cur_p95: f64,
    pub(super) is_ultra_low_rtt: bool,
    pub(super) is_high_jitter: bool,
    pub(super) base_deadband_us: f64,
    pub(super) adaptive_deadband_us: f64,
    pub(super) standing_rtt_us: f64,
    pub(super) recent_shift_us: f64,
    pub(super) raw_excess_us: f64,
    pub(super) exo_us: f64,
    pub(super) standing_q_us: f64,
    pub(super) eff_q_us: f64,
    pub(super) standing_excess_us: f64,
    pub(super) instant_q_us: f64,
    pub(super) unqueued: bool,
}

#[derive(Clone, Debug)]
pub(super) struct DelayEstimator {
    pub(super) d0_us: f64,
    pub(super) d_avg_us: f64,
    pub(super) d_p95_us: f64,
    pub(super) rtt_window: VecDeque<f64>,
    pub(super) recent_rtts: VecDeque<f64>,
    pub(super) jitter_spread_ema_us: f64,
    pub(super) has_min_rtt: bool,
    pub(super) latest_srtt_us: f64,
    pub(super) latest_startup_rtt_us: f64,
    pub(super) probe_rtt_rtts: u8,
    pub(super) exo_delay_us: f64,
    pub(super) exo_filter: bool,
    pub(super) drain_rtts: u8,
    pub(super) drain_budget_us: f64,
    pub(super) drain_sent_bps: f64,
    pub(super) drain_rate_bps: f64,
    pub(super) drain_min_excess_us: f64,
    pub(super) d0_win_curr_min: f64,
    pub(super) d0_win_prev_min: f64,
    pub(super) d0_win_rtts: u16,
    pub(super) last_high_jitter: bool,
    pub(super) last_unqueued: bool,
}

impl DelayEstimator {
    pub(super) fn new() -> Self {
        Self {
            d0_us: 20_000.0,
            d_avg_us: 20_000.0,
            d_p95_us: 20_000.0,
            rtt_window: VecDeque::with_capacity(64),
            recent_rtts: VecDeque::with_capacity(4),
            jitter_spread_ema_us: 0.0,
            has_min_rtt: false,
            latest_srtt_us: 0.0,
            latest_startup_rtt_us: 0.0,
            probe_rtt_rtts: 0,
            exo_delay_us: 0.0,
            exo_filter: true,
            drain_rtts: 0,
            drain_budget_us: 0.0,
            drain_sent_bps: 0.0,
            drain_rate_bps: 0.0,
            drain_min_excess_us: f64::MAX,
            d0_win_curr_min: f64::INFINITY,
            d0_win_prev_min: f64::INFINITY,
            d0_win_rtts: 0,
            last_high_jitter: false,
            last_unqueued: true,
        }
    }

    #[inline]
    pub(super) fn is_ultra_low_rtt(&self, rtt_count: u64) -> bool {
        (rtt_count > 0 || self.has_min_rtt) && self.d0_us < ULTRA_LOW_RTT_US
    }

    pub(super) fn observe_min_rtt(&mut self, min_rtt_us: f64, in_cold_start: bool, rtt_count: u64) {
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
            if in_cold_start || self.is_ultra_low_rtt(rtt_count) {
                self.d0_us = rtt;
                self.d0_win_curr_min = rtt;
                self.d0_win_prev_min = rtt;
                self.d0_win_rtts = 0;
            } else if self.probe_rtt_rtts == 0 {
                self.probe_rtt_rtts = 2;
            }
        }
    }

    #[inline]
    pub(super) fn observe_srtt(&mut self, srtt_us: f64) {
        if srtt_us.is_finite() && srtt_us > 0.0 {
            self.latest_srtt_us = srtt_us;
        }
    }

    pub(super) fn record_rtt_sample(&mut self, rtt_us: f64, rtt_count: u64) -> bool {
        let mut route_shifted = false;
        let rtt = rtt_us.max(200.0);
        if rtt_count == 0 {
            self.d0_us = rtt;
            self.d_avg_us = rtt;
            self.d_p95_us = rtt;
            self.has_min_rtt = true;
            self.d0_win_curr_min = rtt;
            self.d0_win_prev_min = rtt;
            self.d0_win_rtts = 1;
        } else {
            self.d0_win_curr_min = self.d0_win_curr_min.min(rtt);
            self.d0_win_rtts = self.d0_win_rtts.saturating_add(1);
            if self.d0_win_rtts >= 40 {
                let win_min = self.d0_win_curr_min.min(self.d0_win_prev_min);
                if win_min.is_finite() && win_min > self.d0_us * 1.15 + 3_000.0 {
                    self.d0_us = win_min;
                    route_shifted = true;
                }
                self.d0_win_prev_min = self.d0_win_curr_min;
                self.d0_win_curr_min = f64::INFINITY;
                self.d0_win_rtts = 0;
            }
            if rtt < self.d0_us {
                self.d0_us = rtt;
            } else {
                self.d0_us = self.d0_us * 0.999 + rtt * 0.001;
            }
        }
        if self.rtt_window.len() >= 48 {
            self.rtt_window.pop_front();
        }
        self.rtt_window.push_back(rtt);
        if self.recent_rtts.len() >= 3 {
            self.recent_rtts.pop_front();
        }
        self.recent_rtts.push_back(rtt);
        route_shifted
    }

    pub(super) fn recent_median_rtt_us(&self) -> f64 {
        match self.recent_rtts.len() {
            0 => self.d0_us,
            1 => self.recent_rtts[0],
            2 => self.recent_rtts[0].min(self.recent_rtts[1]),
            _ => {
                let mut v = [
                    self.recent_rtts[0],
                    self.recent_rtts[1],
                    self.recent_rtts[2],
                ];
                v.sort_by(|a, b| a.total_cmp(b));
                v[1]
            }
        }
    }

    pub(super) fn window_delay_stats(&self) -> (f64, f64, f64) {
        if self.rtt_window.is_empty() {
            return (self.d0_us, self.d0_us, self.d0_us);
        }
        let mut buf = [0.0_f64; 48];
        let mut n = 0usize;
        let mut sum = 0.0_f64;
        for &v in self.rtt_window.iter().take(48) {
            buf[n] = v;
            sum += v;
            n += 1;
        }
        let sorted = &mut buf[..n];
        sorted.sort_by(|a, b| a.total_cmp(b));
        let avg = sum / n as f64;
        let p50 = sorted[n / 2];
        let idx95 = ((n as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        (avg, p50, sorted[idx95])
    }

    pub(super) fn update(
        &mut self,
        obs: &UtilityObservation,
        rtt_count: u64,
        v2: bool,
    ) -> (DelaySnapshot, bool) {
        let mut route_shifted = self.record_rtt_sample(obs.rtt_us, rtt_count);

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

        let spread_sample = (win_p95 - win_p50).max(cur_p95 - cur_avg).max(0.0);
        if rtt_count <= 2 {
            self.jitter_spread_ema_us = spread_sample;
        } else {
            self.jitter_spread_ema_us = 0.80 * self.jitter_spread_ema_us + 0.20 * spread_sample;
        }

        let is_ultra_low_rtt = self.is_ultra_low_rtt(rtt_count);
        let base_deadband_us = delay_deadband_us(self.d0_us);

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

        let raw_excess_us = (standing_rtt_us - self.d0_us).max(0.0);
        if v2 && self.exo_filter {
            self.exo_delay_us = (self.exo_delay_us * 0.96).min(self.jitter_spread_ema_us * 0.75);
        }
        if raw_excess_us < self.exo_delay_us {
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
        let unqueued = eff_q_us < (4_000.0_f64).max(0.08 * self.d0_us);
        self.last_unqueued = unqueued;
        let standing_excess_us = (standing_rtt_us - self.d0_us - exo_us).max(0.0);
        let instant_q_us = (obs.rtt_us - self.d0_us - exo_us).max(0.0);

        if self.probe_rtt_rtts > 0 {
            if obs.rtt_us <= self.d0_us * 1.04 + 1_500.0 {
                self.d0_us = self.d0_us.min(obs.rtt_us.max(200.0));
                self.probe_rtt_rtts = 0;
            } else {
                self.probe_rtt_rtts -= 1;
                if self.probe_rtt_rtts == 0 {
                    self.d0_us = standing_rtt_us.min(obs.rtt_us).max(200.0);
                    self.d0_win_curr_min = self.d0_us;
                    self.d0_win_prev_min = self.d0_us;
                    self.d0_win_rtts = 0;
                    route_shifted = true;
                }
            }
        }

        (
            DelaySnapshot {
                cur_avg,
                cur_p95,
                is_ultra_low_rtt,
                is_high_jitter,
                base_deadband_us,
                adaptive_deadband_us,
                standing_rtt_us,
                recent_shift_us,
                raw_excess_us,
                exo_us,
                standing_q_us,
                eff_q_us,
                standing_excess_us,
                instant_q_us,
                unqueued,
            },
            route_shifted,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn step_drain_controllability_test(
        &mut self,
        v2: bool,
        delay_backoff: bool,
        congestive_loss_surge: bool,
        guardrail_triggered: bool,
        cur_x: f64,
        prev_bw: f64,
        raw_rate_sample: f64,
        standing_rtt_us: f64,
        raw_excess_us: f64,
    ) -> bool {
        if self.exo_filter
            && (!v2 || self.jitter_spread_ema_us > 8_000.0)
            && delay_backoff
            && !congestive_loss_surge
            && cur_x < 0.95
        {
            self.drain_rtts = self.drain_rtts.saturating_add(1);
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
                return true;
            }
        } else if !guardrail_triggered {
            self.reset_drain_test();
        }
        false
    }

    pub(super) fn reset_drain_test(&mut self) {
        self.drain_rtts = 0;
        self.drain_budget_us = 0.0;
        self.drain_sent_bps = 0.0;
        self.drain_rate_bps = 0.0;
        self.drain_min_excess_us = f64::MAX;
    }
}
