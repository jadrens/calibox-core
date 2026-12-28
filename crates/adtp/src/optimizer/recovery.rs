//! Traffic classification (`TrafficController`), ARQ-only rent-or-buy switch for backlogged
//! streams, sparse datagram `RepairBudget`, and `recovery_model` integration.

use crate::clock::Instant;
use crate::config::RecoveryPolicy;
use crate::recovery_model::{self, PriceBandit, RecoveryInput, RecoveryPlan};

use super::UtilityOptimizer;
use super::model::{analytic_redundancy, dial_redundancy_cap};

const RENT_FACTOR: f64 = 2.0;
pub(crate) const MAX_DATAGRAM_REPAIRS: f64 = 4.0;
const DATAGRAM_REPAIR_LOAD: f64 = 0.1;
const DATAGRAM_REPAIR_FLOOR: f64 = 500_000.0;
const DATAGRAM_FIT_RATE: f64 = 200.0;

#[derive(Clone, Copy, Debug)]
pub(super) struct RepairBudget {
    rate: f64,
    growth: f64,
}

impl Default for RepairBudget {
    fn default() -> Self {
        Self {
            rate: 150_000.0,
            growth: Self::FAST,
        }
    }
}

impl RepairBudget {
    const FAST: f64 = 1.15;
    const SLOW: f64 = 1.005;
    const MIN: f64 = 5_000.0;

    #[cfg(test)]
    pub(super) fn with_rate(rate: f64) -> Self {
        Self {
            rate,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn rate(&self) -> f64 {
        self.rate
    }

    pub(super) fn update(&mut self, used: f64, queued: bool) {
        if queued {
            self.rate = (self.rate.min(used) * 0.7).max(Self::MIN);
            self.growth = Self::SLOW;
        } else if used >= 0.8 * self.rate {
            self.rate = (self.rate * self.growth).min(1e9);
            self.growth = (self.growth * 1.0005).min(Self::FAST);
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct TrafficController {
    pub(super) recovery: RecoveryPolicy,
    pub(super) overhead_price: f64,
    pub(super) app_limited_ema: f64,
    pub(super) traffic_start: Option<Instant>,
    pub(super) traffic_pkts: u64,
    pub(super) short_pkts: u32,
    pub(super) thin_ema: f64,
    pub(super) busy_secs: f64,
    pub(super) traffic_bytes: u64,
    pub(super) src_byte_rate: f64,
    pub(super) traffic_path_limited: bool,
    pub(super) src_pkt_rate: f64,
    pub(super) last_datagram_at: Option<Instant>,
    pub(super) datagram_repairs: RepairBudget,
    pub(super) plan: RecoveryPlan,
    pub(super) bandit: PriceBandit,
    pub(super) interval_app_limited: bool,
    pub(super) interval_fc_limited: bool,
    pub(super) last_app_limited: bool,
}

impl TrafficController {
    pub(super) fn new() -> Self {
        Self {
            recovery: RecoveryPolicy::default(),
            overhead_price: 0.25,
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
            last_datagram_at: None,
            datagram_repairs: RepairBudget::default(),
            plan: RecoveryPlan::ARQ_ONLY,
            bandit: PriceBandit::new(),
            interval_app_limited: false,
            interval_fc_limited: false,
            last_app_limited: false,
        }
    }
}

impl UtilityOptimizer {
    pub fn set_recovery(&mut self, policy: RecoveryPolicy, overhead_price: f64, exo_filter: bool) {
        self.traffic.recovery = policy;
        self.traffic.overhead_price = overhead_price.clamp(0.0, 100.0);
        self.delay.exo_filter = exo_filter;
    }

    pub fn on_traffic_sample(
        &mut self,
        now: Instant,
        packets: u64,
        bytes: u64,
        path_limited: bool,
    ) -> bool {
        let Some(start) = self.traffic.traffic_start else {
            self.traffic.traffic_start = Some(now);
            return false;
        };
        self.traffic.traffic_pkts += packets;
        self.traffic.traffic_bytes += bytes;
        self.traffic.traffic_path_limited |= path_limited;
        let window_us = (2.0 * self.delay.d0_us).clamp(100_000.0, 1_000_000.0);
        let dt = now.saturating_duration_since(start).as_secs_f64();
        let v2 = self.traffic.recovery != RecoveryPolicy::Legacy;
        if v2 && dt * 1_000_000.0 > (2.5 * window_us).max(500_000.0) {
            self.traffic.traffic_start = Some(now);
            self.traffic.traffic_pkts = 0;
            self.traffic.traffic_bytes = 0;
            self.traffic.short_pkts = 0;
            self.traffic.traffic_path_limited = false;
            self.traffic.busy_secs = 0.0;
            return false;
        }
        if dt * 1_000_000.0 < window_us {
            return false;
        }
        let before = (
            self.traffic.plan.y,
            self.traffic.plan.block,
            self.repair_share(),
        );
        let flag = if self.traffic.traffic_path_limited {
            0.0
        } else {
            1.0
        };
        self.traffic.app_limited_ema = 0.7 * self.traffic.app_limited_ema + 0.3 * flag;
        if self.traffic.app_limited_ema < 0.5 {
            self.traffic.busy_secs += dt;
        } else {
            self.traffic.busy_secs = 0.0;
        }
        let rate = self.traffic.traffic_pkts as f64 / dt;
        self.traffic.src_pkt_rate = if self.traffic.src_pkt_rate <= 0.0 {
            rate
        } else {
            0.7 * self.traffic.src_pkt_rate + 0.3 * rate
        };
        self.traffic.traffic_start = Some(now);
        let byte_rate = self.traffic.traffic_bytes as f64 / dt;
        self.traffic.src_byte_rate = 0.7 * self.traffic.src_byte_rate + 0.3 * byte_rate;
        let thin = if self.traffic.short_pkts >= 2 {
            1.0
        } else {
            0.0
        };
        self.traffic.thin_ema = 0.7 * self.traffic.thin_ema + 0.3 * thin;
        self.traffic.short_pkts = 0;
        self.traffic.traffic_pkts = 0;
        self.traffic.traffic_bytes = 0;
        self.traffic.traffic_path_limited = false;
        if self.datagrams_in_last_window() {
            let used = self.repair_share() * self.traffic.src_byte_rate;
            let queued = self.delay.recent_median_rtt_us()
                > self.delay.d0_us + (self.delay.d0_us / 20.0).max(5_000.0);
            self.traffic.datagram_repairs.update(used, queued);
        }
        self.refresh_plan();
        (before.0 - self.traffic.plan.y).abs() >= 0.005
            || before.1 != self.traffic.plan.block
            || (before.2 - self.repair_share()).abs() >= 0.02
    }

    pub fn on_short_data_packet(&mut self) {
        self.traffic.short_pkts = self.traffic.short_pkts.saturating_add(1);
    }

    pub fn note_datagram_sent(&mut self, now: Instant) {
        self.traffic.last_datagram_at = Some(now);
    }

    #[inline]
    pub fn datagrams_recently_active(&self, now: Instant) -> bool {
        self.traffic
            .last_datagram_at
            .is_some_and(|t| now.saturating_duration_since(t) < std::time::Duration::from_secs(1))
    }

    pub fn hint_asymmetric_rx_loss(&mut self, rx_loss: f64) {
        if !rx_loss.is_finite() || rx_loss < 0.01 {
            return;
        }
        if (self.traffic.last_app_limited || self.traffic.app_limited_ema >= 0.5)
            && self.rtt_count <= 4
            && self.policer.policer_cooldown == 0
            && self.policer.w_max_ratio.is_none()
            && self.effective_loss() < 0.01
        {
            let seeded = rx_loss.clamp(0.01, 0.15);
            self.policer.p_fast = self.policer.p_fast.max(seeded);
            self.policer.p_slow = self.policer.p_slow.max(seeded * 0.8);
            self.y = analytic_redundancy(
                self.effective_loss(),
                self.policer.l_burst,
                self.window_k,
                self.dial,
            );
            self.refresh_plan();
        }
    }

    pub fn set_interval_app_limited(&mut self, app_limited: bool) {
        self.traffic.interval_app_limited = app_limited;
    }

    pub fn set_interval_fc_limited(&mut self, fc_limited: bool) {
        self.traffic.interval_fc_limited = fc_limited;
    }

    #[inline]
    pub fn is_legacy(&self) -> bool {
        self.traffic.recovery == RecoveryPolicy::Legacy
    }

    pub fn repair_share(&self) -> f64 {
        let y = self.decision().y;
        if y <= 0.0 || !self.traffic.last_app_limited || !self.delay.last_unqueued {
            return y;
        }
        let p = self.effective_loss().min(0.5);
        let needed = 1.25 * p / (1.0 - p) + 0.02;
        let base = y.max(needed.min(dial_redundancy_cap(self.dial)));
        if self.dial <= 0
            && self.policer.l_burst >= 2.2
            && self.traffic.src_pkt_rate >= 20.0
            && (!self.bw.has_bw_sample || self.traffic.src_byte_rate < 0.25 * self.bw.bw_est_bps)
        {
            let burst_share = ((self.policer.l_burst * 1.05) / (0.042 * self.traffic.src_pkt_rate))
                .clamp(0.0, 0.58);
            return base.max(burst_share).max(self.datagram_repair_share(p));
        }
        base.max(self.datagram_repair_share(p))
    }

    fn datagram_repair_share(&self, p: f64) -> f64 {
        if self.dial >= 50
            || p < 0.005
            || self.traffic.recovery == RecoveryPolicy::Legacy
            || self.policer.policer_cooldown > 0
            || self.policer.w_max_ratio.is_some()
            || self.traffic.src_pkt_rate <= 0.0
            || self.traffic.src_byte_rate <= 0.0
            || !self.datagrams_in_last_window()
        {
            return 0.0;
        }
        let odds = p / (1.0 - p);
        let sparse = (DATAGRAM_FIT_RATE / self.traffic.src_pkt_rate).min(1.5);
        let dial = f64::from(self.dial);
        let weight = if dial > 0.0 {
            1.0 - dial / 50.0
        } else {
            1.0 - dial / 200.0
        };
        let base = 0.75 * (p / 0.03).min(1.0);
        let wanted = 1.25 * odds + (base + 3.35 * odds) * sparse * weight;
        let spare = (DATAGRAM_REPAIR_LOAD * self.bw.bw_est_bps)
            .max(DATAGRAM_REPAIR_FLOOR)
            .min(self.traffic.datagram_repairs.rate);
        wanted
            .min(spare / self.traffic.src_byte_rate)
            .min(MAX_DATAGRAM_REPAIRS)
    }

    fn datagrams_in_last_window(&self) -> bool {
        match (self.traffic.last_datagram_at, self.traffic.traffic_start) {
            (Some(sent), Some(start)) => {
                start.saturating_duration_since(sent) < std::time::Duration::from_secs(1)
            }
            (Some(_), None) => true,
            _ => false,
        }
    }

    pub fn selective_short_fec_repairs(&self) -> usize {
        if self.traffic.recovery == RecoveryPolicy::Legacy
            || !self.capacity_limited()
            || self.dial < 0
            || self.policer.policer_cooldown > 0
            || self.policer.w_max_ratio.is_some()
        {
            return 0;
        }
        let p = self.effective_loss();
        if p >= 0.10 || (p >= 0.03 && self.policer.l_burst >= 2.5) {
            2
        } else if p >= 0.005 {
            1
        } else {
            0
        }
    }

    #[inline]
    pub(super) fn model_active(&self) -> bool {
        self.traffic.recovery != RecoveryPolicy::Legacy && self.dial >= 0
    }

    #[inline]
    pub(super) fn output_y(&self) -> f64 {
        if self.model_active() {
            self.traffic.plan.y
        } else {
            self.y
        }
    }

    pub fn recovery_plan(&self) -> RecoveryPlan {
        self.traffic.plan
    }

    pub(super) fn step_steady_fec_y(&mut self, obs_rank_deficit: u16) -> (f64, f64, f64) {
        let p_eff = self.effective_loss();
        let y_cap = if self.policer.policer_cooldown > 0
            || (self.policer.w_max_ratio.is_some() && self.policer.p_base < 0.015)
        {
            0.0
        } else {
            dial_redundancy_cap(self.dial)
        };
        let y_analytic =
            analytic_redundancy(p_eff, self.policer.l_burst, self.window_k, self.dial).min(y_cap);
        let (_x_model, y_model, _u_model) = self.solve_model_xy(y_cap);
        let y_target = if self.policer.w_max_ratio.is_some() {
            y_model.min(y_cap)
        } else if self.dial < 0 {
            y_analytic.max(y_model).min(y_cap)
        } else {
            let model_clamped = y_model.clamp(y_analytic * 0.90, y_analytic * 1.10);
            (0.85 * y_analytic + 0.15 * model_clamped).min(y_cap)
        };

        if p_eff == 0.0 || y_cap == 0.0 {
            self.y = 0.0;
        } else if obs_rank_deficit > 0 || y_target > self.y + 0.015 {
            self.y = (0.25 * self.y + 0.75 * y_target).clamp(0.0, y_cap);
        } else if (self.y - y_target).abs() > 0.005 || self.spsa.is_idle() {
            self.y = (0.45 * self.y + 0.55 * y_target).clamp(0.0, y_cap);
        } else if self.y > y_cap {
            self.y = y_cap;
        }
        (p_eff, y_cap, y_analytic)
    }

    pub(super) fn capacity_limited(&self) -> bool {
        if self.traffic.app_limited_ema >= 0.5 || self.traffic.thin_ema >= 0.5 {
            return false;
        }
        let datagrams_active = self.datagrams_in_last_window();
        let loss = self.effective_loss();
        let cap = self.bw.bw_est_bps * (1.0 - loss).max(0.2);
        let near_capacity = self.bw.has_bw_sample && self.traffic.src_byte_rate >= 0.75 * cap;
        if datagrams_active && !near_capacity {
            return false;
        }
        let t_arq = 1.25 * self.delay.recent_median_rtt_us().max(self.delay.d0_us) / 1_000_000.0;
        let base_arq = 1.25 * self.delay.d0_us / 1_000_000.0;
        let bulk = self.bw.has_bw_sample
            && self.traffic.src_pkt_rate * base_arq >= 2.0 * f64::from(self.window_k)
            && (near_capacity || !self.delay.last_unqueued)
            && self.traffic.busy_secs >= 4.0 * base_arq;
        if self.traffic.recovery == RecoveryPolicy::Analytic
            && !datagrams_active
            && !self.traffic.last_app_limited
            && self.policer.l_burst < 2.0
            && (bulk || (near_capacity && loss < 0.03 && self.traffic.busy_secs >= 4.0 * t_arq))
        {
            return true;
        }
        self.traffic.busy_secs >= RENT_FACTOR * t_arq / self.y.max(0.02)
    }

    pub(crate) fn refresh_plan(&mut self) {
        if !self.model_active() {
            return;
        }
        let p_now = self.effective_loss();
        let cap_bps = self.bw.bw_est_bps * (1.0 - p_now).max(0.1);
        let headroom = if self.bw.has_bw_sample && self.traffic.src_byte_rate > 1_000.0 {
            ((0.85 * cap_bps / self.traffic.src_byte_rate) - 1.0).max(0.0)
        } else {
            f64::INFINITY
        };
        if self.traffic.recovery == RecoveryPolicy::Analytic {
            self.traffic.plan = if self.capacity_limited() {
                RecoveryPlan::ARQ_ONLY
            } else {
                let y = if !self.delay.last_unqueued
                    && self.bw.has_bw_sample
                    && self.traffic.src_byte_rate > 0.70 * cap_bps
                {
                    self.y.min(headroom)
                } else {
                    self.y
                };
                let packets_per_rtt = self.traffic.src_pkt_rate * self.delay.d0_us / 1_000_000.0;
                let y = if self.dial == 0
                    && self.traffic.last_app_limited
                    && self.delay.last_unqueued
                    && self.traffic.app_limited_ema >= 0.5
                    && self.policer.policer_cooldown == 0
                    && self.policer.w_max_ratio.is_none()
                    && p_now >= 0.005
                    && y > 0.0
                    && packets_per_rtt > 0.0
                    && packets_per_rtt <= f64::from(self.window_k)
                    && self.traffic.src_byte_rate
                        >= self.traffic.src_pkt_rate * self.mss as f64 * 0.5
                {
                    y.max(0.22_f64.min(headroom))
                } else {
                    y
                };
                RecoveryPlan {
                    y,
                    ..RecoveryPlan::ARQ_ONLY
                }
            };
            return;
        }
        let p = self.effective_loss();
        let y_cap = if self.policer.policer_cooldown > 0
            || (self.policer.w_max_ratio.is_some() && self.policer.p_base < 0.015)
            || !self.delay.last_unqueued
        {
            0.0
        } else {
            dial_redundancy_cap(self.dial).max(if self.dial == 0 { 0.5 } else { 0.0 })
        };

        let rtt_s = self.delay.recent_median_rtt_us().max(self.delay.d0_us) / 1_000_000.0;
        let pkts_per_arq = 1.25 * self.traffic.src_pkt_rate * rtt_s + 1.0;
        let dial_price = 2.0_f64.powf(f64::from(self.dial) / 25.0);
        let price_mult = if self.traffic.recovery == RecoveryPolicy::Online {
            self.traffic.bandit.multiplier()
        } else {
            1.0
        };
        let pacing = self.decision().pacing_rate_bps;
        let load = if pacing > 0.0 {
            (self.traffic.src_byte_rate / pacing).clamp(0.05, 1.0)
        } else {
            1.0
        };
        let input = RecoveryInput {
            p,
            l_burst: self.policer.l_burst,
            pkts_per_arq,
            backlogged: self.capacity_limited(),
            headroom,
            overhead_price: self.traffic.overhead_price * dial_price * price_mult * load,
            y_cap,
        };
        let mut plan = recovery_model::plan(&input);
        if self.traffic.recovery == RecoveryPolicy::Online && !input.backlogged && p >= 0.001 {
            let t_arq_us = (1.25 * rtt_s + 1.0 / self.traffic.src_pkt_rate.max(1.0)) * 1_000_000.0;
            let base = self.delay.d0_us + self.delay.exo_delay_us;
            let delay =
                (self.delay.d_avg_us - base).max(0.0) + (self.delay.d_p95_us - base).max(0.0);
            self.traffic.bandit.observe(
                self.traffic.overhead_price * dial_price * load * self.traffic.plan.y
                    + delay / t_arq_us,
            );
        }
        if self.traffic.recovery == RecoveryPolicy::Neural
            && plan.y > 0.0
            && let Some(feats) = self.spsa.last_feats
        {
            let (_, y_ml) =
                crate::ml_residual::apply_residual(self.pacing.x, plan.y, &feats, self.dial, p);
            plan.y = y_ml.clamp(plan.y * 0.88, (plan.y * 1.12).min(y_cap));
        }
        if plan.y > 0.0 {
            plan.y += 1e-4;
        }
        self.traffic.plan = plan;
    }
}
