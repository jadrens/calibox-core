//! Redundancy decision (`FecConfig::recovery`): traffic classification, the ARQ-only switch for
//! backlogged senders and the glue between `UtilityOptimizer` and `recovery_model`.

use crate::clock::Instant;
use crate::config::RecoveryPolicy;
use crate::recovery_model::{self, RecoveryInput, RecoveryPlan};

use super::UtilityOptimizer;
use super::model::dial_redundancy_cap;

/// Multiple of the break-even busy time `T_arq / y` after which a backlogged sender stops
/// sending redundancy. Measured on the lab matrix for 0.5, 1, 2 and 4; see the report.
const RENT_FACTOR: f64 = 2.0;

/// Most repairs per packet that `datagram_repair_share` asks for.
pub(crate) const MAX_DATAGRAM_REPAIRS: f64 = 4.0;
/// Share of the capacity that repairs for sparse datagrams may take.
const DATAGRAM_REPAIR_LOAD: f64 = 0.1;
/// Bytes per second that they may take whatever the capacity seems to be: a sender that never
/// had much to send has only measured its own rate. `RepairBudget` finds out what fits.
const DATAGRAM_REPAIR_FLOOR: f64 = 500_000.0;
/// Packets per second at which `datagram_repair_share` was fitted.
const DATAGRAM_FIT_RATE: f64 = 200.0;

/// Bytes per second of repairs for sparse datagrams that the path was seen to take without a
/// queue. Grows while they are wanted, and gives way as soon as the RTT rises.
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
    /// After a queue, so that the next one is long in coming.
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

    /// Once per traffic window. `used` is what the repairs take now.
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

impl UtilityOptimizer {
    /// Select the redundancy decision rule (`FecConfig::recovery`), the overhead price
    /// `kappa` and whether the exogenous-delay filter is on.
    pub fn set_recovery(&mut self, policy: RecoveryPolicy, overhead_price: f64, exo_filter: bool) {
        self.recovery = policy;
        self.overhead_price = overhead_price.clamp(0.0, 100.0);
        self.exo_filter = exo_filter;
    }

    /// Per-ACK traffic sample from the engine: packets the ACK resolved and whether its
    /// delivery-rate sample was taken while the sender was limited by the path (not by the
    /// application). Runs on its own clock so thin flows, which never fill an optimizer
    /// observation window, are still classified.
    pub fn on_traffic_sample(
        &mut self,
        now: Instant,
        packets: u64,
        bytes: u64,
        path_limited: bool,
    ) -> bool {
        let Some(start) = self.traffic_start else {
            self.traffic_start = Some(now);
            return false;
        };
        self.traffic_pkts += packets;
        self.traffic_bytes += bytes;
        self.traffic_path_limited |= path_limited;
        let window_us = (2.0 * self.d0_us).clamp(100_000.0, 1_000_000.0);
        let dt = now.saturating_duration_since(start).as_secs_f64();
        let v2 = self.recovery != RecoveryPolicy::Legacy;
        if v2 && dt * 1_000_000.0 > (2.5 * window_us).max(500_000.0) {
            self.traffic_start = Some(now);
            self.traffic_pkts = 0;
            self.traffic_bytes = 0;
            self.short_pkts = 0;
            self.traffic_path_limited = false;
            self.busy_secs = 0.0;
            return false;
        }
        if dt * 1_000_000.0 < window_us {
            return false;
        }
        let flag = if self.traffic_path_limited { 0.0 } else { 1.0 };
        self.app_limited_ema = 0.7 * self.app_limited_ema + 0.3 * flag;
        if self.app_limited_ema < 0.5 {
            self.busy_secs += dt;
        } else {
            self.busy_secs = 0.0;
        }
        let rate = self.traffic_pkts as f64 / dt;
        self.src_pkt_rate = if self.src_pkt_rate <= 0.0 {
            rate
        } else {
            0.7 * self.src_pkt_rate + 0.3 * rate
        };
        self.traffic_start = Some(now);
        let byte_rate = self.traffic_bytes as f64 / dt;
        self.src_byte_rate = 0.7 * self.src_byte_rate + 0.3 * byte_rate;
        let thin = if self.short_pkts >= 2 { 1.0 } else { 0.0 };
        self.thin_ema = 0.7 * self.thin_ema + 0.3 * thin;
        self.short_pkts = 0;
        self.traffic_pkts = 0;
        self.traffic_bytes = 0;
        self.traffic_path_limited = false;
        let before = (self.plan.y, self.plan.block, self.repair_share());
        if self.datagrams_in_last_window() {
            let queued =
                self.recent_median_rtt_us() > self.d0_us + (self.d0_us / 20.0).max(5_000.0);
            self.datagram_repairs
                .update(before.2 * self.src_byte_rate, queued);
        }
        self.refresh_plan();
        (before.0 - self.plan.y).abs() >= 0.005
            || before.1 != self.plan.block
            || (before.2 - self.repair_share()).abs() >= 0.02
    }

    /// A data packet left the sender less than half full (a stream had only that much).
    pub fn on_short_data_packet(&mut self) {
        self.short_pkts = self.short_pkts.saturating_add(1);
    }

    /// Record that an unreliable datagram was sent so `capacity_limited()` keeps FEC armed
    /// when the connection is below bottleneck capacity.
    pub fn note_datagram_sent(&mut self, now: Instant) {
        self.last_datagram_at = Some(now);
    }

    #[inline]
    pub fn datagrams_recently_active(&self, now: Instant) -> bool {
        self.last_datagram_at
            .is_some_and(|t| now.saturating_duration_since(t) < std::time::Duration::from_secs(1))
    }

    /// Pre-arm mild loss awareness on an asymmetric thin/interactive TX flow when the
    /// connection's RX side is already observing confirmed FEC recoveries/losses.
    pub fn hint_asymmetric_rx_loss(&mut self, rx_loss: f64) {
        if !rx_loss.is_finite() || rx_loss < 0.01 {
            return;
        }
        if (self.last_app_limited || self.app_limited_ema >= 0.5)
            && self.rtt_count <= 4
            && self.policer_cooldown == 0
            && self.w_max_ratio.is_none()
            && self.effective_loss() < 0.01
        {
            let seeded = rx_loss.clamp(0.01, 0.35);
            self.p_fast = self.p_fast.max(seeded);
            self.p_slow = self.p_slow.max(seeded * 0.85);
            self.y = super::model::analytic_redundancy(
                self.effective_loss(),
                self.l_burst,
                self.window_k,
                self.dial,
            );
            self.refresh_plan();
        }
    }

    /// Mark whether the current RTT observation interval was purely application-limited.
    pub fn set_interval_app_limited(&mut self, app_limited: bool) {
        self.interval_app_limited = app_limited;
    }

    /// Whether the legacy (pre-v2) decision policy is active.
    #[inline]
    pub fn is_legacy(&self) -> bool {
        self.recovery == RecoveryPolicy::Legacy
    }

    /// Repairs per packet. A sender with little to send gets more than the loss takes, repairs
    /// included: 20% on top is only 17% of what is sent, too little for 20% loss.
    pub fn repair_share(&self) -> f64 {
        let y = self.decision().y;
        if y <= 0.0 || !self.last_app_limited || !self.last_unqueued {
            return y;
        }
        let p = self.effective_loss().min(0.5);
        let needed = 1.25 * p / (1.0 - p) + 0.02;
        let base = y.max(needed.min(dial_redundancy_cap(self.dial)));
        if self.dial <= 0
            && self.l_burst >= 2.2
            && self.src_pkt_rate >= 20.0
            && (!self.has_bw_sample || self.src_byte_rate < 0.25 * self.bw_est_bps)
        {
            let burst_share =
                ((self.l_burst * 1.05) / (0.042 * self.src_pkt_rate)).clamp(0.0, 0.58);
            return base.max(burst_share).max(self.datagram_repair_share(p));
        }
        let short_burst = if self.dial <= 0
            && self.recovery != RecoveryPolicy::Legacy
            && self.policer_cooldown == 0
            && self.w_max_ratio.is_none()
            && p >= 0.15
            && self.app_limited_ema >= 0.5
            && (!self.has_bw_sample || self.src_byte_rate < 0.35 * self.bw_est_bps)
        {
            ((p / (1.0 - p) * 1.15) / (1.0 - p).max(0.35))
                .clamp(base, dial_redundancy_cap(self.dial).max(0.75))
        } else {
            base
        };
        short_burst.max(self.datagram_repair_share(p))
    }

    /// Repairs per packet for sparse datagrams, such as those of games and calls.
    ///
    /// The usual share repairs a loss once enough later packets have come, which takes long
    /// when they are far apart. This one is enough for 99% of the packets to arrive before the
    /// next one is due. It costs a multiple of the traffic, so it is only for flows that take
    /// a small part of the path. The line was fitted to a simulation of the sliding window
    /// with independent loss of 2% to 40%.
    fn datagram_repair_share(&self, p: f64) -> f64 {
        if self.dial >= 50
            || p < 0.005
            || self.recovery == RecoveryPolicy::Legacy
            || self.policer_cooldown > 0
            || self.w_max_ratio.is_some()
            || self.src_pkt_rate <= 0.0
            || self.src_byte_rate <= 0.0
            || !self.datagrams_in_last_window()
        {
            return 0.0;
        }
        let odds = p / (1.0 - p);
        // Packets that follow closely repair each other in the same time with fewer repairs.
        let sparse = (DATAGRAM_FIT_RATE / self.src_pkt_rate).min(1.5);
        let dial = f64::from(self.dial);
        let weight = if dial > 0.0 {
            1.0 - dial / 50.0
        } else {
            1.0 - dial / 200.0
        };
        // Below 3% loss, few enough packets are lost that most of them may come late.
        let base = 0.75 * (p / 0.03).min(1.0);
        let wanted = 1.25 * odds + (base + 3.35 * odds) * sparse * weight;
        let spare = (DATAGRAM_REPAIR_LOAD * self.bw_est_bps)
            .max(DATAGRAM_REPAIR_FLOOR)
            .min(self.datagram_repairs.rate);
        wanted
            .min(spare / self.src_byte_rate)
            .min(MAX_DATAGRAM_REPAIRS)
    }

    fn datagrams_in_last_window(&self) -> bool {
        match (self.last_datagram_at, self.traffic_start) {
            (Some(sent), Some(start)) => {
                start.saturating_duration_since(sent) < std::time::Duration::from_secs(1)
            }
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// Number of single-packet selective FEC repairs to emit for a short/interactive packet
    /// while a backlogged connection runs ARQ-only for bulk traffic.
    pub fn selective_short_fec_repairs(&self) -> usize {
        if self.recovery == RecoveryPolicy::Legacy
            || !self.capacity_limited()
            || self.dial < 0
            || self.policer_cooldown > 0
            || self.w_max_ratio.is_some()
        {
            return 0;
        }
        let p = self.effective_loss();
        if p >= 0.10 || (p >= 0.03 && self.l_burst >= 2.5) {
            2
        } else if p >= 0.005 {
            1
        } else {
            0
        }
    }

    /// The joint recovery model replaces the legacy redundancy for `dial >= 0`; negative
    /// dials ask for latency-first protection and keep the legacy (always-on) rule.
    #[inline]
    pub(super) fn model_active(&self) -> bool {
        self.recovery != RecoveryPolicy::Legacy && self.dial >= 0
    }

    #[inline]
    pub(super) fn output_y(&self) -> f64 {
        if self.model_active() {
            self.plan.y
        } else {
            self.y
        }
    }

    /// Current recovery plan (diagnostics).
    pub fn recovery_plan(&self) -> RecoveryPlan {
        self.plan
    }

    /// Whether redundancy now costs goodput.
    ///
    /// A backlogged sender is capacity-limited, but a transfer that ends soon pays one extra
    /// `T_arq` for its tail losses, a fraction `T_arq / D` of its duration `D`, while FEC costs
    /// the fraction `y`. `D` is unknown, so this is a rent-or-buy problem: keep redundancy
    /// until the busy period has lasted `RENT_FACTOR * T_arq / y`, then drop it (break-even
    /// stopping; cost at most `1 + RENT_FACTOR` times the clairvoyant choice).
    pub(super) fn capacity_limited(&self) -> bool {
        // A stream that keeps sending less than a packet at a time is latency-sensitive
        // traffic sharing the connection: its tail delay, not bulk goodput, sets the policy.
        if self.app_limited_ema >= 0.5 || self.thin_ema >= 0.5 {
            return false;
        }
        let datagrams_active = self.datagrams_in_last_window();
        let loss = self.effective_loss();
        let cap = self.bw_est_bps * (1.0 - loss).max(0.2);
        let near_capacity = self.has_bw_sample && self.src_byte_rate >= 0.75 * cap;
        if datagrams_active && !near_capacity {
            return false;
        }
        let t_arq = 1.25 * self.recent_median_rtt_us().max(self.d0_us) / 1_000_000.0;
        // On a full reliable stream a small repair share makes T_arq / y very
        // long. Once several recovery cycles overlap, ARQ can run alongside
        // new data. Keep the normal tail budget for bursts and mixed traffic.
        // A standing queue lengthens the measured RTT. It cannot increase
        // the number of coding windows that fit on the unqueued path.
        let base_arq = 1.25 * self.d0_us / 1_000_000.0;
        let bulk = self.has_bw_sample
            && self.src_pkt_rate * base_arq >= 2.0 * f64::from(self.window_k)
            && (near_capacity || !self.last_unqueued)
            && self.busy_secs >= 4.0 * base_arq;
        if self.recovery == RecoveryPolicy::Analytic
            && !datagrams_active
            && !self.last_app_limited
            && self.l_burst < 2.0
            && (bulk || (near_capacity && loss < 0.03 && self.busy_secs >= 4.0 * t_arq))
        {
            return true;
        }
        self.busy_secs >= RENT_FACTOR * t_arq / self.y.max(0.02)
    }

    pub(crate) fn refresh_plan(&mut self) {
        if !self.model_active() {
            return;
        }
        let p_now = self.effective_loss();
        let cap_bps = self.bw_est_bps * (1.0 - p_now).max(0.1);
        let headroom = if self.has_bw_sample && self.src_byte_rate > 1_000.0 {
            ((0.85 * cap_bps / self.src_byte_rate) - 1.0).max(0.0)
        } else {
            f64::INFINITY
        };
        if self.recovery == RecoveryPolicy::Analytic {
            // Backlogged: ARQ alone reaches the erasure capacity, any repair displaces data.
            // Application-limited: keep the incumbent redundancy rule, bounded by spare
            // capacity when load approaches bottleneck capacity.
            self.plan = if self.capacity_limited() {
                RecoveryPlan::ARQ_ONLY
            } else {
                let y = if !self.last_unqueued
                    && self.has_bw_sample
                    && self.src_byte_rate > 0.70 * cap_bps
                {
                    self.y.min(headroom)
                } else {
                    self.y
                };
                // A short train may end before it earns the next whole repair.
                // Only raise an active loss response on a lightly loaded path.
                // Exclude tiny interactive packets and sustained transfers.
                let packets_per_rtt = self.src_pkt_rate * self.d0_us / 1_000_000.0;
                let y = if self.dial == 0
                    && self.last_app_limited
                    && self.last_unqueued
                    && self.app_limited_ema >= 0.5
                    && self.policer_cooldown == 0
                    && self.w_max_ratio.is_none()
                    && p_now >= 0.005
                    && y > 0.0
                    && packets_per_rtt > 0.0
                    && packets_per_rtt <= f64::from(self.window_k)
                    && self.src_byte_rate >= self.src_pkt_rate * self.mss as f64 * 0.5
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
        let y_cap = if self.policer_cooldown > 0
            || (self.w_max_ratio.is_some() && self.p_base < 0.015)
            || !self.last_unqueued
        {
            // Loss that comes with a standing queue or a policer is our own overload:
            // redundancy would add to it.
            0.0
        } else {
            dial_redundancy_cap(self.dial).max(if self.dial == 0 { 0.5 } else { 0.0 })
        };

        // T_arq = RTT + reorder window (RTT / 4) + one packet gap.
        let rtt_s = self.recent_median_rtt_us().max(self.d0_us) / 1_000_000.0;
        let pkts_per_arq = 1.25 * self.src_pkt_rate * rtt_s + 1.0;
        let dial_price = 2.0_f64.powf(f64::from(self.dial) / 25.0);
        let price_mult = if self.recovery == RecoveryPolicy::Online {
            self.bandit.multiplier()
        } else {
            1.0
        };
        // Redundancy displaces nothing while the flow uses a small share of what the path
        // carries, so its price scales with the load `rho = A / C`.
        let pacing = self.decision().pacing_rate_bps;
        let load = if pacing > 0.0 {
            (self.src_byte_rate / pacing).clamp(0.05, 1.0)
        } else {
            1.0
        };
        let input = RecoveryInput {
            p,
            l_burst: self.l_burst,
            pkts_per_arq,
            backlogged: self.capacity_limited(),
            headroom,
            overhead_price: self.overhead_price * dial_price * price_mult * load,
            y_cap,
        };
        let mut plan = recovery_model::plan(&input);
        if self.recovery == RecoveryPolicy::Online && !input.backlogged && p >= 0.001 {
            let t_arq_us = (1.25 * rtt_s + 1.0 / self.src_pkt_rate.max(1.0)) * 1_000_000.0;
            let base = self.d0_us + self.exo_delay_us;
            let delay = (self.d_avg_us - base).max(0.0) + (self.d_p95_us - base).max(0.0);
            self.bandit
                .observe(self.overhead_price * dial_price * load * self.plan.y + delay / t_arq_us);
        }
        if self.recovery == RecoveryPolicy::Neural
            && plan.y > 0.0
            && let Some(feats) = self.last_feats
        {
            let (_, y_ml) =
                crate::ml_residual::apply_residual(self.x, plan.y, &feats, self.dial, p);
            plan.y = y_ml.clamp(plan.y * 0.88, (plan.y * 1.12).min(y_cap));
        }
        if plan.y > 0.0 {
            // The encoder accumulates `y` in basis points per source packet; keep `s * y >= r`.
            plan.y += 1e-4;
        }
        self.plan = plan;
    }

    pub(super) fn reset_drain_test(&mut self) {
        self.drain_rtts = 0;
        self.drain_budget_us = 0.0;
        self.drain_sent_bps = 0.0;
        self.drain_rate_bps = 0.0;
        self.drain_min_excess_us = f64::MAX;
    }
}
