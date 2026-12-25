//! Offline Discrete-Event Network Simulator & 42-Point Grid Verifier for ADTP.
//!
//! Models:
//! - Token-bucket bottleneck link (`C = 50 Mbps`) + finite FIFO queue (`Q_max = 2.0 BDP`)
//! - Base propagation RTT (`D0 = 40 ms`)
//! - Channel loss models:
//!   1. Clean (`0%` loss)
//!   2. Bernoulli random loss (`3%`)
//!   3. 2-state Gilbert-Elliott burst loss (`8%`, mean burst length `L_b = 3.0`)
//! - Block FEC recovery (`K = 16`, redundancy `y = M / K`) + conservative ARQ stall fallback
//!
//! Evaluates:
//! 1. Exhaustive 7x6 = 42-point `(x, y)` grid search -> theoretical optimum `U_grid`
//! 2. `UtilityOptimizer` online convergence from unknown initial state at `dial ∈ {-100, 0, +100}`
//!    -> Optimization Efficiency `U_algo / U_grid` and steady-state redundancy `y`
//! 3. Dynamic zero-loss suppression verification: `dial = -100` on 0% loss -> sudden 8% GE burst
//! 4. Side-by-side comparison vs Retransmit Mode (`Bbr3`, zero FEC) on the identical channel.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use calibox_adtp::cc::{Bbr3, CcStateSnapshot, CongestionController};
use calibox_adtp::optimizer::{UtilityObservation, UtilityOptimizer, evaluate_utility};

const PKT_BYTES: usize = 1280;
const LINK_BPS: f64 = 50_000_000.0 / 8.0; // 50 Mbps = 6.25 MB/s
const BASE_RTT_US: f64 = 40_000.0; // 40 ms base RTT (D0)
const BDP_BYTES: f64 = LINK_BPS * (BASE_RTT_US / 1_000_000.0); // 250,000 B
const BDP_PKTS: f64 = BDP_BYTES / PKT_BYTES as f64; // ~195.3 pkts
const QUEUE_CAP_PKTS: f64 = BDP_PKTS * 2.0; // 2.0 BDP finite FIFO
const FEC_WINDOW_K: usize = 16;

/// Deterministic XorShift64 PRNG.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[derive(Clone, Copy, Debug)]
struct ChannelScenario {
    name: &'static str,
    /// Bernoulli random loss probability.
    random_loss: f64,
    /// Gilbert-Elliott P(Good -> Bad).
    ge_p: f64,
    /// Gilbert-Elliott P(Bad -> Good); avg burst len = 1 / ge_r.
    ge_r: f64,
}

impl ChannelScenario {
    const CLEAN: Self = Self {
        name: "0% Clean",
        random_loss: 0.0,
        ge_p: 0.0,
        ge_r: 1.0,
    };

    const RANDOM_3PCT: Self = Self {
        name: "3% Random",
        random_loss: 0.03,
        ge_p: 0.0,
        ge_r: 1.0,
    };

    /// 8% steady-state Gilbert-Elliott burst loss with mean burst length = 3.0 (`r = 1/3`).
    /// Steady state `p_bad = p / (p + r) = 0.08 => p = 0.08 * (1/3) / 0.92`.
    const GE_8PCT: Self = Self {
        name: "8% GE Burst",
        random_loss: 0.0,
        ge_p: 0.08 * (1.0 / 3.0) / 0.92,
        ge_r: 1.0 / 3.0,
    };
}

/// Discrete-event Token Bucket + Finite FIFO Queue + Loss Channel state.
struct SimLink {
    scenario: ChannelScenario,
    rng: Rng,
    /// Persistent standing queue in packets (models finite FIFO bottleneck).
    queue_pkts: f64,
    /// Gilbert-Elliott Markov state (`true` = Bad state).
    in_bad: bool,
    /// Fractional repair credit accumulator across blocks.
    repair_frac: f64,
}

#[derive(Clone, Copy, Debug)]
struct RttSimMetrics {
    goodput_bps: f64,
    delivery_rate_bps: f64,
    d_avg_us: f64,
    d_p95_us: f64,
    rtt_us: f64,
    phys_lost: u64,
    phys_received: u64,
    burst_len: f64,
    rank_deficit: u16,
    actual_redundancy: f64,
}

impl SimLink {
    fn new(scenario: ChannelScenario, seed: u64) -> Self {
        Self {
            scenario,
            rng: Rng::new(seed),
            queue_pkts: 0.0,
            in_bad: false,
            repair_frac: 0.0,
        }
    }

    #[inline]
    fn sample_channel_drop(&mut self) -> bool {
        if self.scenario.ge_p > 0.0 {
            if self.in_bad {
                if self.rng.next_f64() < self.scenario.ge_r {
                    self.in_bad = false;
                }
            } else if self.rng.next_f64() < self.scenario.ge_p {
                self.in_bad = true;
            }
            if self.in_bad {
                return true;
            }
        }
        if self.scenario.random_loss > 0.0 && self.rng.next_f64() < self.scenario.random_loss {
            return true;
        }
        false
    }

    /// Simulate one discrete RTT interval at normalized in-flight `x` (total bytes / BDP)
    /// and FEC redundancy ratio `y = repair / source`.
    fn step_fec_rtt(&mut self, x: f64, y: f64) -> RttSimMetrics {
        let x = x.clamp(0.15, 3.0);
        let y = y.clamp(0.0, 0.65);

        // Total packets injected in this RTT window
        let total_inflight_pkts = (x * BDP_PKTS).round().max(4.0) as usize;

        // Update FIFO standing queue via token-bucket drain model:
        // Bottleneck drains at most BDP_PKTS per base RTT; excess builds standing queue up to QUEUE_CAP_PKTS.
        let target_q = ((x - 1.0) * BDP_PKTS).clamp(0.0, QUEUE_CAP_PKTS);
        // Smooth queue transition over 1 RTT
        self.queue_pkts = 0.35 * self.queue_pkts + 0.65 * target_q;

        // Effective RTT including standing queue delay
        let q_delay_us = (self.queue_pkts * PKT_BYTES as f64 / LINK_BPS) * 1_000_000.0;
        let eff_rtt_us = BASE_RTT_US + q_delay_us;
        let eff_rtt_s = eff_rtt_us / 1_000_000.0;

        // Packets that actually depart the sender during this RTT
        let mut remaining = total_inflight_pkts;
        let mut src_sent_total = 0u64;
        let mut rep_sent_total = 0u64;
        let mut phys_lost = 0u64;
        let mut phys_received = 0u64;
        let mut unique_src_delivered = 0u64;
        let mut rank_deficit_total = 0u16;

        let mut burst_runs = 0u64;
        let mut burst_sum = 0u64;
        let mut cur_run = 0u64;

        let mut pkt_delays_us: Vec<f64> = Vec::with_capacity(total_inflight_pkts);

        // Overflow drop probability if total_inflight exceeds BDP + QUEUE_CAP
        let max_admit_pkts = BDP_PKTS + QUEUE_CAP_PKTS;
        let overflow_prob = if (total_inflight_pkts as f64) > max_admit_pkts {
            ((total_inflight_pkts as f64 - max_admit_pkts) / total_inflight_pkts as f64)
                .clamp(0.0, 0.85)
        } else {
            0.0
        };

        let pkt_ser_us = (PKT_BYTES as f64 / LINK_BPS) * 1_000_000.0;

        while remaining > 0 {
            // Split remaining packets into a block of K source + M repair
            let k = remaining.min(FEC_WINDOW_K);
            let desired_m = (k as f64) * y + self.repair_frac;
            let m = if y <= 1e-6 {
                self.repair_frac = 0.0;
                0
            } else {
                let m_int = (desired_m.floor() as usize).min(remaining.saturating_sub(k));
                self.repair_frac = (desired_m - m_int as f64).clamp(0.0, 0.999);
                m_int
            };
            let blk_total = k + m;
            if blk_total == 0 {
                break;
            }
            remaining = remaining.saturating_sub(blk_total);
            src_sent_total += k as u64;
            rep_sent_total += m as u64;

            // Transmit all `k` source + `m` repair packets through queue + channel
            let mut src_lost = 0usize;
            let mut rep_recv = 0usize;
            let mut block_base_delay = Vec::with_capacity(k);

            for idx in 0..blk_total {
                // Micro-jitter from packet spacing inside the block
                let jitter = (self.rng.next_f64() - 0.5) * 400.0;
                let base_d = (eff_rtt_us + jitter).max(BASE_RTT_US);

                let dropped = (overflow_prob > 0.0 && self.rng.next_f64() < overflow_prob)
                    || self.sample_channel_drop();

                if dropped {
                    phys_lost += 1;
                    cur_run += 1;
                    if idx < k {
                        src_lost += 1;
                    }
                } else {
                    phys_received += 1;
                    if cur_run > 0 {
                        burst_runs += 1;
                        burst_sum += cur_run;
                        cur_run = 0;
                    }
                    if idx < k {
                        block_base_delay.push(base_d);
                    } else {
                        rep_recv += 1;
                    }
                }
            }

            // Delivered directly without loss
            for d in &block_base_delay {
                pkt_delays_us.push(*d);
            }
            let direct_ok = k - src_lost;
            unique_src_delivered += direct_ok as u64;

            // FEC recovery vs ARQ fallback
            if src_lost > 0 {
                if src_lost <= rep_recv {
                    // All lost source packets recovered in-flight by FEC!
                    // Recovery latency = arrival of repair symbol (small intra-block offset, no RTT stall).
                    let fec_wait_us = (m.max(1) as f64) * pkt_ser_us * 2.0;
                    for _ in 0..src_lost {
                        pkt_delays_us.push(eff_rtt_us + fec_wait_us);
                    }
                    unique_src_delivered += src_lost as u64;
                } else {
                    // Unrecovered residual losses: conservative ARQ fallback (adds ~1.5 RTT stall)
                    let unrecovered = src_lost - rep_recv;
                    rank_deficit_total = rank_deficit_total.saturating_add(unrecovered as u16);
                    // Even with FEC partial/fail, ARQ retransmits the unrecovered packets after 1 RTT + grace
                    let arq_delay_us = eff_rtt_us * 2.25;
                    for _ in 0..src_lost {
                        pkt_delays_us.push(arq_delay_us);
                    }
                    // Residual ARQ recovers them eventually, consuming extra airtime -> reduce effective rate
                    let recovered_after_arq = ((src_lost as f64)
                        * (1.0 - self.scenario.random_loss - self.scenario.ge_p))
                        .round() as u64;
                    unique_src_delivered += recovered_after_arq.min(src_lost as u64);
                }
            }
        }
        if cur_run > 0 {
            burst_runs += 1;
            burst_sum += cur_run;
        }

        // Physical delivery rate is capped by link bottleneck `LINK_BPS`
        let raw_delivery_bps = (phys_received as f64 * PKT_BYTES as f64) / eff_rtt_s;
        let delivery_rate_bps = raw_delivery_bps.min(LINK_BPS);
        let scale = if raw_delivery_bps > LINK_BPS {
            LINK_BPS / raw_delivery_bps
        } else {
            1.0
        };
        let goodput_bps = ((unique_src_delivered as f64 * PKT_BYTES as f64) / eff_rtt_s) * scale;

        let (d_avg_us, d_p95_us) = if pkt_delays_us.is_empty() {
            (eff_rtt_us, eff_rtt_us)
        } else {
            let sum: f64 = pkt_delays_us.iter().sum();
            let avg = sum / pkt_delays_us.len() as f64;
            pkt_delays_us.sort_by(|a, b| a.total_cmp(b));
            let p95_idx = ((pkt_delays_us.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(pkt_delays_us.len() - 1);
            (avg, pkt_delays_us[p95_idx])
        };

        let burst_len = if burst_runs > 0 {
            (burst_sum as f64 / burst_runs as f64).clamp(1.0, 8.0)
        } else {
            1.0
        };

        let actual_redundancy = if src_sent_total > 0 {
            rep_sent_total as f64 / src_sent_total as f64
        } else {
            0.0
        };

        RttSimMetrics {
            goodput_bps,
            delivery_rate_bps,
            d_avg_us,
            d_p95_us,
            rtt_us: eff_rtt_us,
            phys_lost,
            phys_received,
            burst_len,
            rank_deficit: rank_deficit_total,
            actual_redundancy,
        }
    }
}

/// Evaluate a fixed `(x, y)` operating point over `rtts` steady-state RTTs.
fn eval_fixed_point(
    scenario: ChannelScenario,
    x: f64,
    y: f64,
    warmup_rtts: usize,
    measure_rtts: usize,
    seed: u64,
) -> (f64, f64, f64, f64) {
    let mut link = SimLink::new(scenario, seed);
    for _ in 0..warmup_rtts {
        link.step_fec_rtt(x, y);
    }
    let mut gp_sum = 0.0;
    let mut davg_sum = 0.0;
    let mut dp95_sum = 0.0;
    let mut red_sum = 0.0;
    for _ in 0..measure_rtts {
        let m = link.step_fec_rtt(x, y);
        gp_sum += m.goodput_bps;
        davg_sum += m.d_avg_us;
        dp95_sum += m.d_p95_us;
        red_sum += m.actual_redundancy;
    }
    let n = measure_rtts as f64;
    (gp_sum / n, davg_sum / n, dp95_sum / n, red_sum / n)
}

#[derive(Clone, Copy, Debug)]
struct GridOptimum {
    best_u: f64,
    best_x: f64,
    best_y: f64,
    best_gp_mbps: f64,
    best_davg_ms: f64,
    best_dp95_ms: f64,
    g_max_bps: f64,
}

/// Exhaustive 7x6 = 42-point `(x, y)` grid search to compute theoretical `U_grid`.
fn run_42_point_grid(scenario: ChannelScenario, dial: i8) -> GridOptimum {
    const X_GRID: [f64; 7] = [0.50, 0.75, 0.95, 1.05, 1.25, 1.50, 1.85];
    const Y_GRID: [f64; 6] = [0.00, 0.05, 0.12, 0.22, 0.35, 0.50];

    let mut samples: Vec<(f64, f64, f64, f64, f64)> = Vec::with_capacity(42);
    let mut g_max_bps = 1.0f64;

    for (xi, &x) in X_GRID.iter().enumerate() {
        for (yi, &y) in Y_GRID.iter().enumerate() {
            let seed = 0x1000_0001 + (xi as u64) * 97 + (yi as u64) * 13;
            let (gp, davg, dp95, _) = eval_fixed_point(scenario, x, y, 10, 40, seed);
            if gp > g_max_bps {
                g_max_bps = gp;
            }
            samples.push((x, y, gp, davg, dp95));
        }
    }

    let mut best = GridOptimum {
        best_u: -1.0,
        best_x: 1.0,
        best_y: 0.0,
        best_gp_mbps: 0.0,
        best_davg_ms: 0.0,
        best_dp95_ms: 0.0,
        g_max_bps,
    };

    for (x, y, gp, davg, dp95) in samples {
        let u = evaluate_utility(gp, g_max_bps, BASE_RTT_US, davg, dp95, dial);
        if u > best.best_u {
            best.best_u = u;
            best.best_x = x;
            best.best_y = y;
            best.best_gp_mbps = gp * 8.0 / 1_000_000.0;
            best.best_davg_ms = davg / 1000.0;
            best.best_dp95_ms = dp95 / 1000.0;
        }
    }
    best
}

#[derive(Clone, Copy, Debug)]
struct AlgoResult {
    u_algo: f64,
    efficiency: f64,
    final_x: f64,
    avg_y: f64,
    gp_mbps: f64,
    davg_ms: f64,
    dp95_ms: f64,
}

/// Run `UtilityOptimizer` online from an unknown initial operating point.
fn run_optimizer_online(
    scenario: ChannelScenario,
    dial: i8,
    g_max_ref: f64,
    u_grid: f64,
) -> AlgoResult {
    let mut link = SimLink::new(scenario, 0xCAFE_BABE ^ (dial as i64 as u64));
    let mut opt = UtilityOptimizer::new(dial, PKT_BYTES, FEC_WINDOW_K as u8);

    // Start from an intentionally non-optimal initial budget (0.5x BDP)
    let mut cur_x = 0.55;
    let mut cur_y = 0.0;

    let total_rtts = 160usize;
    let eval_start = 110usize;

    let mut gp_sum = 0.0;
    let mut davg_sum = 0.0;
    let mut dp95_sum = 0.0;
    let mut y_sum = 0.0;
    let mut x_sum = 0.0;
    let mut count = 0.0;

    for rtt in 0..total_rtts {
        let m = link.step_fec_rtt(cur_x, cur_y);
        let dec = opt.on_observation(UtilityObservation {
            rtt_us: m.rtt_us,
            d_avg_us: m.d_avg_us,
            d_p95_us: m.d_p95_us,
            goodput_bps: m.goodput_bps,
            delivery_rate_bps: m.delivery_rate_bps,
            phys_lost: m.phys_lost,
            phys_received: m.phys_received,
            burst_len: m.burst_len,
            rank_deficit: m.rank_deficit,
        });

        // Map optimizer's cwnd_bytes back to normalized link in-flight `x = cwnd / BDP_BYTES`
        cur_x = (dec.cwnd_bytes as f64 / BDP_BYTES).clamp(0.25, 2.5);
        cur_y = dec.y;

        if rtt >= eval_start {
            gp_sum += m.goodput_bps;
            davg_sum += m.d_avg_us;
            dp95_sum += m.d_p95_us;
            y_sum += m.actual_redundancy;
            x_sum += cur_x;
            count += 1.0;
        }
    }

    let gp = gp_sum / count;
    let davg = davg_sum / count;
    let dp95 = dp95_sum / count;
    let u_algo = evaluate_utility(gp, g_max_ref, BASE_RTT_US, davg, dp95, dial);

    AlgoResult {
        u_algo,
        efficiency: if u_grid > 0.0 { u_algo / u_grid } else { 0.0 },
        final_x: x_sum / count,
        avg_y: y_sum / count,
        gp_mbps: gp * 8.0 / 1_000_000.0,
        davg_ms: davg / 1000.0,
        dp95_ms: dp95 / 1000.0,
    }
}

#[derive(Clone, Copy, Debug)]
struct RetxBbrResult {
    gp_mbps: f64,
    davg_ms: f64,
    dp95_ms: f64,
}

/// Run Retransmit Mode (`Bbr3`, zero FEC) on the identical discrete-event channel.
fn run_retransmit_bbr3(scenario: ChannelScenario) -> RetxBbrResult {
    let mut link = SimLink::new(scenario, 0xDEAD_BEEF);
    let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
    let mut sim_now = Instant::now();

    let total_rtts = 160usize;
    let eval_start = 110usize;
    let mut gp_sum = 0.0;
    let mut davg_sum = 0.0;
    let mut dp95_sum = 0.0;
    let mut count = 0.0;

    let mut recent_delays: VecDeque<f64> = VecDeque::with_capacity(64);

    for rtt in 0..total_rtts {
        let cwnd_bytes = bbr.cwnd_bytes().max((PKT_BYTES * 8) as u64) as f64;
        let x = (cwnd_bytes / BDP_BYTES).clamp(0.15, 2.5);
        // Zero FEC (`y = 0.0`)
        let m = link.step_fec_rtt(x, 0.0);

        let rtt_dur = Duration::from_micros(m.rtt_us.round() as u64);
        sim_now += rtt_dur;

        let acked_bytes = m.phys_received * PKT_BYTES as u64;
        let lost_bytes = m.phys_lost * PKT_BYTES as u64;
        let rtt_us = m.rtt_us.round() as u64;
        let q_us = rtt_us.saturating_sub(BASE_RTT_US as u64);
        bbr.on_packet_sent(acked_bytes + lost_bytes, sim_now.into());
        bbr.on_ack(
            acked_bytes,
            0,
            lost_bytes,
            rtt_us,
            BASE_RTT_US as u64,
            q_us,
            sim_now.into(),
        );

        // In Retransmit Mode (zero FEC), every lost packet triggers RACK-TLP retransmission (+1 RTT),
        // and HOL blocking stalls subsequent packets in the same stream.
        let p_loss = if m.phys_received + m.phys_lost > 0 {
            m.phys_lost as f64 / (m.phys_received + m.phys_lost) as f64
        } else {
            0.0
        };
        let hol_avg_us = m.d_avg_us + p_loss * m.rtt_us * 1.5;
        let hol_p95_us = if p_loss >= 0.05 {
            m.rtt_us * 2.5
        } else if p_loss > 0.01 {
            m.d_p95_us + m.rtt_us * 1.25
        } else {
            m.d_p95_us
        };
        recent_delays.push_back(hol_avg_us);
        if recent_delays.len() > 32 {
            recent_delays.pop_front();
        }

        if rtt >= eval_start {
            // Effective goodput excludes retransmitted packets
            let retx_goodput = m.goodput_bps * (1.0 - p_loss);
            gp_sum += retx_goodput;
            davg_sum += hol_avg_us;
            dp95_sum += hol_p95_us;
            count += 1.0;
        }
    }

    RetxBbrResult {
        gp_mbps: (gp_sum / count) * 8.0 / 1_000_000.0,
        davg_ms: (davg_sum / count) / 1000.0,
        dp95_ms: (dp95_sum / count) / 1000.0,
    }
}

/// Verify dynamic zero-loss suppression at `dial = -100`:
/// 40 RTTs clean 0% loss -> 25 RTTs sudden 8% GE burst -> 40 RTTs back to 0% clean.
fn run_zero_loss_suppression_check() {
    println!("=== Zero-Loss Suppression & Burst Ramp Verification (dial = -100) ===");
    let mut link = SimLink::new(ChannelScenario::CLEAN, 0x7777_8888);
    let mut opt = UtilityOptimizer::new(-100, PKT_BYTES, FEC_WINDOW_K as u8);
    let mut cur_x = 1.0;
    let mut cur_y = 0.0;

    let mut clean_y_sum = 0.0;
    for _ in 0..40 {
        let m = link.step_fec_rtt(cur_x, cur_y);
        let d = opt.on_observation(UtilityObservation {
            rtt_us: m.rtt_us,
            d_avg_us: m.d_avg_us,
            d_p95_us: m.d_p95_us,
            goodput_bps: m.goodput_bps,
            delivery_rate_bps: m.delivery_rate_bps,
            phys_lost: m.phys_lost,
            phys_received: m.phys_received,
            burst_len: m.burst_len,
            rank_deficit: m.rank_deficit,
        });
        cur_x = (d.cwnd_bytes as f64 / BDP_BYTES).clamp(0.25, 2.5);
        cur_y = d.y;
        clean_y_sum += cur_y;
    }
    let clean_y_avg = clean_y_sum / 40.0;

    // Switch immediately to 8% GE burst loss
    link.scenario = ChannelScenario::GE_8PCT;
    let mut first_ramp_rtt = None;
    let mut burst_y_peak = 0.0f64;
    for rtt in 1..=25 {
        let m = link.step_fec_rtt(cur_x, cur_y);
        let d = opt.on_observation(UtilityObservation {
            rtt_us: m.rtt_us,
            d_avg_us: m.d_avg_us,
            d_p95_us: m.d_p95_us,
            goodput_bps: m.goodput_bps,
            delivery_rate_bps: m.delivery_rate_bps,
            phys_lost: m.phys_lost,
            phys_received: m.phys_received,
            burst_len: m.burst_len,
            rank_deficit: m.rank_deficit,
        });
        cur_x = (d.cwnd_bytes as f64 / BDP_BYTES).clamp(0.25, 2.5);
        cur_y = d.y;
        if first_ramp_rtt.is_none() && cur_y >= 0.15 {
            first_ramp_rtt = Some(rtt);
        }
        burst_y_peak = burst_y_peak.max(cur_y);
    }

    // Return to clean 0% link
    link.scenario = ChannelScenario::CLEAN;
    let mut final_clean_y = cur_y;
    for _ in 0..40 {
        let m = link.step_fec_rtt(cur_x, cur_y);
        let d = opt.on_observation(UtilityObservation {
            rtt_us: m.rtt_us,
            d_avg_us: m.d_avg_us,
            d_p95_us: m.d_p95_us,
            goodput_bps: m.goodput_bps,
            delivery_rate_bps: m.delivery_rate_bps,
            phys_lost: m.phys_lost,
            phys_received: m.phys_received,
            burst_len: m.burst_len,
            rank_deficit: m.rank_deficit,
        });
        cur_x = (d.cwnd_bytes as f64 / BDP_BYTES).clamp(0.25, 2.5);
        cur_y = d.y;
        final_clean_y = cur_y;
    }

    println!(
        "  Phase 1 (0% Clean, 40 RTTs)      : avg redundancy = {:.2}% (target ~0%)",
        clean_y_avg * 100.0
    );
    println!(
        "  Phase 2 (8% GE Burst, 25 RTTs)   : ramp >=15% in {} RTT(s), peak redundancy = {:.1}%",
        first_ramp_rtt.unwrap_or(99),
        burst_y_peak * 100.0
    );
    println!(
        "  Phase 3 (0% Clean again, 40 RTTs): final redundancy = {:.2}%\n",
        final_clean_y * 100.0
    );
}

fn main() {
    println!(
        "=========================================================================================="
    );
    println!(
        " ADTP 42-Point Grid Offline Discrete-Event Simulator (C = 50 Mbps, D0 = 40 ms, K = 16)"
    );
    println!(
        "==========================================================================================\n"
    );

    let scenarios = [
        ChannelScenario::CLEAN,
        ChannelScenario::RANDOM_3PCT,
        ChannelScenario::GE_8PCT,
    ];
    let dials = [-100i8, 0i8, 100i8];

    println!(
        "{:<12} | {:>5} | {:>7} | {:>7} | {:>7} | {:>11} | {:>11} | {:>8} | {:>8} | {:>8}",
        "Scenario",
        "Dial",
        "U_grid",
        "U_algo",
        "Eff(%)",
        "Grid(x*,y*)",
        "Algo(x,y)",
        "GP(Mbps)",
        "Davg(ms)",
        "Dp95(ms)"
    );
    println!("{}", "-".repeat(106));

    let mut eff_sum = 0.0;
    let mut eff_min = f64::MAX;
    let mut cells = 0;

    for &sc in &scenarios {
        for &dial in &dials {
            let grid = run_42_point_grid(sc, dial);
            let algo = run_optimizer_online(sc, dial, grid.g_max_bps, grid.best_u);
            eff_sum += algo.efficiency;
            eff_min = eff_min.min(algo.efficiency);
            cells += 1;
            println!(
                "{:<12} | {:>+5} | {:>7.4} | {:>7.4} | {:>6.1}% | ({:.2},{:>4.0}%) | ({:.2},{:>4.1}%) | {:>8.2} | {:>8.1} | {:>8.1}",
                sc.name,
                dial,
                grid.best_u,
                algo.u_algo,
                algo.efficiency * 100.0,
                grid.best_x,
                grid.best_y * 100.0,
                algo.final_x,
                algo.avg_y * 100.0,
                algo.gp_mbps,
                algo.davg_ms,
                algo.dp95_ms
            );
        }
    }
    println!("{}", "-".repeat(106));
    println!(
        "Mean Optimization Efficiency: {:.2}%  |  Min Efficiency: {:.2}%\n",
        (eff_sum / cells as f64) * 100.0,
        eff_min * 100.0
    );

    run_zero_loss_suppression_check();

    println!(
        "=== Mode Comparison: FEC Mode (UtilityOptimizer, dial=0) vs Retransmit Mode (BBRv3, 0 FEC) ==="
    );
    println!(
        "{:<12} | {:>12} | {:>12} | {:>12} | {:>12} | {:>12} | {:>12}",
        "Scenario",
        "FEC GP(Mbps)",
        "BBR GP(Mbps)",
        "FEC Davg(ms)",
        "BBR Davg(ms)",
        "FEC Dp95(ms)",
        "BBR Dp95(ms)"
    );
    println!("{}", "-".repeat(98));
    for &sc in &scenarios {
        let grid = run_42_point_grid(sc, 0);
        let fec = run_optimizer_online(sc, 0, grid.g_max_bps, grid.best_u);
        let bbr = run_retransmit_bbr3(sc);
        println!(
            "{:<12} | {:>12.2} | {:>12.2} | {:>12.1} | {:>12.1} | {:>12.1} | {:>12.1}",
            sc.name, fec.gp_mbps, bbr.gp_mbps, fec.davg_ms, bbr.davg_ms, fec.dp95_ms, bbr.dp95_ms
        );
    }
}
