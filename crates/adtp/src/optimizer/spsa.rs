use super::UtilityOptimizer;
use super::model::{
    UtilityObservation, evaluate_utility, fec_block_fail_prob, simulate_delivery_delay_us,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SpsaState {
    Idle,
    ProbeFirst { remaining_rtts: u8 },
    ProbeSecond { remaining_rtts: u8 },
}

impl UtilityOptimizer {
    /// Evaluate the learned loss-vs-inflight curve `p(w_wire) = p_base + slope * max(0, w_wire - W_max)`.
    #[inline]
    pub fn loss_curve(&self, wire_load: f64) -> f64 {
        let overload = if let Some(w_max) = self.w_max_ratio {
            self.overload_slope * (wire_load - w_max).max(0.0)
        } else {
            0.0
        };
        (self.p_base + overload).clamp(0.0, 0.80)
    }

    /// Solve `(x*, y*) = argmax U(x, y)` directly on the `(BDP, W_max, p(w))` link model using
    /// loss-simulated `(D_avg_sim, D_p95_sim)` — immune to uncontrollable link-layer RTT jitter.
    pub fn solve_model_xy(&self, y_cap: f64) -> (f64, f64, f64) {
        let d0 = self.d0_us.max(100.0);
        let g_max = self.g_max_bps.max(self.bw_est_bps).max(1.0);
        let x_hi = if let Some(w_max) = self.w_max_ratio {
            w_max.clamp(0.90, 1.35)
        } else if self.dial > 0 {
            1.25
        } else {
            1.10
        };
        let x_candidates = [0.85, 0.92, 0.96, 1.00, 1.04, 1.10, x_hi];
        let y_steps = 12usize;
        let y_max = y_cap.clamp(0.0, 0.60);

        let mut best_x = self.x.clamp(0.85, x_hi);
        let mut best_y = 0.0;
        let mut best_u = -1.0_f64;

        for &xc in &x_candidates {
            if xc > x_hi + 1e-6 {
                continue;
            }
            for yi in 0..=y_steps {
                let yc = if y_max <= 1e-6 {
                    if yi > 0 {
                        break;
                    }
                    0.0
                } else {
                    y_max * (yi as f64 / y_steps as f64)
                };
                let w_wire = xc * (1.0 + yc);
                let p_w = self.loss_curve(w_wire);
                let p_fail = fec_block_fail_prob(p_w, self.l_burst, self.window_k, yc);
                // Controllable queuing only from pushing wire load above BDP (capped by W_max)
                let w_eff = if let Some(w_max) = self.w_max_ratio {
                    w_wire.min(w_max)
                } else {
                    w_wire
                };
                let q_model_us = d0 * (w_eff - 1.0).max(0.0);
                let (d_avg_sim, d_p95_sim) = simulate_delivery_delay_us(d0, q_model_us, p_fail);

                // Net payload goodput on the wire pipe capped at BtlBw (`bw_est_bps`):
                // Wire rate is min(w_wire, 1.0) * bw_est_bps, payload fraction is 1 / (1 + y),
                // and unrecovered packets consume ARQ retransmissions.
                let wire_util = w_wire.min(1.0);
                let net_payload_frac = (1.0 - p_fail) / (1.0 + yc);
                let g_sim = self.bw_est_bps * wire_util * net_payload_frac;

                let u = evaluate_utility(g_sim, g_max, d0, d_avg_sim, d_p95_sim, self.dial);
                if u > best_u + 1e-6 {
                    best_u = u;
                    best_x = xc;
                    best_y = yc;
                }
            }
        }
        (best_x, best_y, best_u)
    }

    pub(super) fn next_rademacher(&mut self) -> f64 {
        // xorshift64*
        let mut s = self.spsa_rng;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.spsa_rng = s;
        if (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 63) == 0 {
            1.0
        } else {
            -1.0
        }
    }

    pub(super) fn record_rtt_sample(&mut self, rtt_us: f64) {
        let rtt = rtt_us.max(200.0);
        if self.rtt_count == 0 {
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
                    // Genuine upward base-RTT route shift sustained for >= 80..120 RTTs
                    self.d0_us = win_min;
                    self.sustained_q_rtts = 0;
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
    }

    /// 3-point median filter over the most recent RTT observations: completely rejects
    /// isolated single-RTT Wi-Fi/cellular latency spikes (e.g., a 400ms beacon/roaming hiccup)
    /// while responding within 2 RTTs to genuine standing queue inflation.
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

    /// Returns `(avg, p50, p95)` over the sliding RTT window using a zero-alloc stack buffer.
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_slow_loop(
        &mut self,
        obs: &UtilityObservation,
        is_ultra_low_rtt: bool,
        unqueued: bool,
        p_eff: f64,
        y_cap: f64,
        y_analytic: f64,
        cur_avg: f64,
        cur_p95: f64,
        u_now: f64,
    ) {
        let clean_cruise = p_eff == 0.0 && unqueued && self.policer_cooldown == 0;
        let turbo_unqueued = self.dial >= 100 && unqueued && self.policer_cooldown == 0;
        let y_wire = self.output_y();
        let arq_bulk_unqueued = self.dial >= 0
            && unqueued
            && self.policer_cooldown == 0
            && self.w_max_ratio.is_none()
            && y_wire == 0.0;
        let x_min = if turbo_unqueued && p_eff > 0.0 {
            // On an unqueued link with established random loss and 0% FEC (dial=100),
            // ARQ retransmissions consume ~p/(1-p) wire share; floor `x_min` at `1.03` so
            // steady-state wire pacing matches BBRv3 without dipping below bottleneck rate.
            1.03
        } else if arq_bulk_unqueued && self.p_base >= 0.03 {
            // At dial=0 cruise gently at 101% of bottleneck rate to avoid creeping the queue up.
            1.01
        } else if (clean_cruise && self.dial >= 0) || turbo_unqueued {
            // All non-negative dials (`dial ∈ [0, 100]`) on clean 0%-loss links — and
            // `dial == 100` (BBR-turbo) on non-congestive unqueued links — must sustain
            // full BBR-grade line-rate throughput.
            1.00
        } else if arq_bulk_unqueued {
            1.00
        } else {
            0.55
        };
        let x_max = if self.policer_cooldown > 0 {
            1.00
        } else if self.dial > 0 {
            1.80
        } else {
            1.35
        };
        let y_max = if p_eff == 0.0 || y_cap == 0.0 {
            0.0
        } else {
            y_cap
        };

        // Apply zero-alloc Residual MLP v3 (`12 -> 48 -> 24 -> 2`, 7.32 KiB) in steady state
        // when SPSA is idle, blending gently and respecting all hard guardrails & OOD damping.
        if !is_ultra_low_rtt && matches!(self.spsa_state, SpsaState::Idle) && self.rtt_count >= 2 {
            let d0 = self.d0_us.max(100.0);
            let cap_ref = self.bw_est_bps.max(obs.goodput_bps).max(1.0);
            let y_for_ml = if self.model_active() {
                y_wire
            } else {
                y_analytic
            };
            let feats = [
                (f64::from(self.dial) / 100.0).clamp(-1.0, 1.0) as f32,
                (self.p_fast * 2.0).clamp(0.0, 1.0) as f32,
                (self.p_slow * 2.0).clamp(0.0, 1.0) as f32,
                ((self.l_burst.clamp(1.0, 8.0) - 1.0) / 7.0).clamp(0.0, 1.0) as f32,
                (((obs.rtt_us - d0) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((cur_p95 - cur_avg) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((cur_avg - d0) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((obs.rank_deficit as f64) / f64::from(self.window_k.max(4))) / 2.0)
                    .clamp(0.0, 1.0) as f32,
                ((obs.goodput_bps / cap_ref) / 1.25).clamp(0.0, 1.0) as f32,
                ((self.d0_us.max(200.0).log10() - 2.30103) / 3.2).clamp(0.0, 1.0) as f32,
                ((self.x - 1.0) / 0.8).clamp(-1.0, 1.0) as f32,
                (y_for_ml / 0.60).clamp(0.0, 1.0) as f32,
            ];
            self.last_feats = Some(feats);
            let (x_ml, y_ml) =
                crate::ml_residual::apply_residual(self.x, y_for_ml, &feats, self.dial, p_eff);
            let x_ml_eff = if turbo_unqueued || (arq_bulk_unqueued && self.p_base >= 0.02) {
                x_ml.max(self.x)
            } else {
                x_ml
            };
            self.x = (0.70 * self.x + 0.30 * x_ml_eff).clamp(x_min, x_max);
            if y_max > 0.0 {
                let y_ml_clamped = y_ml.clamp(y_analytic * 0.88, (y_analytic * 1.12).min(y_max));
                self.y = (0.85 * self.y + 0.15 * y_ml_clamped).clamp(0.0, y_max);
            } else {
                self.y = 0.0;
            }
        }

        // Probe step sizes decay gently with iteration count
        let k_f = (self.spsa_iter as f64) + 1.0;
        let c_x = (0.050 / k_f.powf(0.10)).clamp(0.020, 0.055);
        let c_y = if y_max == 0.0 {
            0.0 // Strictly zero FEC probing on clean links or dial=100!
        } else {
            (y_analytic * 0.15 / k_f.powf(0.10)).clamp(0.003, 0.025)
        };
        let a_x = (0.040 / k_f.powf(0.18)).clamp(0.012, 0.045);
        let a_y = if y_max == 0.0 {
            0.0
        } else {
            (y_analytic * 0.12 / k_f.powf(0.18)).clamp(0.002, 0.020)
        };
        let probe_x_min = (x_min - c_x).max(0.55);

        match self.spsa_state {
            SpsaState::Idle => {
                if arq_bulk_unqueued {
                    return;
                }
                if self.spsa_cooldown > 0 {
                    self.spsa_cooldown -= 1;
                } else {
                    self.spsa_base_x = self.x;
                    self.spsa_base_y = self.y;
                    self.spsa_delta_x = self.next_rademacher();
                    self.spsa_delta_y = self.next_rademacher();
                    // Alternate probe order (+ then - vs - then +) to cancel channel drift
                    self.spsa_sign_first = if self.spsa_iter.is_multiple_of(2) {
                        1.0
                    } else {
                        -1.0
                    };
                    self.x = (self.spsa_base_x + self.spsa_sign_first * c_x * self.spsa_delta_x)
                        .clamp(probe_x_min, x_max);
                    self.y = (self.spsa_base_y + self.spsa_sign_first * c_y * self.spsa_delta_y)
                        .clamp(0.0, y_max);
                    self.spsa_x_first = self.x;
                    self.spsa_y_first = self.y;
                    self.spsa_u_accum = 0.0;
                    self.spsa_u_count = 0;
                    self.spsa_state = SpsaState::ProbeFirst { remaining_rtts: 2 };
                }
            }
            SpsaState::ProbeFirst { remaining_rtts } => {
                self.spsa_u_accum += u_now;
                self.spsa_u_count += 1;
                if remaining_rtts <= 1 {
                    self.spsa_u_first = self.spsa_u_accum / f64::from(self.spsa_u_count.max(1));
                    let sign_second = -self.spsa_sign_first;
                    self.x = (self.spsa_base_x + sign_second * c_x * self.spsa_delta_x)
                        .clamp(probe_x_min, x_max);
                    self.y = (self.spsa_base_y + sign_second * c_y * self.spsa_delta_y)
                        .clamp(0.0, y_max);
                    self.spsa_x_second = self.x;
                    self.spsa_y_second = self.y;
                    self.spsa_u_accum = 0.0;
                    self.spsa_u_count = 0;
                    self.spsa_state = SpsaState::ProbeSecond { remaining_rtts: 2 };
                } else {
                    self.spsa_state = SpsaState::ProbeFirst {
                        remaining_rtts: remaining_rtts - 1,
                    };
                }
            }
            SpsaState::ProbeSecond { remaining_rtts } => {
                self.spsa_u_accum += u_now;
                self.spsa_u_count += 1;
                if remaining_rtts <= 1 {
                    let u_second = self.spsa_u_accum / f64::from(self.spsa_u_count.max(1));
                    let (u_plus, u_minus, x_plus, x_minus, y_plus, y_minus) =
                        if self.spsa_sign_first > 0.0 {
                            (
                                self.spsa_u_first,
                                u_second,
                                self.spsa_x_first,
                                self.spsa_x_second,
                                self.spsa_y_first,
                                self.spsa_y_second,
                            )
                        } else {
                            (
                                u_second,
                                self.spsa_u_first,
                                self.spsa_x_second,
                                self.spsa_x_first,
                                self.spsa_y_second,
                                self.spsa_y_first,
                            )
                        };
                    let du = u_plus - u_minus;

                    let dx_span = x_plus - x_minus;
                    if dx_span.abs() >= 1e-4 {
                        let gx = du / dx_span;
                        self.spsa_grad_x_ema = 0.5 * self.spsa_grad_x_ema + 0.5 * gx;
                    }
                    let step_x = (a_x * self.spsa_grad_x_ema).clamp(-0.08, 0.08);
                    self.x = (self.spsa_base_x + step_x).clamp(x_min, x_max);

                    if c_y > 0.0 {
                        let dy_span = y_plus - y_minus;
                        if dy_span.abs() >= 1e-4 {
                            let gy = du / dy_span;
                            self.spsa_grad_y_ema = 0.5 * self.spsa_grad_y_ema + 0.5 * gy;
                        }
                        let step_y = (a_y * self.spsa_grad_y_ema).clamp(-0.025, 0.025);
                        let y_lo = if self.dial < 0 {
                            y_analytic * 0.95
                        } else {
                            y_analytic * 0.85
                        };
                        let y_hi = (y_analytic * 1.15).min(y_max);
                        self.y = (self.spsa_base_y + step_y).clamp(y_lo.min(y_hi), y_hi);
                    } else {
                        self.y = 0.0;
                    }

                    self.spsa_iter = self.spsa_iter.saturating_add(1);
                    self.spsa_state = SpsaState::Idle;
                    self.spsa_cooldown = 6;
                } else {
                    self.spsa_state = SpsaState::ProbeSecond {
                        remaining_rtts: remaining_rtts - 1,
                    };
                }
            }
        }
    }
}
