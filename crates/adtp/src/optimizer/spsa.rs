//! 2D Utility model solver, Residual MLP micro-compensation, and SPSA slow-loop tuner (`SpsaTuner`).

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

#[derive(Clone, Debug)]
pub(super) struct SpsaTuner {
    pub(super) state: SpsaState,
    pub(super) cooldown: u8,
    pub(super) iter: u64,
    pub(super) base_x: f64,
    pub(super) base_y: f64,
    pub(super) x_first: f64,
    pub(super) x_second: f64,
    pub(super) y_first: f64,
    pub(super) y_second: f64,
    pub(super) delta_x: f64,
    pub(super) delta_y: f64,
    pub(super) sign_first: f64,
    pub(super) u_accum: f64,
    pub(super) u_count: u8,
    pub(super) u_first: f64,
    pub(super) grad_x_ema: f64,
    pub(super) grad_y_ema: f64,
    pub(super) rng: u64,
    pub(super) last_feats: Option<[f32; 12]>,
}

impl SpsaTuner {
    pub(super) fn new() -> Self {
        Self {
            state: SpsaState::Idle,
            cooldown: 6,
            iter: 0,
            base_x: 1.0,
            base_y: 0.0,
            x_first: 1.0,
            x_second: 1.0,
            y_first: 0.0,
            y_second: 0.0,
            delta_x: 1.0,
            delta_y: 1.0,
            sign_first: 1.0,
            u_accum: 0.0,
            u_count: 0,
            u_first: 0.0,
            grad_x_ema: 0.0,
            grad_y_ema: 0.0,
            rng: 0x9E37_79B9_7F4A_7C15,
            last_feats: None,
        }
    }

    #[inline]
    pub(super) fn is_idle(&self) -> bool {
        matches!(self.state, SpsaState::Idle)
    }

    #[inline]
    pub(super) fn reset(&mut self, cooldown: u8) {
        self.state = SpsaState::Idle;
        self.cooldown = cooldown;
    }

    #[inline]
    pub(super) fn reset_with_grads(&mut self, cooldown: u8) {
        self.state = SpsaState::Idle;
        self.cooldown = cooldown;
        self.grad_x_ema = 0.0;
        self.grad_y_ema = 0.0;
    }

    pub(super) fn next_rademacher(&mut self) -> f64 {
        let mut s = self.rng;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.rng = s;
        if (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 63) == 0 {
            1.0
        } else {
            -1.0
        }
    }
}

impl UtilityOptimizer {
    #[inline]
    pub fn loss_curve(&self, wire_load: f64) -> f64 {
        self.policer.loss_curve(wire_load)
    }

    pub fn solve_model_xy(&self, y_cap: f64) -> (f64, f64, f64) {
        let d0 = self.delay.d0_us.max(100.0);
        let g_max = self.bw.g_max_bps.max(self.bw.bw_est_bps).max(1.0);
        let x_hi = if let Some(w_max) = self.policer.w_max_ratio {
            w_max.clamp(0.90, 1.35)
        } else if self.dial > 0 {
            1.25
        } else {
            1.10
        };
        let x_candidates = [0.85, 0.92, 0.96, 1.00, 1.04, 1.10, x_hi];
        let y_steps = 12usize;
        let y_max = y_cap.clamp(0.0, 0.60);

        let mut best_x = self.pacing.x.clamp(0.85, x_hi);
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
                let p_fail = fec_block_fail_prob(p_w, self.policer.l_burst, self.window_k, yc);
                let w_eff = if let Some(w_max) = self.policer.w_max_ratio {
                    w_wire.min(w_max)
                } else {
                    w_wire
                };
                let q_model_us = d0 * (w_eff - 1.0).max(0.0);
                let (d_avg_sim, d_p95_sim) = simulate_delivery_delay_us(d0, q_model_us, p_fail);

                let wire_util = w_wire.min(1.0);
                let net_payload_frac = (1.0 - p_fail) / (1.0 + yc);
                let g_sim = self.bw.bw_est_bps * wire_util * net_payload_frac;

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
        let clean_cruise = p_eff == 0.0 && unqueued && self.policer.policer_cooldown == 0;
        let turbo_unqueued = self.dial >= 100 && unqueued && self.policer.policer_cooldown == 0;
        let y_wire = self.output_y();
        let non_neg_unqueued = self.dial >= 0
            && unqueued
            && self.policer.policer_cooldown == 0
            && self.policer.w_max_ratio.is_none();
        let arq_bulk_unqueued = non_neg_unqueued && y_wire == 0.0;
        let x_min = if turbo_unqueued && p_eff > 0.0 {
            1.03
        } else if non_neg_unqueued && self.policer.p_base >= 0.005 {
            1.01
        } else if (clean_cruise && self.dial >= 0) || turbo_unqueued || non_neg_unqueued {
            1.00
        } else {
            0.55
        };
        let x_max = if self.policer.policer_cooldown > 0 {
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

        if !is_ultra_low_rtt && self.spsa.is_idle() && self.rtt_count >= 2 {
            let d0 = self.delay.d0_us.max(100.0);
            let cap_ref = self.bw.bw_est_bps.max(obs.goodput_bps).max(1.0);
            let y_for_ml = if self.model_active() {
                y_wire
            } else {
                y_analytic
            };
            let feats = [
                (f64::from(self.dial) / 100.0).clamp(-1.0, 1.0) as f32,
                (self.policer.p_fast * 2.0).clamp(0.0, 1.0) as f32,
                (self.policer.p_slow * 2.0).clamp(0.0, 1.0) as f32,
                ((self.policer.l_burst.clamp(1.0, 8.0) - 1.0) / 7.0).clamp(0.0, 1.0) as f32,
                (((obs.rtt_us - d0) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((cur_p95 - cur_avg) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((cur_avg - d0) / d0) / 3.0).clamp(0.0, 1.0) as f32,
                (((obs.rank_deficit as f64) / f64::from(self.window_k.max(4))) / 2.0)
                    .clamp(0.0, 1.0) as f32,
                ((obs.goodput_bps / cap_ref) / 1.25).clamp(0.0, 1.0) as f32,
                ((self.delay.d0_us.max(200.0).log10() - 2.30103) / 3.2).clamp(0.0, 1.0) as f32,
                ((self.pacing.x - 1.0) / 0.8).clamp(-1.0, 1.0) as f32,
                (y_for_ml / 0.60).clamp(0.0, 1.0) as f32,
            ];
            self.spsa.last_feats = Some(feats);
            let (x_ml, y_ml) = crate::ml_residual::apply_residual(
                self.pacing.x,
                y_for_ml,
                &feats,
                self.dial,
                p_eff,
            );
            let x_ml_eff = if turbo_unqueued || non_neg_unqueued {
                x_ml.max(self.pacing.x)
            } else {
                x_ml
            };
            self.pacing.x = (0.70 * self.pacing.x + 0.30 * x_ml_eff).clamp(x_min, x_max);
            if y_max > 0.0 {
                let y_ml_clamped = y_ml.clamp(y_analytic * 0.88, (y_analytic * 1.12).min(y_max));
                self.y = (0.85 * self.y + 0.15 * y_ml_clamped).clamp(0.0, y_max);
            } else {
                self.y = 0.0;
            }
        }

        let k_f = (self.spsa.iter as f64) + 1.0;
        let c_x = (0.050 / k_f.powf(0.10)).clamp(0.020, 0.055);
        let c_y = if y_max == 0.0 {
            0.0
        } else {
            (y_analytic * 0.15 / k_f.powf(0.10)).clamp(0.003, 0.025)
        };
        let a_x = (0.040 / k_f.powf(0.18)).clamp(0.012, 0.045);
        let a_y = if y_max == 0.0 {
            0.0
        } else {
            (y_analytic * 0.12 / k_f.powf(0.18)).clamp(0.002, 0.020)
        };
        let probe_x_min = if non_neg_unqueued {
            x_min
        } else {
            (x_min - c_x).max(0.55)
        };

        match self.spsa.state {
            SpsaState::Idle => {
                if arq_bulk_unqueued {
                    return;
                }
                if self.spsa.cooldown > 0 {
                    self.spsa.cooldown -= 1;
                } else {
                    self.spsa.base_x = self.pacing.x;
                    self.spsa.base_y = self.y;
                    self.spsa.delta_x = self.spsa.next_rademacher();
                    self.spsa.delta_y = self.spsa.next_rademacher();
                    self.spsa.sign_first = if self.spsa.iter.is_multiple_of(2) {
                        1.0
                    } else {
                        -1.0
                    };
                    self.pacing.x = (self.spsa.base_x
                        + self.spsa.sign_first * c_x * self.spsa.delta_x)
                        .clamp(probe_x_min, x_max);
                    self.y = (self.spsa.base_y + self.spsa.sign_first * c_y * self.spsa.delta_y)
                        .clamp(0.0, y_max);
                    self.spsa.x_first = self.pacing.x;
                    self.spsa.y_first = self.y;
                    self.spsa.u_accum = 0.0;
                    self.spsa.u_count = 0;
                    self.spsa.state = SpsaState::ProbeFirst { remaining_rtts: 2 };
                }
            }
            SpsaState::ProbeFirst { remaining_rtts } => {
                self.spsa.u_accum += u_now;
                self.spsa.u_count += 1;
                if remaining_rtts <= 1 {
                    self.spsa.u_first = self.spsa.u_accum / f64::from(self.spsa.u_count.max(1));
                    let sign_second = -self.spsa.sign_first;
                    self.pacing.x = (self.spsa.base_x + sign_second * c_x * self.spsa.delta_x)
                        .clamp(probe_x_min, x_max);
                    self.y = (self.spsa.base_y + sign_second * c_y * self.spsa.delta_y)
                        .clamp(0.0, y_max);
                    self.spsa.x_second = self.pacing.x;
                    self.spsa.y_second = self.y;
                    self.spsa.u_accum = 0.0;
                    self.spsa.u_count = 0;
                    self.spsa.state = SpsaState::ProbeSecond { remaining_rtts: 2 };
                } else {
                    self.spsa.state = SpsaState::ProbeFirst {
                        remaining_rtts: remaining_rtts - 1,
                    };
                }
            }
            SpsaState::ProbeSecond { remaining_rtts } => {
                self.spsa.u_accum += u_now;
                self.spsa.u_count += 1;
                if remaining_rtts <= 1 {
                    let u_second = self.spsa.u_accum / f64::from(self.spsa.u_count.max(1));
                    let (u_plus, u_minus, x_plus, x_minus, y_plus, y_minus) =
                        if self.spsa.sign_first > 0.0 {
                            (
                                self.spsa.u_first,
                                u_second,
                                self.spsa.x_first,
                                self.spsa.x_second,
                                self.spsa.y_first,
                                self.spsa.y_second,
                            )
                        } else {
                            (
                                u_second,
                                self.spsa.u_first,
                                self.spsa.x_second,
                                self.spsa.x_first,
                                self.spsa.y_second,
                                self.spsa.y_first,
                            )
                        };
                    let du = u_plus - u_minus;

                    let dx_span = x_plus - x_minus;
                    if dx_span.abs() >= 1e-4 {
                        let gx = du / dx_span;
                        self.spsa.grad_x_ema = 0.5 * self.spsa.grad_x_ema + 0.5 * gx;
                    }
                    let step_x = (a_x * self.spsa.grad_x_ema).clamp(-0.08, 0.08);
                    self.pacing.x = (self.spsa.base_x + step_x).clamp(x_min, x_max);

                    if c_y > 0.0 {
                        let dy_span = y_plus - y_minus;
                        if dy_span.abs() >= 1e-4 {
                            let gy = du / dy_span;
                            self.spsa.grad_y_ema = 0.5 * self.spsa.grad_y_ema + 0.5 * gy;
                        }
                        let step_y = (a_y * self.spsa.grad_y_ema).clamp(-0.025, 0.025);
                        let y_lo = if self.dial < 0 {
                            y_analytic * 0.95
                        } else {
                            y_analytic * 0.85
                        };
                        let y_hi = (y_analytic * 1.15).min(y_max);
                        self.y = (self.spsa.base_y + step_y).clamp(y_lo.min(y_hi), y_hi);
                    } else {
                        self.y = 0.0;
                    }

                    self.spsa.iter = self.spsa.iter.saturating_add(1);
                    self.spsa.state = SpsaState::Idle;
                    self.spsa.cooldown = 6;
                } else {
                    self.spsa.state = SpsaState::ProbeSecond {
                        remaining_rtts: remaining_rtts - 1,
                    };
                }
            }
        }
    }
}
