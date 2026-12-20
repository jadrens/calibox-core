#!/usr/bin/env python3
"""
Pure-NumPy trainer + OOD ablation for ADTP Residual ML Scheduler (12 -> 32 -> 16 -> 2).
Mirrors `train_scheduler_colab.py` exactly (same 6-channel 143-point counterfactual grid,
Huber loss + zero-loss suppression penalty, AdamW + cosine LR, SiLU activation) without
requiring PyTorch, and exports `tools/adtp_ml/generated_ml_weights.rs`.
"""

from __future__ import annotations

import argparse
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np

INPUT_DIM = 12
HIDDEN1_DIM = 48
HIDDEN2_DIM = 24
OUTPUT_DIM = 2

MAX_DX = 0.25
MAX_DY = 0.15
OOD_Z_SOFT = 3.2
OOD_Z_HARD = 5.5

SCENARIO_NAMES = (
    "Clean",
    "Random",
    "GE_Burst",
    "WiFi_Jitter",
    "Severe_Loss",
    "Policer",
    "Pure_Reorder",
    "BW_Collapse",
    "Coexist_BBR",
    "Rev_ACK_Loss",
)


def utility_weights_from_dial(dial: int) -> Tuple[float, float, float]:
    d = max(-100, min(100, int(dial)))
    u = d / 100.0
    if u >= 0.0:
        return (0.50 + 0.35 * u, 0.25 - 0.175 * u, 0.25 - 0.175 * u)
    return (0.50 + 0.30 * u, 0.25 - 0.10 * u, 0.25 - 0.20 * u)


def evaluate_utility(
    goodput_bps: float,
    g_max_bps: float,
    d0_us: float,
    d_avg_us: float,
    d_p95_us: float,
    dial: int,
) -> float:
    a, b, c = utility_weights_from_dial(dial)
    d0 = max(d0_us, 100.0)
    g_norm = min(1.25, max(0.0, goodput_bps / g_max_bps)) if g_max_bps > 1.0 else 0.0
    a_delay = max(0.0, (d_avg_us - d0) / d0)
    j_tail = max(0.0, (d_p95_us - d0) / d0)
    return a * g_norm + b / (1.0 + a_delay) + c / (1.0 + j_tail)


def target_failure_prob(dial: int) -> float:
    s = float(max(-100, min(100, int(dial))))
    if s <= 0.0:
        return 10.0 ** (-2.0 + s / 25.0)
    return min(0.08, 0.01 * (10.0 ** (0.9 * (s / 100.0))))


def analytic_redundancy(p_hat: float, l_burst: float, window_k: int, dial: int) -> float:
    if p_hat < 0.001:
        return 0.0
    p = min(0.45, max(0.001, p_hat))
    lb = min(8.0, max(1.0, l_burst))
    k = float(min(64, max(4, int(window_k))))
    delta = target_failure_prob(dial)
    base_z = math.sqrt(2.0 * math.log(1.0 / delta))
    if dial > 0:
        u = dial / 100.0
        z = base_z * max(0.15, 0.45 - 0.30 * u)
    elif dial == 0:
        z = base_z * 0.55
    else:
        u = (-dial) / 100.0
        z = base_z * (0.55 + 0.30 * u)
    burst_var_factor = min(9.0, max(1.0, 2.0 * lb - 1.0))
    m = k * p / (1.0 - p)
    for _ in range(4):
        n = k + m
        mean_loss = n * p
        std_loss = math.sqrt(n * p * (1.0 - p) * burst_var_factor)
        m = min(k * 0.65, max(0.0, mean_loss + z * std_loss))
    max_y = 0.30 if dial > 0 else 0.60
    return min(max_y, max(0.0, m / k))


def analytic_base_x(dial: int, net_q_ratio: float, d0_us: float, mad_rtt_us: float) -> float:
    dial_u = max(-100, min(100, int(dial))) / 100.0
    if dial < 0:
        x_nom = 0.96 + 0.04 * (1.0 + dial_u)
    elif dial > 0:
        x_nom = 1.04 + 0.14 * dial_u
    else:
        x_nom = 1.00
    q_abs_floor_us = min(25_000.0, max(3_000.0, 2.8 * mad_rtt_us))
    q_us = max(0.0, net_q_ratio * max(d0_us, 100.0))
    excess_q_ratio = max(0.0, q_us - q_abs_floor_us) / max(d0_us, 1_000.0)
    q_guard = (0.18 + 0.08 * dial_u) if dial_u <= 0.0 else (0.18 + 0.32 * dial_u)
    if excess_q_ratio > q_guard:
        x_nom *= 0.88 if excess_q_ratio <= q_guard * 1.6 else 0.78
    x_max = 1.80 if dial > 0 else 1.35
    return min(x_max, max(0.55, x_nom))


def pack_features(
    dial: int,
    p_fast: float,
    p_slow: float,
    l_burst: float,
    rtt_us: float,
    d0_us: float,
    d_avg_us: float,
    d_p95_us: float,
    rank_deficit: float,
    window_k: int,
    goodput_bps: float,
    g_max_bps: float,
    x_base: float,
    y_base: float,
) -> np.ndarray:
    d0 = max(d0_us, 100.0)
    f0 = max(-1.0, min(1.0, dial / 100.0))
    f1 = min(1.0, max(0.0, p_fast * 2.0))
    f2 = min(1.0, max(0.0, p_slow * 2.0))
    f3 = min(1.0, max(0.0, (min(8.0, max(1.0, l_burst)) - 1.0) / 7.0))
    f4 = min(1.0, max(0.0, ((rtt_us - d0) / d0) / 3.0))
    f5 = min(1.0, max(0.0, ((d_p95_us - d_avg_us) / d0) / 3.0))
    f6 = min(1.0, max(0.0, ((d_avg_us - d0) / d0) / 3.0))
    f7 = min(1.0, max(0.0, (rank_deficit / max(4, window_k)) / 2.0))
    f8 = min(1.0, max(0.0, (goodput_bps / max(g_max_bps, 1.0)) / 1.25))
    f9 = min(1.0, max(0.0, (math.log10(max(d0_us, 200.0)) - 2.30103) / 3.2))
    f10 = max(-1.0, min(1.0, (x_base - 1.0) / 0.8))
    f11 = min(1.0, max(0.0, y_base / 0.60))
    return np.array([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11], dtype=np.float32)


@dataclass
class ChannelParams:
    scenario_id: int
    d0_us: float
    bw_bps: float
    p_loss: float
    l_burst: float
    jitter_us: float
    policer_knee: float
    bufferbloat_gain: float
    window_k: int


def sample_channel_params(scenario_id: int, rng: np.random.Generator) -> ChannelParams:
    window_k = int(rng.choice([8, 16, 32]))
    bw_bps = float(10.0 ** rng.uniform(6.0, 8.2))
    if scenario_id == 0:
        d0_us = float(rng.choice([rng.uniform(400.0, 3_000.0), rng.uniform(15_000.0, 140_000.0)]))
        return ChannelParams(0, d0_us, bw_bps, 0.0, 1.0, rng.uniform(150.0, 1_500.0), 0.0, 1.0, window_k)
    if scenario_id == 1:
        return ChannelParams(1, float(rng.uniform(20_000.0, 120_000.0)), bw_bps, float(rng.uniform(0.01, 0.06)), float(rng.uniform(1.0, 1.35)), float(rng.uniform(500.0, 3_000.0)), 0.0, 1.0, window_k)
    if scenario_id == 2:
        return ChannelParams(2, float(rng.uniform(30_000.0, 150_000.0)), bw_bps, float(rng.uniform(0.04, 0.12)), float(rng.uniform(2.0, 4.8)), float(rng.uniform(1_000.0, 6_000.0)), 0.0, 1.15, window_k)
    if scenario_id == 3:
        p_loss = 0.0 if rng.random() < 0.35 else float(rng.uniform(0.005, 0.03))
        return ChannelParams(3, float(rng.uniform(10_000.0, 55_000.0)), bw_bps, p_loss, float(rng.uniform(1.0, 1.8)) if p_loss > 0 else 1.0, float(rng.uniform(6_000.0, 26_000.0)), 0.0, 0.85, window_k)
    if scenario_id == 4:
        return ChannelParams(4, float(rng.uniform(40_000.0, 260_000.0)), bw_bps, float(rng.uniform(0.10, 0.28)), float(rng.uniform(1.8, 5.2)), float(rng.uniform(3_000.0, 25_000.0)), 0.0, 1.65, window_k)
    if scenario_id == 5:
        policer_p_loss = 0.0 if rng.random() < 0.45 else float(rng.uniform(0.005, 0.025))
        return ChannelParams(5, float(rng.uniform(18_000.0, 110_000.0)), bw_bps, policer_p_loss, float(rng.uniform(1.2, 3.2)), float(rng.uniform(500.0, 4_000.0)), float(rng.uniform(0.88, 1.04)), 0.30, window_k)
    if scenario_id == 6:
        # Pure packet reordering (0% true loss, elevated jitter/reorder spread)
        return ChannelParams(6, float(rng.uniform(15_000.0, 120_000.0)), bw_bps, 0.0, 1.0, float(rng.uniform(12_000.0, 55_000.0)), 0.0, 0.70, window_k)
    if scenario_id == 7:
        # Mid-transfer bandwidth collapse (sudden tight bottleneck knee + shallow buffer)
        return ChannelParams(7, float(rng.uniform(20_000.0, 100_000.0)), float(10.0 ** rng.uniform(6.0, 7.3)), float(rng.uniform(0.0, 0.02)), float(rng.uniform(1.0, 2.5)), float(rng.uniform(1_000.0, 8_000.0)), float(rng.uniform(0.82, 0.98)), 0.55, window_k)
    if scenario_id == 8:
        # Shared bottleneck coexistence with competing TCP CUBIC/BBR flows
        return ChannelParams(8, float(rng.uniform(20_000.0, 100_000.0)), float(10.0 ** rng.uniform(6.5, 7.8)), float(rng.uniform(0.002, 0.03)), float(rng.uniform(1.2, 2.5)), float(rng.uniform(2_000.0, 12_000.0)), float(rng.uniform(0.95, 1.08)), 1.35, window_k)
    # scenario_id == 9: Asymmetric reverse ACK loss (0% forward loss, inflated ACK/RTT variance)
    return ChannelParams(9, float(rng.uniform(20_000.0, 140_000.0)), bw_bps, 0.0, 1.0, float(rng.uniform(4_000.0, 22_000.0)), 0.0, 0.90, window_k)


def eval_channel_physics(ch: ChannelParams, x_arr: np.ndarray, y_arr: np.ndarray):
    q_ratio = np.maximum(0.0, x_arr - 1.0) * ch.bufferbloat_gain
    rtt_us = ch.d0_us * (1.0 + q_ratio)
    if ch.policer_knee > 0.0:
        excess = np.maximum(0.0, x_arr - ch.policer_knee)
        p_policer = np.clip(excess / np.maximum(x_arr, 1e-3) * 0.92, 0.0, 0.65)
    else:
        p_policer = np.zeros_like(x_arr)
    p_overflow = np.clip((x_arr - 2.2) * 0.45, 0.0, 0.5)
    p_tot = np.clip(1.0 - (1.0 - ch.p_loss) * (1.0 - p_policer) * (1.0 - p_overflow), 0.0, 0.70)

    k = float(ch.window_k)
    n_blk = k * (1.0 + y_arr)
    m_rep = k * y_arr
    f_b = min(9.0, max(1.0, 2.0 * ch.l_burst - 1.0))
    std_lost = np.sqrt(np.maximum(1e-9, n_blk * p_tot * (1.0 - p_tot) * f_b))
    rep_recv = m_rep * (1.0 - p_tot)
    z_margin = (rep_recv - k * p_tot) / np.maximum(std_lost, 1e-4)
    p_block_fail = np.where(p_tot < 1e-4, 0.0, 1.0 / (1.0 + np.exp(np.clip(1.702 * z_margin, -20.0, 20.0))))

    src_frac = 1.0 / (1.0 + y_arr)
    delivered_phys = ch.bw_bps * np.minimum(1.0, x_arr) * (1.0 - p_tot)
    eff_recovery = 1.0 - p_block_fail * np.minimum(0.45, p_tot * 1.8)
    goodput_bps = np.minimum(ch.bw_bps * src_frac, delivered_phys * src_frac / np.maximum(1.0 - p_tot, 0.25) * eff_recovery)
    goodput_bps = np.maximum(0.0, goodput_bps)

    fec_wait_us = np.where(p_tot > 1e-4, np.minimum(4_000.0, (1.0 + y_arr) * 450.0), 0.0)
    arq_stall_us = p_block_fail * (rtt_us * 1.25)
    d_avg_us = rtt_us + 0.35 * ch.jitter_us + p_tot * fec_wait_us + arq_stall_us * 0.55
    d_p95_us = rtt_us + 1.65 * ch.jitter_us + p_tot * fec_wait_us + np.where(p_block_fail > 0.05, rtt_us * 1.25, arq_stall_us * 2.2)
    return goodput_bps, rtt_us, d_avg_us, d_p95_us, p_tot


def synthesize_counterfactual_dataset(num_samples: int, seed: int) -> Dict[str, np.ndarray]:
    rng = np.random.default_rng(seed)
    x_grid = np.linspace(0.60, 1.75, 13, dtype=np.float64)
    y_grid = np.array([0.0, 0.03, 0.06, 0.10, 0.15, 0.20, 0.26, 0.33, 0.40, 0.48, 0.56], dtype=np.float64)
    xx, yy = np.meshgrid(x_grid, y_grid, indexing="ij")
    xx_flat = xx.ravel()
    yy_flat = yy.ravel()

    features = np.zeros((num_samples, INPUT_DIM), dtype=np.float32)
    targets = np.zeros((num_samples, OUTPUT_DIM), dtype=np.float32)
    scenarios = np.zeros((num_samples,), dtype=np.int64)
    dials = np.zeros((num_samples,), dtype=np.int64)
    p_effs = np.zeros((num_samples,), dtype=np.float32)
    x_bases = np.zeros((num_samples,), dtype=np.float32)
    y_bases = np.zeros((num_samples,), dtype=np.float32)
    u_grids = np.zeros((num_samples,), dtype=np.float32)
    u_bases = np.zeros((num_samples,), dtype=np.float32)
    g_maxs = np.zeros((num_samples,), dtype=np.float64)
    ch_meta: List[ChannelParams] = []

    for i in range(num_samples):
        sc_id = i % len(SCENARIO_NAMES)
        ch = sample_channel_params(sc_id, rng)
        dial = int(rng.choice([-100, -50, 0, 50, 100])) if rng.random() < 0.35 else int(rng.integers(-100, 101))

        gp_g, _, davg_g, dp95_g, _ = eval_channel_physics(ch, xx_flat, yy_flat)
        g_max = float(np.max(gp_g))
        a, b, c = utility_weights_from_dial(dial)
        d0 = max(ch.d0_us, 100.0)
        u_vec = (
            a * np.clip(gp_g / max(g_max, 1.0), 0.0, 1.25)
            + b / (1.0 + np.maximum(0.0, (davg_g - d0) / d0))
            + c / (1.0 + np.maximum(0.0, (dp95_g - d0) / d0))
        )
        if ch.p_loss < 0.001 and ch.policer_knee == 0.0:
            u_vec = np.where(yy_flat > 1e-6, -1.0, u_vec)
        best_idx = int(np.argmax(u_vec))
        x_star, y_star, u_grid = float(xx_flat[best_idx]), float(yy_flat[best_idx]), float(u_vec[best_idx])

        x_probe = float(np.clip(1.0 + rng.normal(0.0, 0.12), 0.65, 1.45))
        y_probe = analytic_redundancy(ch.p_loss, ch.l_burst, ch.window_k, dial)
        gp_o, rtt_o, davg_o, dp95_o, p_o = eval_channel_physics(ch, np.array([x_probe]), np.array([y_probe]))
        p_obs = float(p_o[0])
        p_fast = float(np.clip(p_obs * rng.uniform(0.85, 1.20), 0.0, 0.50)) if p_obs > 1e-4 else 0.0
        p_slow = float(np.clip(p_obs * rng.uniform(0.90, 1.10), 0.0, 0.50)) if p_obs > 1e-4 else 0.0
        p_eff = max(p_fast, p_slow) if (p_fast >= 0.0005 or p_slow >= 0.001) else 0.0

        net_q = max(0.0, (float(rtt_o[0]) - ch.d0_us) / max(ch.d0_us, 100.0))
        mad_rtt = ch.jitter_us * 0.6745
        x_base = analytic_base_x(dial, net_q, ch.d0_us, mad_rtt)
        y_base = analytic_redundancy(p_eff, ch.l_burst, ch.window_k, dial)
        gp_b, _, davg_b, dp95_b, _ = eval_channel_physics(ch, np.array([x_base]), np.array([y_base]))
        u_base = evaluate_utility(float(gp_b[0]), g_max, ch.d0_us, float(davg_b[0]), float(dp95_b[0]), dial)

        rank_deficit = max(0.0, (p_obs * ch.window_k - y_probe * ch.window_k) * rng.uniform(0.5, 1.5))
        feat = pack_features(dial, p_fast, p_slow, ch.l_burst, float(rtt_o[0]), ch.d0_us, float(davg_o[0]), float(dp95_o[0]), rank_deficit, ch.window_k, float(gp_o[0]), g_max, x_base, y_base)

        features[i] = feat
        targets[i, 0] = float(np.clip(x_star - x_base, -MAX_DX, MAX_DX))
        targets[i, 1] = 0.0 if p_eff < 0.001 else float(np.clip(y_star - y_base, -MAX_DY, MAX_DY))
        scenarios[i] = sc_id
        dials[i] = dial
        p_effs[i] = p_eff
        x_bases[i] = x_base
        y_bases[i] = y_base
        u_grids[i] = u_grid
        u_bases[i] = u_base
        g_maxs[i] = g_max
        ch_meta.append(ch)

    return {
        "features": features,
        "targets": targets,
        "scenarios": scenarios,
        "dials": dials,
        "p_effs": p_effs,
        "x_bases": x_bases,
        "y_bases": y_bases,
        "u_grids": u_grids,
        "u_bases": u_bases,
        "g_maxs": g_maxs,
        "ch_meta": ch_meta,
    }


def apply_runtime_guardrail(x_base: float, y_base: float, dx: float, dy: float, dial: int, p_eff: float) -> Tuple[float, float]:
    x_max = 1.80 if dial > 0 else 1.35
    x_out = min(x_max, max(0.55, x_base + max(-MAX_DX, min(MAX_DX, dx))))
    if p_eff < 0.001:
        y_out = 0.0
    else:
        y_max = 0.35 if dial > 0 else 0.60
        y_out = min(y_max, max(0.0, y_base + max(-MAX_DY, min(MAX_DY, dy))))
    return x_out, y_out


class NumpyResidualMLP:
    def __init__(self, seed: int = 42) -> None:
        rng = np.random.default_rng(seed)
        lim1 = math.sqrt(6.0 / (INPUT_DIM + HIDDEN1_DIM))
        lim2 = math.sqrt(6.0 / (HIDDEN1_DIM + HIDDEN2_DIM))
        self.W1 = rng.uniform(-lim1, lim1, size=(HIDDEN1_DIM, INPUT_DIM)).astype(np.float32)
        self.b1 = np.zeros((HIDDEN1_DIM,), dtype=np.float32)
        self.W2 = rng.uniform(-lim2, lim2, size=(HIDDEN2_DIM, HIDDEN1_DIM)).astype(np.float32)
        self.b2 = np.zeros((HIDDEN2_DIM,), dtype=np.float32)
        self.W3 = rng.uniform(-0.05, 0.05, size=(OUTPUT_DIM, HIDDEN2_DIM)).astype(np.float32)
        self.b3 = np.zeros((OUTPUT_DIM,), dtype=np.float32)
        self.scale = np.array([MAX_DX, MAX_DY], dtype=np.float32)

    def params(self) -> List[np.ndarray]:
        return [self.W1, self.b1, self.W2, self.b2, self.W3, self.b3]

    def forward(self, x: np.ndarray):
        z1 = x @ self.W1.T + self.b1
        s1 = 1.0 / (1.0 + np.exp(-np.clip(z1, -30.0, 30.0)))
        h1 = z1 * s1
        z2 = h1 @ self.W2.T + self.b2
        s2 = 1.0 / (1.0 + np.exp(-np.clip(z2, -30.0, 30.0)))
        h2 = z2 * s2
        z3 = h2 @ self.W3.T + self.b3
        th = np.tanh(z3)
        out = th * self.scale
        return out, (x, z1, s1, h1, z2, s2, h2, th)

    def predict(self, x: np.ndarray) -> np.ndarray:
        out, _ = self.forward(x)
        return out

    def backward(self, cache, d_out: np.ndarray) -> List[np.ndarray]:
        x, z1, s1, h1, z2, s2, h2, th = cache
        d_z3 = d_out * self.scale * (1.0 - th * th)
        dW3 = d_z3.T @ h2
        db3 = d_z3.sum(axis=0)
        d_h2 = d_z3 @ self.W3
        d_z2 = d_h2 * (s2 * (1.0 + z2 * (1.0 - s2)))
        dW2 = d_z2.T @ h1
        db2 = d_z2.sum(axis=0)
        d_h1 = d_z2 @ self.W2
        d_z1 = d_h1 * (s1 * (1.0 + z1 * (1.0 - s1)))
        dW1 = d_z1.T @ x
        db1 = d_z1.sum(axis=0)
        return [dW1, db1, dW2, db2, dW3, db3]


def huber_loss_and_grad(pred: np.ndarray, target: np.ndarray, delta: float = 0.05) -> Tuple[float, np.ndarray]:
    diff = pred - target
    abs_d = np.abs(diff)
    quad = abs_d <= delta
    loss = np.where(quad, 0.5 * diff * diff, delta * (abs_d - 0.5 * delta)).mean()
    grad = np.where(quad, diff, delta * np.sign(diff)) / len(pred)
    return float(loss), grad


def _fmt_f32_array(arr: np.ndarray, indent: str = "    ", per_line: int = 8) -> str:
    flat = [f"{float(v):.7e}_f32" for v in arr.ravel()]
    return "\n".join(indent + ", ".join(flat[i : i + per_line]) + "," for i in range(0, len(flat), per_line))


def export_rust_weights(model: NumpyResidualMLP, feat_mean: np.ndarray, feat_std: np.ndarray, out_path: Path) -> None:
    total_floats = feat_mean.size + feat_std.size + sum(p.size for p in model.params())
    total_bytes = total_floats * 4
    rust_code = f"""//! Auto-generated by `tools/adtp_ml/train_scheduler_numpy.py`.
//! Zero-dependency Residual ML Scheduler weights for `calibox-adtp`.
#![allow(clippy::excessive_precision, clippy::needless_range_loop, clippy::manual_range_contains)]
//!
//! Architecture : {INPUT_DIM} -> {HIDDEN1_DIM} -> {HIDDEN2_DIM} -> {OUTPUT_DIM} (silu)
//! Static size  : {total_floats} f32 values = {total_bytes} bytes ({total_bytes / 1024.0:.2f} KiB < 8 KiB budget)
//! Runtime cost : ~1,000 FLOPs (< 1 us on x86_64 / ARM64), zero heap allocation.

pub const MAX_RESIDUAL_DX: f32 = {MAX_DX:.4}_f32;
pub const MAX_RESIDUAL_DY: f32 = {MAX_DY:.4}_f32;

const FEAT_MEAN: [f32; {INPUT_DIM}] = [
{_fmt_f32_array(feat_mean)}
];

const FEAT_STD: [f32; {INPUT_DIM}] = [
{_fmt_f32_array(feat_std)}
];

const W1: [f32; {HIDDEN1_DIM * INPUT_DIM}] = [
{_fmt_f32_array(model.W1)}
];

const B1: [f32; {HIDDEN1_DIM}] = [
{_fmt_f32_array(model.b1)}
];

const W2: [f32; {HIDDEN2_DIM * HIDDEN1_DIM}] = [
{_fmt_f32_array(model.W2)}
];

const B2: [f32; {HIDDEN2_DIM}] = [
{_fmt_f32_array(model.b2)}
];

const W3: [f32; {OUTPUT_DIM * HIDDEN2_DIM}] = [
{_fmt_f32_array(model.W3)}
];

const B3: [f32; {OUTPUT_DIM}] = [
{_fmt_f32_array(model.b3)}
];

#[inline]
fn activate(v: f32) -> f32 {{
    v / (1.0_f32 + (-v).exp())
}}

#[inline]
pub fn infer_residual(features: &[f32; {INPUT_DIM}]) -> (f32, f32) {{
    let mut x_norm = [0.0_f32; {INPUT_DIM}];
    let mut max_abs_z = 0.0_f32;
    for i in 0..{INPUT_DIM} {{
        let v = features[i];
        if !v.is_finite() || v < -2.0 || v > 2.0 {{
            return (0.0, 0.0);
        }}
        let z = (v - FEAT_MEAN[i]) / FEAT_STD[i];
        let az = z.abs();
        if az > max_abs_z {{
            max_abs_z = az;
        }}
        x_norm[i] = z.clamp(-6.0, 6.0);
    }}

    // Smooth OOD confidence damping: attenuate residual smoothly toward (0, 0) when
    // any standardized feature lies far outside the training distribution.
    let ood_scale = if max_abs_z <= {OOD_Z_SOFT:.2}_f32 {{
        1.0_f32
    }} else if max_abs_z >= {OOD_Z_HARD:.2}_f32 {{
        0.0_f32
    }} else {{
        ({OOD_Z_HARD:.2}_f32 - max_abs_z) / ({OOD_Z_HARD:.2}_f32 - {OOD_Z_SOFT:.2}_f32)
    }};
    if ood_scale <= 0.0_f32 {{
        return (0.0, 0.0);
    }}

    let mut h1 = [0.0_f32; {HIDDEN1_DIM}];
    for o in 0..{HIDDEN1_DIM} {{
        let mut acc = B1[o];
        let row = o * {INPUT_DIM};
        for i in 0..{INPUT_DIM} {{
            acc += W1[row + i] * x_norm[i];
        }}
        h1[o] = activate(acc);
    }}

    let mut h2 = [0.0_f32; {HIDDEN2_DIM}];
    for o in 0..{HIDDEN2_DIM} {{
        let mut acc = B2[o];
        let row = o * {HIDDEN1_DIM};
        for i in 0..{HIDDEN1_DIM} {{
            acc += W2[row + i] * h1[i];
        }}
        h2[o] = activate(acc);
    }}

    let mut out = [0.0_f32; {OUTPUT_DIM}];
    for o in 0..{OUTPUT_DIM} {{
        let mut acc = B3[o];
        let row = o * {HIDDEN2_DIM};
        for i in 0..{HIDDEN2_DIM} {{
            acc += W3[row + i] * h2[i];
        }}
        out[o] = acc.tanh();
    }}

    let dx = (out[0] * MAX_RESIDUAL_DX * ood_scale).clamp(-MAX_RESIDUAL_DX, MAX_RESIDUAL_DX);
    let clean_link = features[1] < 0.002 && features[2] < 0.002;
    let dy = if clean_link {{
        0.0
    }} else {{
        (out[1] * MAX_RESIDUAL_DY * ood_scale).clamp(-MAX_RESIDUAL_DY, MAX_RESIDUAL_DY)
    }};

    if !dx.is_finite() || !dy.is_finite() {{
        return (0.0, 0.0);
    }}
    (dx, dy)
}}

#[inline]
pub fn apply_residual(
    x_base: f64,
    y_base: f64,
    features: &[f32; {INPUT_DIM}],
    dial: i8,
    p_eff: f64,
) -> (f64, f64) {{
    let (dx, dy) = infer_residual(features);
    let x_max = if dial > 0 {{ 1.80 }} else {{ 1.35 }};
    let x_out = (x_base + f64::from(dx)).clamp(0.55, x_max);
    let y_out = if p_eff < 0.001 {{
        0.0
    }} else {{
        let y_max = if dial > 0 {{ 0.35 }} else {{ 0.60 }};
        (y_base + f64::from(dy)).clamp(0.0, y_max)
    }};
    (x_out, y_out)
}}

#[cfg(test)]
mod tests {{
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    #[test]
    fn clean_link_zero_loss_gate_holds() {{
        let f = [-1.0, 0.0, 0.0, 0.0, 0.02, 0.01, 0.01, 0.0, 0.8, 0.5, 0.0, 0.0];
        let (dx, dy) = infer_residual(&f);
        assert!(dx.abs() <= MAX_RESIDUAL_DX + 1e-6);
        assert_eq!(dy, 0.0, "clean link must strictly suppress dy even at dial=-100");
        let (_, y) = apply_residual(0.96, 0.0, &f, -100, 0.0);
        assert_eq!(y, 0.0);
    }}

    #[test]
    fn ood_nan_triggers_safe_fallback() {{
        let f = [0.0, f32::NAN, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.8, 0.5, 0.0, 0.0];
        assert_eq!(infer_residual(&f), (0.0, 0.0));
        let f_hi = [0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.8, 0.5, 0.0, 0.0];
        assert_eq!(infer_residual(&f_hi), (0.0, 0.0));
    }}

    #[test]
    fn infer_latency_microbench() {{
        let f = [0.0_f32, 0.16, 0.14, 0.35, 0.05, 0.08, 0.04, 0.12, 0.72, 0.55, 0.0, 0.30];
        let iters = 200_000usize;
        let t0 = Instant::now();
        let mut acc = 0.0_f32;
        for _ in 0..iters {{
            let (dx, dy) = infer_residual(black_box(&f));
            acc += dx + dy;
        }}
        let ns_per_call = t0.elapsed().as_nanos() as f64 / iters as f64;
        black_box(acc);
        println!("Rust infer_residual latency: {{:.1}} ns/call ({{}} iters)", ns_per_call, iters);
        assert!(ns_per_call < 2000.0, "inference latency too high: {{ns_per_call}} ns");
    }}
}}
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rust_code, encoding="utf-8")
    print(f"[Export] Wrote Rust weights -> {out_path} ({total_floats} f32s = {total_bytes} B / {total_bytes / 1024.0:.2f} KiB)")


def run_ood_ablation(model: NumpyResidualMLP, feat_mean: np.ndarray, feat_std: np.ndarray, seed: int = 1337) -> None:
    rng = np.random.default_rng(seed)
    x_grid = np.linspace(0.60, 1.75, 13, dtype=np.float64)
    y_grid = np.array([0.0, 0.03, 0.06, 0.10, 0.15, 0.20, 0.26, 0.33, 0.40, 0.48, 0.56], dtype=np.float64)
    xx, yy = np.meshgrid(x_grid, y_grid, indexing="ij")
    xx_flat, yy_flat = xx.ravel(), yy.ravel()

    ood_cases = [
        ("OOD_25pct_Loss", lambda r: ChannelParams(9, float(r.uniform(50_000, 160_000)), 2e7, 0.25, float(r.uniform(2.5, 5.0)), 8_000.0, 0.0, 1.4, 16), [-100, 0, 100]),
        ("OOD_350ms_RTT", lambda r: ChannelParams(9, 350_000.0, 3e7, float(r.uniform(0.02, 0.08)), float(r.uniform(1.5, 3.0)), 12_000.0, 0.0, 1.2, 16), [-100, 0, 100]),
        ("OOD_80ms_Jitter", lambda r: ChannelParams(9, 40_000.0, 4e7, float(r.uniform(0.005, 0.02)), 1.2, 80_000.0, 0.0, 0.9, 16), [-100, 0, 100]),
        ("OOD_Clean_d-100", lambda r: ChannelParams(9, float(r.uniform(5_000, 120_000)), 8e7, 0.0, 1.0, 500.0, 0.0, 1.0, 16), [-100]),
    ]

    print("\n=== OOD Extreme Stress Ablation (200 trials each) ===")
    print(f"{'OOD Scenario':<18} | {'Base Eff%':>9} | {'ML Eff%':>8} | {'Gain':>7} | {'Max|y|':>7} | {'Regress%':>8}")
    print("-" * 74)
    for name, gen_ch, dial_choices in ood_cases:
        b_effs, m_effs = [], []
        max_y = 0.0
        regress = 0
        trials = 200
        for _ in range(trials):
            ch = gen_ch(rng)
            dial = int(rng.choice(dial_choices))
            gp_g, _, davg_g, dp95_g, _ = eval_channel_physics(ch, xx_flat, yy_flat)
            g_max = float(np.max(gp_g))
            a, b, c = utility_weights_from_dial(dial)
            d0 = max(ch.d0_us, 100.0)
            u_vec = a * np.clip(gp_g / max(g_max, 1.0), 0.0, 1.25) + b / (1.0 + np.maximum(0.0, (davg_g - d0) / d0)) + c / (1.0 + np.maximum(0.0, (dp95_g - d0) / d0))
            if ch.p_loss < 0.001:
                u_vec = np.where(yy_flat > 1e-6, -1.0, u_vec)
            u_grid = float(np.max(u_vec))

            x_probe = float(np.clip(1.0 + rng.normal(0.0, 0.12), 0.65, 1.45))
            y_probe = analytic_redundancy(ch.p_loss, ch.l_burst, ch.window_k, dial)
            gp_o, rtt_o, davg_o, dp95_o, p_o = eval_channel_physics(ch, np.array([x_probe]), np.array([y_probe]))
            p_obs = float(p_o[0])
            p_fast = p_obs if p_obs > 1e-4 else 0.0
            p_slow = p_obs if p_obs > 1e-4 else 0.0
            p_eff = max(p_fast, p_slow) if p_fast >= 0.0005 else 0.0
            net_q = max(0.0, (float(rtt_o[0]) - ch.d0_us) / max(ch.d0_us, 100.0))
            x_base = analytic_base_x(dial, net_q, ch.d0_us, ch.jitter_us * 0.6745)
            y_base = analytic_redundancy(p_eff, ch.l_burst, ch.window_k, dial)

            gp_b, _, davg_b, dp95_b, _ = eval_channel_physics(ch, np.array([x_base]), np.array([y_base]))
            u_base = evaluate_utility(float(gp_b[0]), g_max, ch.d0_us, float(davg_b[0]), float(dp95_b[0]), dial)

            rank_deficit = max(0.0, (p_obs - y_probe) * ch.window_k)
            feat = pack_features(dial, p_fast, p_slow, ch.l_burst, float(rtt_o[0]), ch.d0_us, float(davg_o[0]), float(dp95_o[0]), rank_deficit, ch.window_k, float(gp_o[0]), g_max, x_base, y_base)
            z_raw = (feat - feat_mean) / feat_std
            max_z = float(np.max(np.abs(z_raw)))
            if max_z <= OOD_Z_SOFT:
                ood_scale = 1.0
            elif max_z >= OOD_Z_HARD:
                ood_scale = 0.0
            else:
                ood_scale = (OOD_Z_HARD - max_z) / (OOD_Z_HARD - OOD_Z_SOFT)
            x_norm = np.clip(z_raw, -6.0, 6.0).reshape(1, -1)
            pred = model.predict(x_norm)[0] * ood_scale
            xm, ym = apply_runtime_guardrail(x_base, y_base, float(pred[0]), float(pred[1]), dial, p_eff)
            max_y = max(max_y, ym)
            gp_m, _, davg_m, dp95_m, _ = eval_channel_physics(ch, np.array([xm]), np.array([ym]))
            u_ml = evaluate_utility(float(gp_m[0]), g_max, ch.d0_us, float(davg_m[0]), float(dp95_m[0]), dial)

            be = min(1.0, u_base / max(u_grid, 1e-6))
            me = min(1.0, u_ml / max(u_grid, 1e-6))
            b_effs.append(be)
            m_effs.append(me)
            if me + 0.01 < be:
                regress += 1

        bm, mm = float(np.mean(b_effs)) * 100.0, float(np.mean(m_effs)) * 100.0
        print(f"{name:<18} | {bm:>8.2f}% | {mm:>7.2f}% | {mm - bm:>+6.2f}% | {max_y:>7.3f} | {100.0 * regress / trials:>7.1f}%")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=24000)
    parser.add_argument("--epochs", type=int, default=35)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--lr", type=float, default=3e-3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-rs", type=str, default="tools/adtp_ml/generated_ml_weights.rs")
    args = parser.parse_args()

    t0 = time.perf_counter()
    print(f"[Data] Generating {args.samples} synthetic counterfactual samples (6 channels x 143-pt grid)...")
    data = synthesize_counterfactual_dataset(args.samples, seed=args.seed)
    print(f"[Data] Generated in {time.perf_counter() - t0:.2f}s")

    rng = np.random.default_rng(args.seed)
    n = len(data["features"])
    perm = rng.permutation(n)
    split = int(n * 0.85)
    tr_idx, va_idx = perm[:split], perm[split:]

    x_tr_raw, y_tr, p_tr = data["features"][tr_idx], data["targets"][tr_idx], data["p_effs"][tr_idx]
    x_va_raw, y_va = data["features"][va_idx], data["targets"][va_idx]

    feat_mean = x_tr_raw.mean(axis=0).astype(np.float32)
    feat_std = np.maximum(x_tr_raw.std(axis=0), 1e-4).astype(np.float32)
    x_tr = (x_tr_raw - feat_mean) / feat_std
    x_va = (x_va_raw - feat_mean) / feat_std

    model = NumpyResidualMLP(seed=args.seed)
    params = model.params()
    m_state = [np.zeros_like(p) for p in params]
    v_state = [np.zeros_like(p) for p in params]
    n_params = sum(p.size for p in params)
    print(f"[Model] NumpyResidualMLP({INPUT_DIM}->{HIDDEN1_DIM}->{HIDDEN2_DIM}->{OUTPUT_DIM}, silu) | params={n_params} | train={len(tr_idx)} val={len(va_idx)}")

    t_train = time.perf_counter()
    step = 0
    for epoch in range(1, args.epochs + 1):
        lr = args.lr * 0.5 * (1.0 + math.cos(math.pi * (epoch - 1) / max(1, args.epochs)))
        order = rng.permutation(len(tr_idx))
        tr_loss = 0.0
        for s in range(0, len(tr_idx), args.batch_size):
            b_idx = order[s : s + args.batch_size]
            bx, by, bp = x_tr[b_idx], y_tr[b_idx], p_tr[b_idx]
            pred, cache = model.forward(bx)
            lx, gx = huber_loss_and_grad(pred[:, 0], by[:, 0], 0.05)
            ly, gy = huber_loss_and_grad(pred[:, 1], by[:, 1], 0.05)
            clean_mask = (bp < 0.001).astype(np.float32)
            l_clean = float(np.mean(clean_mask * (pred[:, 1] ** 2)))
            g_clean = (2.0 * clean_mask * pred[:, 1]) / len(bx)
            loss = lx + 1.5 * ly + 5.0 * l_clean
            d_out = np.stack([gx, 1.5 * gy + 5.0 * g_clean], axis=1).astype(np.float32)
            grads = model.backward(cache, d_out)

            grad_norm = math.sqrt(sum(float(np.sum(g * g)) for g in grads))
            if grad_norm > 1.0:
                grads = [g / grad_norm for g in grads]

            step += 1
            for idx_p, (p, g) in enumerate(zip(params, grads)):
                m_state[idx_p] = 0.9 * m_state[idx_p] + 0.1 * g
                v_state[idx_p] = 0.999 * v_state[idx_p] + 0.001 * (g * g)
                m_hat = m_state[idx_p] / (1.0 - 0.9 ** step)
                v_hat = v_state[idx_p] / (1.0 - 0.999 ** step)
                p *= 1.0 - lr * 1e-4
                p -= lr * m_hat / (np.sqrt(v_hat) + 1e-8)
            tr_loss += loss * len(bx)

        if epoch == 1 or epoch % 7 == 0 or epoch == args.epochs:
            va_pred = model.predict(x_va)
            mae_x = float(np.mean(np.abs(va_pred[:, 0] - y_va[:, 0])))
            mae_y = float(np.mean(np.abs(va_pred[:, 1] - y_va[:, 1])))
            print(f"  Epoch {epoch:2d}/{args.epochs} | lr={lr:.5f} | loss={tr_loss / len(tr_idx):.5f} | val_MAE(dx)={mae_x:.4f} | val_MAE(dy)={mae_y:.4f}")

    print(f"[Train] Finished {args.epochs} epochs in {time.perf_counter() - t_train:.2f}s")

    va_pred = model.predict(x_va)
    print("\n=== Validation Per-Scenario Error & Optimization Efficiency ===")
    print(f"{'Scenario':<14} | {'Count':>6} | {'MAE(dx)':>8} | {'MAE(dy)':>8} | {'Base Eff%':>9} | {'ML Eff%':>8} | {'Gain':>7}")
    print("-" * 78)
    clean_max_y = 0.0
    total_base_eff, total_ml_eff = [], []
    for sc_id, sc_name in enumerate(SCENARIO_NAMES):
        mask = data["scenarios"][va_idx] == sc_id
        sub_idx = va_idx[mask]
        sub_pred, sub_true = va_pred[mask], y_va[mask]
        mae_x = float(np.mean(np.abs(sub_pred[:, 0] - sub_true[:, 0])))
        mae_y = float(np.mean(np.abs(sub_pred[:, 1] - sub_true[:, 1])))
        base_effs, ml_effs = [], []
        for local_i, orig_i in enumerate(sub_idx):
            dial = int(data["dials"][orig_i])
            p_eff = float(data["p_effs"][orig_i])
            xb, yb = float(data["x_bases"][orig_i]), float(data["y_bases"][orig_i])
            ug, ub, gm = float(data["u_grids"][orig_i]), float(data["u_bases"][orig_i]), float(data["g_maxs"][orig_i])
            xm, ym = apply_runtime_guardrail(xb, yb, float(sub_pred[local_i, 0]), float(sub_pred[local_i, 1]), dial, p_eff)
            if p_eff < 0.001:
                clean_max_y = max(clean_max_y, abs(ym))
            ch = data["ch_meta"][orig_i]
            gp_m, _, davg_m, dp95_m, _ = eval_channel_physics(ch, np.array([xm]), np.array([ym]))
            u_ml = evaluate_utility(float(gp_m[0]), gm, ch.d0_us, float(davg_m[0]), float(dp95_m[0]), dial)
            base_effs.append(min(1.0, ub / max(ug, 1e-6)))
            ml_effs.append(min(1.0, u_ml / max(ug, 1e-6)))
        b_mean, m_mean = float(np.mean(base_effs)) * 100.0, float(np.mean(ml_effs)) * 100.0
        total_base_eff.extend(base_effs)
        total_ml_eff.extend(ml_effs)
        print(f"{sc_name:<14} | {len(sub_idx):>6d} | {mae_x:>8.4f} | {mae_y:>8.4f} | {b_mean:>8.2f}% | {m_mean:>7.2f}% | {m_mean - b_mean:>+6.2f}%")
    print("-" * 78)
    print(f"{'OVERALL':<14} | {len(va_idx):>6d} | {float(np.mean(np.abs(va_pred[:, 0] - y_va[:, 0]))):>8.4f} | {float(np.mean(np.abs(va_pred[:, 1] - y_va[:, 1]))):>8.4f} | {float(np.mean(total_base_eff)) * 100.0:>8.2f}% | {float(np.mean(total_ml_eff)) * 100.0:>7.2f}% | {(float(np.mean(total_ml_eff)) - float(np.mean(total_base_eff))) * 100.0:>+6.2f}%")
    assert clean_max_y == 0.0, f"Zero-loss suppression violated: {clean_max_y}"
    print(f"[Gate Check] Mandatory zero-loss suppression verified: max(y | p_eff < 0.001) = {clean_max_y:.6f}")

    export_rust_weights(model, feat_mean, feat_std, Path(args.output_rs))
    run_ood_ablation(model, feat_mean, feat_std, seed=args.seed + 999)


if __name__ == "__main__":
    main()
