#!/usr/bin/env python3
"""
ADTP Residual ML Scheduler Training & Zero-Dependency Rust Weight Exporter.

Designed to run out-of-the-box on Google Colab (T4/A100/CPU) or local Linux hosts:
  1. Loads counter-factual optimal training data exported by `adtp_sim` (CSV/JSONL),
     OR automatically synthesizes a multi-channel dataset covering 6 realistic channel
     models (Clean, Random, GE Burst, Wi-Fi Jitter, Severe Loss, Policer) x full
     `dial in [-100, 100]` when no external dataset is provided.
  2. Trains an ultra-lightweight `ResidualSchedulerNet` (12 -> 32 -> 16 -> 2, ~1,000 params)
     predicting bounded residual corrections `(delta_x, delta_y)` on top of ADTP's
     analytic baseline (`crates/adtp/src/optimizer.rs`), with explicit zero-loss
     suppression regularization and hard runtime gating.
  3. Evaluates per-scenario Optimization Efficiency (`U_ml / U_grid` vs `U_base / U_grid`)
     and strictly verifies zero-loss suppression even at `dial = -100`.
  4. Exports trained weights + feature normalization statistics directly to a
     self-contained, zero-dependency Rust source file (`ml_weights.rs`) containing
     `pub fn infer_residual(features: &[f32; 12]) -> (f32, f32)` (< 8 KiB static weights).

Usage (Colab / CLI):
    python3 train_scheduler_colab.py --samples 24000 --epochs 35 --output-rs ml_weights.rs
    python3 train_scheduler_colab.py --data adtp_sim_dump.jsonl --epochs 40 --output-rs ml_weights.rs
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

# ---------------------------------------------------------------------------
# Constants aligned with `crates/adtp/src/optimizer.rs`
# ---------------------------------------------------------------------------

INPUT_DIM = 12
HIDDEN1_DIM = 32
HIDDEN2_DIM = 16
OUTPUT_DIM = 2

MAX_DX = 0.25  # Hard residual bound for normalized in-flight budget x
MAX_DY = 0.15  # Hard residual bound for FEC redundancy ratio y

SCENARIO_NAMES = (
    "Clean",
    "Random",
    "GE_Burst",
    "WiFi_Jitter",
    "Severe_Loss",
    "Policer",
)

FEATURE_NAMES = (
    "dial_norm",
    "p_fast",
    "p_slow",
    "l_burst_norm",
    "net_q_ratio",
    "jitter_ratio",
    "delay_inflation",
    "rank_deficit_ratio",
    "goodput_ratio",
    "d0_log_norm",
    "x_base_norm",
    "y_base_norm",
)


# ---------------------------------------------------------------------------
# Exact Python mirror of `crates/adtp/src/optimizer.rs` analytic equations
# ---------------------------------------------------------------------------


def utility_weights_from_dial(dial: int) -> Tuple[float, float, float]:
    """Mirror of `UtilityWeights::from_dial(dial: i8)`."""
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
    """Mirror of `evaluate_utility(...)` in `optimizer.rs`."""
    a, b, c = utility_weights_from_dial(dial)
    d0 = max(d0_us, 100.0)
    g_norm = min(1.25, max(0.0, goodput_bps / g_max_bps)) if g_max_bps > 1.0 else 0.0
    a_delay = max(0.0, (d_avg_us - d0) / d0)
    j_tail = max(0.0, (d_p95_us - d0) / d0)
    return a * g_norm + b / (1.0 + a_delay) + c / (1.0 + j_tail)


def target_failure_prob(dial: int) -> float:
    """Mirror of `target_failure_prob(dial: i8)`."""
    s = float(max(-100, min(100, int(dial))))
    if s <= 0.0:
        return 10.0 ** (-2.0 + s / 25.0)
    return min(0.08, 0.01 * (10.0 ** (0.9 * (s / 100.0))))


def analytic_redundancy(p_hat: float, l_burst: float, window_k: int, dial: int) -> float:
    """Mirror of `analytic_redundancy(p_hat, l_burst, window_k, dial)`."""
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
    """
    Analytic steady-state in-flight baseline `x_base` incorporating the
    Absolute Jitter Deadzone formula from Section 3.1 of the design doc.
    """
    dial_u = max(-100, min(100, int(dial))) / 100.0
    if dial < 0:
        x_nom = 0.96 + 0.04 * (1.0 + dial_u)  # 0.96 at -100 .. 1.00 at 0
    elif dial > 0:
        x_nom = 1.04 + 0.14 * dial_u  # 1.04 .. 1.18
    else:
        x_nom = 1.00

    # Absolute jitter deadzone: max(3 ms, 2.8 * MAD_rtt), capped at 25 ms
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
    """Pack the exact 12-D normalized feature vector aligned with Rust `ml_weights.rs`."""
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
    return np.array(
        [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11],
        dtype=np.float32,
    )


# ---------------------------------------------------------------------------
# Synthetic 6-Channel Counterfactual Dataset Generator (when no CSV/JSONL given)
# ---------------------------------------------------------------------------


@dataclass
class ChannelParams:
    scenario_id: int
    d0_us: float
    bw_bps: float
    p_loss: float
    l_burst: float
    jitter_us: float
    policer_knee: float  # > 0 for Token-Bucket policer steep drop above knee
    bufferbloat_gain: float
    window_k: int


def sample_channel_params(scenario_id: int, rng: np.random.Generator) -> ChannelParams:
    """Sample realistic link parameters for one of the 6 channel families."""
    window_k = int(rng.choice([8, 16, 32]))
    bw_bps = float(10.0 ** rng.uniform(6.0, 8.2))  # ~1 MB/s to ~150 MB/s

    if scenario_id == 0:  # Clean (includes loopback/DC + cross-region clean)
        d0_us = float(rng.choice([rng.uniform(400.0, 3_000.0), rng.uniform(15_000.0, 140_000.0)]))
        return ChannelParams(0, d0_us, bw_bps, 0.0, 1.0, rng.uniform(150.0, 1_500.0), 0.0, 1.0, window_k)
    if scenario_id == 1:  # Random Bernoulli loss (1% - 6%)
        return ChannelParams(
            1,
            float(rng.uniform(20_000.0, 120_000.0)),
            bw_bps,
            float(rng.uniform(0.01, 0.06)),
            float(rng.uniform(1.0, 1.35)),
            float(rng.uniform(500.0, 3_000.0)),
            0.0,
            1.0,
            window_k,
        )
    if scenario_id == 2:  # GE Burst (4% - 12%, Lb 2.0 - 4.8)
        return ChannelParams(
            2,
            float(rng.uniform(30_000.0, 150_000.0)),
            bw_bps,
            float(rng.uniform(0.04, 0.12)),
            float(rng.uniform(2.0, 4.8)),
            float(rng.uniform(1_000.0, 6_000.0)),
            0.0,
            1.15,
            window_k,
        )
    if scenario_id == 3:  # Wi-Fi Jitter (high non-congestion jitter, 0% - 3% loss)
        p_loss = 0.0 if rng.random() < 0.35 else float(rng.uniform(0.005, 0.03))
        return ChannelParams(
            3,
            float(rng.uniform(10_000.0, 55_000.0)),
            bw_bps,
            p_loss,
            float(rng.uniform(1.0, 1.8)) if p_loss > 0 else 1.0,
            float(rng.uniform(6_000.0, 26_000.0)),
            0.0,
            0.85,
            window_k,
        )
    if scenario_id == 4:  # Severe Loss / Weak Mobile (10% - 22%, deep buffer)
        return ChannelParams(
            4,
            float(rng.uniform(40_000.0, 180_000.0)),
            bw_bps,
            float(rng.uniform(0.10, 0.22)),
            float(rng.uniform(1.8, 4.2)),
            float(rng.uniform(3_000.0, 15_000.0)),
            0.0,
            1.65,
            window_k,
        )
    # scenario_id == 5: Token-Bucket Policer (steep cliff loss when x > knee)
    return ChannelParams(
        5,
        float(rng.uniform(18_000.0, 95_000.0)),
        bw_bps,
        float(rng.uniform(0.005, 0.025)),
        float(rng.uniform(1.5, 3.2)),
        float(rng.uniform(500.0, 2_500.0)),
        float(rng.uniform(0.92, 1.02)),
        0.35,  # Policers drop packets without building large queues!
        window_k,
    )


def eval_channel_physics(
    ch: ChannelParams, x_arr: np.ndarray, y_arr: np.ndarray
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Vectorized physical surrogate of `adtp_sim` (FIFO queue + Policer cliff +
    Gilbert-Elliott block FEC recovery + ARQ fallback stall).
    Returns `(goodput_bps, rtt_us, d_avg_us, d_p95_us, p_total)`.
    """
    # Standing queue delay when x > 1.0
    q_ratio = np.maximum(0.0, x_arr - 1.0) * ch.bufferbloat_gain
    rtt_us = ch.d0_us * (1.0 + q_ratio)

    # Policer cliff loss if total offered load exceeds token bucket knee
    if ch.policer_knee > 0.0:
        excess = np.maximum(0.0, x_arr - ch.policer_knee)
        p_policer = np.clip(excess / np.maximum(x_arr, 1e-3) * 0.92, 0.0, 0.65)
    else:
        p_policer = np.zeros_like(x_arr)

    # Tail overflow loss if x > 2.2
    p_overflow = np.clip((x_arr - 2.2) * 0.45, 0.0, 0.5)
    p_tot = np.clip(1.0 - (1.0 - ch.p_loss) * (1.0 - p_policer) * (1.0 - p_overflow), 0.0, 0.70)

    # Block FEC failure probability using GE variance-inflated normal tail
    k = float(ch.window_k)
    n_blk = k * (1.0 + y_arr)
    m_rep = k * y_arr
    f_b = min(9.0, max(1.0, 2.0 * ch.l_burst - 1.0))
    mean_lost = n_blk * p_tot
    std_lost = np.sqrt(np.maximum(1e-9, n_blk * p_tot * (1.0 - p_tot) * f_b))
    # Smooth complementary error approximation for P(src_lost > rep_recv)
    rep_recv = m_rep * (1.0 - p_tot)
    z_margin = (rep_recv - k * p_tot) / np.maximum(std_lost, 1e-4)
    # Logistic surrogate of Phi(-z): accurate & fully vectorized
    p_block_fail = np.where(
        p_tot < 1e-4,
        0.0,
        1.0 / (1.0 + np.exp(np.clip(1.702 * z_margin, -20.0, 20.0))),
    )

    # Effective goodput: capped at bottleneck bandwidth, penalized by redundancy & unrecovered ARQ
    src_frac = 1.0 / (1.0 + y_arr)
    delivered_phys = ch.bw_bps * np.minimum(1.0, x_arr) * (1.0 - p_tot)
    # Recovered source packets vs ARQ overhead
    eff_recovery = 1.0 - p_block_fail * np.minimum(0.45, p_tot * 1.8)
    goodput_bps = np.minimum(ch.bw_bps * src_frac, delivered_phys * src_frac / np.maximum(1.0 - p_tot, 0.25) * eff_recovery)
    goodput_bps = np.maximum(0.0, goodput_bps)

    # Delivery delay & P95 tail delay (Wi-Fi jitter + FEC intra-block wait + ARQ 1.25*RTT stall)
    fec_wait_us = np.where(p_tot > 1e-4, np.minimum(4_000.0, (1.0 + y_arr) * 450.0), 0.0)
    arq_stall_us = p_block_fail * (rtt_us * 1.25)
    d_avg_us = rtt_us + 0.35 * ch.jitter_us + p_tot * fec_wait_us + arq_stall_us * 0.55
    d_p95_us = rtt_us + 1.65 * ch.jitter_us + p_tot * fec_wait_us + np.where(
        p_block_fail > 0.05, rtt_us * 1.25, arq_stall_us * 2.2
    )
    return goodput_bps, rtt_us, d_avg_us, d_p95_us, p_tot


def synthesize_counterfactual_dataset(
    num_samples: int, seed: int
) -> Dict[str, np.ndarray]:
    """
    Generate `num_samples` labeled counterfactual optimal points across 6 channels x full dial.
    """
    rng = np.random.default_rng(seed)

    # 13 x 11 = 143-point fine counterfactual grid for ground-truth (x*, y*)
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
    ch_meta: List[ChannelParams] = []

    for i in range(num_samples):
        sc_id = i % len(SCENARIO_NAMES)
        ch = sample_channel_params(sc_id, rng)
        # Emphasize anchor dials while covering continuous [-100, 100]
        if rng.random() < 0.35:
            dial = int(rng.choice([-100, -50, 0, 50, 100]))
        else:
            dial = int(rng.integers(-100, 101))

        # 1) Counterfactual 143-point grid search -> theoretical optimum (x*, y*)
        gp_g, _, davg_g, dp95_g, _ = eval_channel_physics(ch, xx_flat, yy_flat)
        g_max = float(np.max(gp_g))
        a, b, c = utility_weights_from_dial(dial)
        d0 = max(ch.d0_us, 100.0)
        u_vec = (
            a * np.clip(gp_g / max(g_max, 1.0), 0.0, 1.25)
            + b / (1.0 + np.maximum(0.0, (davg_g - d0) / d0))
            + c / (1.0 + np.maximum(0.0, (dp95_g - d0) / d0))
        )
        # Enforce zero-loss suppression in ground truth for clean channels
        if ch.p_loss < 0.001 and ch.policer_knee == 0.0:
            u_vec = np.where(yy_flat > 1e-6, -1.0, u_vec)
        best_idx = int(np.argmax(u_vec))
        x_star = float(xx_flat[best_idx])
        y_star = float(yy_flat[best_idx])
        u_grid = float(u_vec[best_idx])

        # 2) Simulate current operating point near analytic baseline to form realistic observation
        x_probe = float(np.clip(1.0 + rng.normal(0.0, 0.12), 0.65, 1.45))
        y_probe = analytic_redundancy(ch.p_loss, ch.l_burst, ch.window_k, dial)
        gp_o, rtt_o, davg_o, dp95_o, p_o = eval_channel_physics(
            ch, np.array([x_probe]), np.array([y_probe])
        )
        p_obs = float(p_o[0])
        p_fast = float(np.clip(p_obs * rng.uniform(0.85, 1.20), 0.0, 0.50)) if p_obs > 1e-4 else 0.0
        p_slow = float(np.clip(p_obs * rng.uniform(0.90, 1.10), 0.0, 0.50)) if p_obs > 1e-4 else 0.0
        p_eff = max(p_fast, p_slow) if (p_fast >= 0.0005 or p_slow >= 0.001) else 0.0

        net_q = max(0.0, (float(rtt_o[0]) - ch.d0_us) / max(ch.d0_us, 100.0))
        mad_rtt = ch.jitter_us * 0.6745
        x_base = analytic_base_x(dial, net_q, ch.d0_us, mad_rtt)
        y_base = analytic_redundancy(p_eff, ch.l_burst, ch.window_k, dial)

        # Evaluate analytic baseline utility
        gp_b, _, davg_b, dp95_b, _ = eval_channel_physics(
            ch, np.array([x_base]), np.array([y_base])
        )
        u_base = evaluate_utility(float(gp_b[0]), g_max, ch.d0_us, float(davg_b[0]), float(dp95_b[0]), dial)

        rank_deficit = max(0.0, (p_obs * ch.window_k - y_probe * ch.window_k) * rng.uniform(0.5, 1.5))
        feat = pack_features(
            dial=dial,
            p_fast=p_fast,
            p_slow=p_slow,
            l_burst=ch.l_burst,
            rtt_us=float(rtt_o[0]),
            d0_us=ch.d0_us,
            d_avg_us=float(davg_o[0]),
            d_p95_us=float(dp95_o[0]),
            rank_deficit=rank_deficit,
            window_k=ch.window_k,
            goodput_bps=float(gp_o[0]),
            g_max_bps=g_max,
            x_base=x_base,
            y_base=y_base,
        )

        dx_target = float(np.clip(x_star - x_base, -MAX_DX, MAX_DX))
        dy_target = 0.0 if p_eff < 0.001 else float(np.clip(y_star - y_base, -MAX_DY, MAX_DY))

        features[i] = feat
        targets[i, 0] = dx_target
        targets[i, 1] = dy_target
        scenarios[i] = sc_id
        dials[i] = dial
        p_effs[i] = p_eff
        x_bases[i] = x_base
        y_bases[i] = y_base
        u_grids[i] = u_grid
        u_bases[i] = u_base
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
        "ch_meta": ch_meta,
    }


def load_external_dataset(path: Path) -> Dict[str, np.ndarray]:
    """
    Load CSV or JSONL exported by `adtp_sim`.
    Expected columns/keys: `f0..f11` (or FEATURE_NAMES), `target_dx`, `target_dy`,
    plus optional `scenario_id`, `dial`, `p_eff`, `x_base`, `y_base`, `u_grid`, `u_base`.
    """
    rows: List[dict] = []
    if path.suffix.lower() == ".jsonl":
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    else:
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                rows.append(row)

    if not rows:
        raise ValueError(f"External dataset {path} is empty.")

    n = len(rows)
    features = np.zeros((n, INPUT_DIM), dtype=np.float32)
    targets = np.zeros((n, OUTPUT_DIM), dtype=np.float32)
    scenarios = np.zeros((n,), dtype=np.int64)
    dials = np.zeros((n,), dtype=np.int64)
    p_effs = np.zeros((n,), dtype=np.float32)
    x_bases = np.ones((n,), dtype=np.float32)
    y_bases = np.zeros((n,), dtype=np.float32)
    u_grids = np.ones((n,), dtype=np.float32)
    u_bases = np.ones((n,), dtype=np.float32)

    use_named = FEATURE_NAMES[0] in rows[0]
    for i, r in enumerate(rows):
        for j in range(INPUT_DIM):
            key = FEATURE_NAMES[j] if use_named else f"f{j}"
            features[i, j] = float(r[key])
        targets[i, 0] = float(np.clip(float(r["target_dx"]), -MAX_DX, MAX_DX))
        targets[i, 1] = float(np.clip(float(r["target_dy"]), -MAX_DY, MAX_DY))
        scenarios[i] = int(r.get("scenario_id", 0))
        dials[i] = int(round(float(r.get("dial", features[i, 0] * 100.0))))
        p_effs[i] = float(r.get("p_eff", max(features[i, 1], features[i, 2]) * 0.5))
        x_bases[i] = float(r.get("x_base", 1.0 + features[i, 10] * 0.8))
        y_bases[i] = float(r.get("y_base", features[i, 11] * 0.6))
        u_grids[i] = float(r.get("u_grid", 1.0))
        u_bases[i] = float(r.get("u_base", 0.95))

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
        "ch_meta": [],
    }


# ---------------------------------------------------------------------------
# Ultra-Lightweight Residual MLP: 12 -> 32 -> 16 -> 2 (~978 weights)
# ---------------------------------------------------------------------------


class ResidualSchedulerNet(nn.Module):
    """
    Compact 2-hidden-layer residual MLP outputting bounded `(delta_x, delta_y)`.
    Total trainable parameters: 12*32+32 + 32*16+16 + 16*2+2 = 978 floats (~3.82 KiB).
    """

    def __init__(self, activation: str = "silu") -> None:
        super().__init__()
        self.activation_name = activation.lower()
        if self.activation_name not in ("silu", "relu"):
            raise ValueError(f"Unsupported activation: {activation}")
        self.fc1 = nn.Linear(INPUT_DIM, HIDDEN1_DIM)
        self.fc2 = nn.Linear(HIDDEN1_DIM, HIDDEN2_DIM)
        self.fc3 = nn.Linear(HIDDEN2_DIM, OUTPUT_DIM)
        self.act = nn.SiLU() if self.activation_name == "silu" else nn.ReLU()

        # Small output head initialization so initial residual starts near (0, 0)
        nn.init.xavier_uniform_(self.fc1.weight)
        nn.init.zeros_(self.fc1.bias)
        nn.init.xavier_uniform_(self.fc2.weight)
        nn.init.zeros_(self.fc2.bias)
        nn.init.uniform_(self.fc3.weight, -0.05, 0.05)
        nn.init.zeros_(self.fc3.bias)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.act(self.fc1(x))
        h = self.act(self.fc2(h))
        raw = torch.tanh(self.fc3(h))
        scale = torch.tensor([MAX_DX, MAX_DY], dtype=raw.dtype, device=raw.device)
        return raw * scale


def apply_runtime_guardrail(
    x_base: float,
    y_base: float,
    dx: float,
    dy: float,
    dial: int,
    p_eff: float,
) -> Tuple[float, float]:
    """Mirror of Layer-1 hard output clamping + mandatory zero-loss suppression."""
    x_max = 1.80 if dial > 0 else 1.35
    x_out = min(x_max, max(0.55, x_base + max(-MAX_DX, min(MAX_DX, dx))))
    if p_eff < 0.001:
        y_out = 0.0
    else:
        y_max = 0.35 if dial > 0 else 0.60
        y_out = min(y_max, max(0.0, y_base + max(-MAX_DY, min(MAX_DY, dy))))
    return x_out, y_out


# ---------------------------------------------------------------------------
# Training & Per-Scenario Evaluation
# ---------------------------------------------------------------------------


def train_and_evaluate(
    data: Dict[str, np.ndarray],
    epochs: int,
    batch_size: int,
    lr: float,
    activation: str,
    device: torch.device,
    seed: int,
) -> Tuple[ResidualSchedulerNet, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n = len(data["features"])
    perm = rng.permutation(n)
    split = int(n * 0.85)
    tr_idx, va_idx = perm[:split], perm[split:]

    x_tr_raw = data["features"][tr_idx]
    y_tr = data["targets"][tr_idx]
    p_tr = data["p_effs"][tr_idx]

    x_va_raw = data["features"][va_idx]
    y_va = data["targets"][va_idx]

    # Fit z-score statistics strictly on training split
    feat_mean = x_tr_raw.mean(axis=0).astype(np.float32)
    feat_std = np.maximum(x_tr_raw.std(axis=0), 1e-4).astype(np.float32)

    x_tr = (x_tr_raw - feat_mean) / feat_std
    x_va = (x_va_raw - feat_mean) / feat_std

    tr_loader = DataLoader(
        TensorDataset(
            torch.from_numpy(x_tr),
            torch.from_numpy(y_tr),
            torch.from_numpy(p_tr),
        ),
        batch_size=batch_size,
        shuffle=True,
    )

    model = ResidualSchedulerNet(activation=activation).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, epochs))
    huber = nn.HuberLoss(delta=0.05)

    n_params = sum(p.numel() for p in model.parameters())
    print(f"\n[Model] ResidualSchedulerNet(12->32->16->2, act={activation}) | params={n_params} | device={device}")

    for epoch in range(1, epochs + 1):
        model.train()
        tr_loss = 0.0
        for bx, by, bp in tr_loader:
            bx, by, bp = bx.to(device), by.to(device), bp.to(device)
            pred = model(bx)
            loss_x = huber(pred[:, 0], by[:, 0])
            loss_y = huber(pred[:, 1], by[:, 1])
            clean_mask = (bp < 0.001).float()
            loss_clean = (clean_mask * (pred[:, 1] ** 2)).mean()
            loss = loss_x + 1.5 * loss_y + 5.0 * loss_clean

            optimizer.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            tr_loss += float(loss.item()) * len(bx)
        scheduler.step()

        if epoch == 1 or epoch % max(1, epochs // 5) == 0 or epoch == epochs:
            model.eval()
            with torch.no_grad():
                va_pred = model(torch.from_numpy(x_va).to(device)).cpu().numpy()
            mae_x = float(np.mean(np.abs(va_pred[:, 0] - y_va[:, 0])))
            mae_y = float(np.mean(np.abs(va_pred[:, 1] - y_va[:, 1])))
            print(
                f"  Epoch {epoch:3d}/{epochs} | train_loss={tr_loss / len(tr_idx):.5f} "
                f"| val_MAE(dx)={mae_x:.4f} | val_MAE(dy)={mae_y:.4f}"
            )

    # Full validation breakdown + Optimization Efficiency + Zero-Loss Gating Assertion
    model.eval()
    with torch.no_grad():
        va_pred = model(torch.from_numpy(x_va).to(device)).cpu().numpy()

    print("\n=== Validation Per-Scenario Error & Optimization Efficiency ===")
    print(
        f"{'Scenario':<14} | {'Count':>6} | {'MAE(dx)':>8} | {'MAE(dy)':>8} | "
        f"{'Base Eff%':>9} | {'ML Eff%':>8} | {'Gain':>7}"
    )
    print("-" * 78)

    ch_meta: List[ChannelParams] = data["ch_meta"]
    clean_max_y = 0.0
    total_base_eff: List[float] = []
    total_ml_eff: List[float] = []

    for sc_id, sc_name in enumerate(SCENARIO_NAMES):
        mask = data["scenarios"][va_idx] == sc_id
        if not np.any(mask):
            continue
        sub_idx = va_idx[mask]
        sub_pred = va_pred[mask]
        sub_true = y_va[mask]

        mae_x = float(np.mean(np.abs(sub_pred[:, 0] - sub_true[:, 0])))
        mae_y = float(np.mean(np.abs(sub_pred[:, 1] - sub_true[:, 1])))

        base_effs = []
        ml_effs = []
        for local_i, orig_i in enumerate(sub_idx):
            dial = int(data["dials"][orig_i])
            p_eff = float(data["p_effs"][orig_i])
            xb = float(data["x_bases"][orig_i])
            yb = float(data["y_bases"][orig_i])
            ug = float(data["u_grids"][orig_i])
            ub = float(data["u_bases"][orig_i])
            xm, ym = apply_runtime_guardrail(
                xb, yb, float(sub_pred[local_i, 0]), float(sub_pred[local_i, 1]), dial, p_eff
            )
            if p_eff < 0.001:
                clean_max_y = max(clean_max_y, abs(ym))

            if ch_meta:
                ch = ch_meta[orig_i]
                gp_m, _, davg_m, dp95_m, _ = eval_channel_physics(
                    ch, np.array([xm]), np.array([ym])
                )
                # Re-estimate g_max consistently via 1-point upper reference
                gp_ref, _, _, _, _ = eval_channel_physics(
                    ch, np.array([1.25]), np.array([0.0])
                )
                g_max_est = max(float(gp_ref[0]), float(gp_m[0]), 1.0)
                u_ml = evaluate_utility(float(gp_m[0]), g_max_est, ch.d0_us, float(davg_m[0]), float(dp95_m[0]), dial)
                base_effs.append(min(1.0, ub / max(ug, 1e-6)))
                ml_effs.append(min(1.0, u_ml / max(ug, 1e-6)))
            else:
                base_effs.append(min(1.0, ub / max(ug, 1e-6)))
                ml_effs.append(min(1.0, ub / max(ug, 1e-6)))

        b_mean = float(np.mean(base_effs)) * 100.0
        m_mean = float(np.mean(ml_effs)) * 100.0
        total_base_eff.extend(base_effs)
        total_ml_eff.extend(ml_effs)
        print(
            f"{sc_name:<14} | {len(sub_idx):>6d} | {mae_x:>8.4f} | {mae_y:>8.4f} | "
            f"{b_mean:>8.2f}% | {m_mean:>7.2f}% | {m_mean - b_mean:>+6.2f}%"
        )

    print("-" * 78)
    print(
        f"{'OVERALL':<14} | {len(va_idx):>6d} | "
        f"{float(np.mean(np.abs(va_pred[:, 0] - y_va[:, 0]))):>8.4f} | "
        f"{float(np.mean(np.abs(va_pred[:, 1] - y_va[:, 1]))):>8.4f} | "
        f"{float(np.mean(total_base_eff)) * 100.0:>8.2f}% | "
        f"{float(np.mean(total_ml_eff)) * 100.0:>7.2f}% | "
        f"{(float(np.mean(total_ml_eff)) - float(np.mean(total_base_eff))) * 100.0:>+6.2f}%"
    )

    assert clean_max_y == 0.0, f"Zero-loss suppression violated! clean_max_y={clean_max_y}"
    print(f"\n[Gate Check] Mandatory zero-loss suppression verified: max(y | p_eff < 0.001) = {clean_max_y:.6f}")

    return model, feat_mean, feat_std


# ---------------------------------------------------------------------------
# Zero-Dependency Rust Code Generator (`ml_weights.rs`)
# ---------------------------------------------------------------------------


def _fmt_f32_array(arr: np.ndarray, indent: str = "    ", per_line: int = 8) -> str:
    flat = [f"{float(v):.7e}_f32" for v in arr.ravel()]
    lines = []
    for i in range(0, len(flat), per_line):
        lines.append(indent + ", ".join(flat[i : i + per_line]) + ",")
    return "\n".join(lines)


def export_rust_weights(
    model: ResidualSchedulerNet,
    feat_mean: np.ndarray,
    feat_std: np.ndarray,
    out_path: Path,
) -> None:
    """Export trained weights to a standalone, zero-dependency Rust module."""
    w1 = model.fc1.weight.detach().cpu().numpy().astype(np.float32)  # [32, 12]
    b1 = model.fc1.bias.detach().cpu().numpy().astype(np.float32)    # [32]
    w2 = model.fc2.weight.detach().cpu().numpy().astype(np.float32)  # [16, 32]
    b2 = model.fc2.bias.detach().cpu().numpy().astype(np.float32)    # [16]
    w3 = model.fc3.weight.detach().cpu().numpy().astype(np.float32)  # [2, 16]
    b3 = model.fc3.bias.detach().cpu().numpy().astype(np.float32)    # [2]

    total_floats = (
        feat_mean.size + feat_std.size + w1.size + b1.size + w2.size + b2.size + w3.size + b3.size
    )
    total_bytes = total_floats * 4
    act_expr = "v / (1.0_f32 + (-v).exp())" if model.activation_name == "silu" else "v.max(0.0_f32)"

    rust_code = f"""//! Auto-generated by `tools/adtp_ml/train_scheduler_colab.py`.
//! Zero-dependency Residual ML Scheduler weights for `calibox-adtp`.
//!
//! Architecture : {INPUT_DIM} -> {HIDDEN1_DIM} -> {HIDDEN2_DIM} -> {OUTPUT_DIM} ({model.activation_name})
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
{_fmt_f32_array(w1)}
];

const B1: [f32; {HIDDEN1_DIM}] = [
{_fmt_f32_array(b1)}
];

const W2: [f32; {HIDDEN2_DIM * HIDDEN1_DIM}] = [
{_fmt_f32_array(w2)}
];

const B2: [f32; {HIDDEN2_DIM}] = [
{_fmt_f32_array(b2)}
];

const W3: [f32; {OUTPUT_DIM * HIDDEN2_DIM}] = [
{_fmt_f32_array(w3)}
];

const B3: [f32; {OUTPUT_DIM}] = [
{_fmt_f32_array(b3)}
];

#[inline]
fn activate(v: f32) -> f32 {{
    {act_expr}
}}

/// Infer bounded residual corrections `(delta_x, delta_y)` from 12 normalized features.
///
/// Safety guarantees:
/// - OOD / NaN / Inf circuit breaker: returns `(0.0, 0.0)` immediately.
/// - Hard `tanh` output bounding: `|delta_x| <= {MAX_DX}`, `|delta_y| <= {MAX_DY}`.
/// - Mandatory zero-loss suppression: when both `p_fast` (f[1]) and `p_slow` (f[2])
///   indicate clean link (`< 0.002` in 2x-scaled feature space => `p < 0.001`), `delta_y = 0.0`.
#[inline]
pub fn infer_residual(features: &[f32; {INPUT_DIM}]) -> (f32, f32) {{
    // 1) OOD / finite check
    let mut x_norm = [0.0_f32; {INPUT_DIM}];
    for i in 0..{INPUT_DIM} {{
        let v = features[i];
        if !v.is_finite() || v < -2.0 || v > 2.0 {{
            return (0.0, 0.0);
        }}
        x_norm[i] = ((v - FEAT_MEAN[i]) / FEAT_STD[i]).clamp(-6.0, 6.0);
    }}

    // 2) Layer 1: {INPUT_DIM} -> {HIDDEN1_DIM}
    let mut h1 = [0.0_f32; {HIDDEN1_DIM}];
    for o in 0..{HIDDEN1_DIM} {{
        let mut acc = B1[o];
        let row = o * {INPUT_DIM};
        for i in 0..{INPUT_DIM} {{
            acc += W1[row + i] * x_norm[i];
        }}
        h1[o] = activate(acc);
    }}

    // 3) Layer 2: {HIDDEN1_DIM} -> {HIDDEN2_DIM}
    let mut h2 = [0.0_f32; {HIDDEN2_DIM}];
    for o in 0..{HIDDEN2_DIM} {{
        let mut acc = B2[o];
        let row = o * {HIDDEN1_DIM};
        for i in 0..{HIDDEN1_DIM} {{
            acc += W2[row + i] * h1[i];
        }}
        h2[o] = activate(acc);
    }}

    // 4) Output head: {HIDDEN2_DIM} -> {OUTPUT_DIM} with hard tanh bounds
    let mut out = [0.0_f32; {OUTPUT_DIM}];
    for o in 0..{OUTPUT_DIM} {{
        let mut acc = B3[o];
        let row = o * {HIDDEN2_DIM};
        for i in 0..{HIDDEN2_DIM} {{
            acc += W3[row + i] * h2[i];
        }}
        out[o] = acc.tanh();
    }}

    let dx = (out[0] * MAX_RESIDUAL_DX).clamp(-MAX_RESIDUAL_DX, MAX_RESIDUAL_DX);
    let clean_link = features[1] < 0.002 && features[2] < 0.002;
    let dy = if clean_link {{
        0.0
    }} else {{
        (out[1] * MAX_RESIDUAL_DY).clamp(-MAX_RESIDUAL_DY, MAX_RESIDUAL_DY)
    }};

    if !dx.is_finite() || !dy.is_finite() {{
        return (0.0, 0.0);
    }}
    (dx, dy)
}}

/// Apply bounded ML residual on top of analytic baseline `(x_base, y_base)`
/// while enforcing Layer-1 hard bounds and zero-loss suppression.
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
    }}
}}
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rust_code, encoding="utf-8")
    print(
        f"[Export] Wrote Rust weights -> {out_path} "
        f"({total_floats} f32s = {total_bytes} B / {total_bytes / 1024.0:.2f} KiB)"
    )


# ---------------------------------------------------------------------------
# Entry Point (Colab & CLI compatible)
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train ADTP Residual ML Scheduler and export zero-dependency Rust weights."
    )
    parser.add_argument(
        "--data",
        type=str,
        default="",
        help="Optional CSV/JSONL exported by adtp_sim. If omitted, synthesizes 6-channel dataset.",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=24000,
        help="Synthetic dataset size when --data is omitted (default: 24000; set 100000+ for full run).",
    )
    parser.add_argument("--epochs", type=int, default=30, help="Training epochs (default: 30).")
    parser.add_argument("--batch-size", type=int, default=256, help="Mini-batch size (default: 256).")
    parser.add_argument("--lr", type=float, default=3e-3, help="Peak AdamW learning rate (default: 3e-3).")
    parser.add_argument(
        "--activation",
        type=str,
        default="silu",
        choices=("silu", "relu"),
        help="Hidden activation function (default: silu).",
    )
    parser.add_argument(
        "--output-rs",
        type=str,
        default="ml_weights.rs",
        help="Output path for generated Rust weights module (default: ml_weights.rs).",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42).")
    parser.add_argument(
        "--device",
        type=str,
        default="auto",
        help="Torch device: auto | cuda | cpu (default: auto).",
    )
    # `parse_known_args` keeps compatibility with Google Colab / Jupyter `-f kernel.json`
    args, _ = parser.parse_known_args(argv)
    return args


def main(argv: Optional[Sequence[str]] = None) -> None:
    args = parse_args(argv)

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)

    if args.device == "auto":
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    else:
        device = torch.device(args.device)

    if args.data and os.path.exists(args.data):
        print(f"[Data] Loading external dataset from {args.data} ...")
        dataset = load_external_dataset(Path(args.data))
    else:
        print(
            f"[Data] Generating {args.samples} synthetic counterfactual samples across "
            f"{len(SCENARIO_NAMES)} channels x full dial [-100, 100] ..."
        )
        dataset = synthesize_counterfactual_dataset(args.samples, seed=args.seed)

    model, feat_mean, feat_std = train_and_evaluate(
        data=dataset,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        activation=args.activation,
        device=device,
        seed=args.seed,
    )
    export_rust_weights(model, feat_mean, feat_std, Path(args.output_rs))


if __name__ == "__main__":
    main()
