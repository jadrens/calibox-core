/// Minimum cwnd floor on ultra-low-latency / local loopback links (`D0 < 2 ms`):
/// large enough for multi-Gbps loopback throughput while staying safely below the 2 MiB UDP SO_RCVBUF.
pub(super) const LOOPBACK_MIN_CWND_BYTES: f64 = (1536 * 1024) as f64;
/// Hard upper bound on cwnd (32 MiB).
pub(super) const MAX_CWND_BYTES: f64 = crate::cc::MAX_CWND_BYTES as f64;
/// Pacing floor on ultra-low-latency / loopback links (2 GB/s = 16 Gbps).
pub(super) const LOOPBACK_PACING_BPS: f64 = 2_000_000_000.0;
/// Ultra-low-latency / loopback threshold (`D0 < 2.0 ms`).
pub(super) const ULTRA_LOW_RTT_US: f64 = 2_000.0;
/// Denominator noise floor `D_base = max(D0, 5.0 ms)` to prevent sub-ms `A, J` explosion.
const D_BASE_FLOOR_US: f64 = 5_000.0;

/// Absolute queuing delay deadband `Δ_deadband = max(1.5 ms, 0.03 * D0)` in microseconds.
#[inline]
pub fn delay_deadband_us(d0_us: f64) -> f64 {
    (1_500.0_f64).max(0.03 * d0_us.max(0.0))
}

/// Absolute tail delay deadband `Δ_{J,deadband} = max(3.0 ms, 0.05 * D0)` in microseconds.
#[inline]
pub fn tail_deadband_us(d0_us: f64) -> f64 {
    (3_000.0_f64).max(0.05 * d0_us.max(0.0))
}

/// Normalized utility weights `(a, b, c)` summing to 1.0 for a given `dial ∈ [-100, 100]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UtilityWeights {
    /// Weight on normalized effective goodput `G(x, y) / G_max`.
    pub a_goodput: f64,
    /// Weight on normalized average delay `1 / (1 + A)`.
    pub b_avg_delay: f64,
    /// Weight on normalized P95 tail delay `1 / (1 + J)`.
    pub c_p95_delay: f64,
}

impl UtilityWeights {
    /// Map `dial ∈ [-100, 100]` to normalized utility weights `(a, b, c)` with `a + b + c = 1`.
    pub fn from_dial(dial: i8) -> Self {
        let u = (f64::from(dial.clamp(-100, 100))) / 100.0;
        let (a, b, c) = if u >= 0.0 {
            // dial 0 -> (0.50, 0.25, 0.25), dial +50 -> (0.73, 0.135, 0.135), dial +100 -> (0.96, 0.02, 0.02)
            (0.50 + 0.46 * u, 0.25 - 0.23 * u, 0.25 - 0.23 * u)
        } else {
            // dial 0 -> (0.50, 0.25, 0.25), dial -100 -> (0.20, 0.35, 0.45)
            (0.50 + 0.30 * u, 0.25 - 0.10 * u, 0.25 - 0.20 * u)
        };
        Self {
            a_goodput: a,
            b_avg_delay: b,
            c_p95_delay: c,
        }
    }
}

/// Evaluate the normalized 2D utility function with absolute delay deadband and noise floor:
/// - `Q_eff = max(0, D_avg - D0 - max(1.5 ms, 0.03 * D0))`
/// - `J_eff = max(0, D_p95 - D0 - max(3.0 ms, 0.05 * D0))`
/// - `D_base = max(D0, 5.0 ms)`
/// - `A = Q_eff / D_base`, `J = J_eff / D_base`
/// - `U(x, y) = a * (G / G_max) + b / (1 + A) + c / (1 + J)`
pub fn evaluate_utility(
    goodput_bps: f64,
    g_max_bps: f64,
    d0_us: f64,
    d_avg_us: f64,
    d_p95_us: f64,
    dial: i8,
) -> f64 {
    let w = UtilityWeights::from_dial(dial);
    let d0 = d0_us.max(100.0);
    let d_base = d0.max(D_BASE_FLOOR_US);
    let g_norm = if g_max_bps > 1.0 {
        (goodput_bps / g_max_bps).clamp(0.0, 1.25)
    } else {
        0.0
    };
    let q_eff = (d_avg_us - d0 - delay_deadband_us(d0)).max(0.0);
    let j_eff = (d_p95_us - d0 - tail_deadband_us(d0)).max(0.0);
    let a_delay = q_eff / d_base;
    let j_tail = j_eff / d_base;
    w.a_goodput * g_norm + w.b_avg_delay / (1.0 + a_delay) + w.c_p95_delay / (1.0 + j_tail)
}

/// Target FEC block recovery failure probability `δ(s)`:
/// - For `s <= 0`: `δ(s) = 10^(-2 + s / 25)` (at `0`: `1e-2`, at `-50`: `1e-4`, at `-100`: `1e-6`).
/// - For `s > 0`: smoothly relaxes up to `0.08` so throughput mode does not over-provision FEC.
pub fn target_failure_prob(dial: i8) -> f64 {
    let s = f64::from(dial.clamp(-100, 100));
    if s <= 0.0 {
        10f64.powf(-2.0 + s / 25.0)
    } else {
        (0.01 * 10f64.powf(0.9 * (s / 100.0))).min(0.08)
    }
}

/// Analytic optimal FEC redundancy ratio `y*(p_hat, l_burst, window_k, dial)` with
/// **mandatory zero-loss suppression** and explicit dial semantics:
///
/// - When `p_hat < 0.001` (clean link with no active loss/burst), returns `0.0` even at `dial = -100`.
/// - `dial == 0` (`y_knee`): diminishing-returns knee covering mean loss + upper-tail burst variance
///   (`P_fail <= 1%`, i.e. adding more FEC yields steeply diminishing latency gains).
/// - `dial ∈ (0, 100]`: conservatism slider toward BBR-turbo goodput mode:
///   - `dial == 100`: `0.0` redundancy (100% wire budget dedicated to payload + fast ARQ, BBR-turbo).
///   - `dial == 50`: balanced sweet-spot matching observed mean loss `p / (1 - p)` (~3.1% FEC at 3% loss).
///   - Smooth piecewise interpolation from `y_knee` (`dial = 0`) -> `y_mean` (`dial = 50`) -> `0.0` (`dial = 100`).
/// - `dial ∈ [-100, 0)`: extra protective headroom above the `dial = 0` knee:
///   `y = y_knee * (1 + (-dial) / 100)` (`dial = -50` -> `1.5x y_knee`, `dial = -100` -> `2.0x y_knee`),
///   ensuring burst/sudden loss spikes are absorbed without extra ARQ RTTs.
pub fn analytic_redundancy(p_hat: f64, l_burst: f64, window_k: u8, dial: i8) -> f64 {
    // Mandatory zero-loss suppression rule (and NaN/Inf safety guard)
    if !p_hat.is_finite() || p_hat < 0.001 {
        return 0.0;
    }
    let dial = dial.clamp(-100, 100);
    if dial >= 100 {
        return 0.0;
    }
    let p = p_hat.clamp(0.001, 0.45);
    let lb = if l_burst.is_finite() {
        l_burst.clamp(1.0, 8.0)
    } else {
        1.0
    };
    let k = f64::from(window_k.clamp(4, 64));

    // 1) Compute `y_knee` at `dial = 0` (diminishing-returns boundary, delta = 1e-2).
    let delta0 = target_failure_prob(0);
    let z0 = (2.0 * (1.0 / delta0).ln()).sqrt() * 0.55;
    let burst_var_factor = (2.0 * lb - 1.0).clamp(1.0, 9.0);
    let mut m0 = k * p / (1.0 - p);
    for _ in 0..4 {
        let n = k + m0;
        let mean_loss = n * p;
        let std_loss = (n * p * (1.0 - p) * burst_var_factor).sqrt();
        m0 = (mean_loss + z0 * std_loss).clamp(0.0, k * 0.60);
    }
    let y_knee = (m0 / k).clamp(0.0, 0.60);
    let y_mean = (p / (1.0 - p)).clamp(0.0, y_knee);

    if dial == 0 {
        y_knee
    } else if dial > 0 {
        if dial <= 50 {
            let t = f64::from(dial) / 50.0;
            ((1.0 - t) * y_knee + t * y_mean).clamp(0.0, 0.35)
        } else {
            let t = f64::from(dial - 50) / 50.0;
            ((1.0 - t) * y_mean).clamp(0.0, 0.35)
        }
    } else {
        // dial < 0: exact +(-dial)% protective margin above the diminishing-returns knee
        // (e.g. dial = -50 -> 1.50 * y_knee, dial = -100 -> 2.00 * y_knee, capped at 0.65).
        let extra = 1.0 + (f64::from(-dial) / 100.0);
        (y_knee * extra).clamp(0.0, 0.65)
    }
}

/// Proactive standby FEC floor for negative dials (`dial < 0`) when the user explicitly asks
/// for pre-armed burst insurance even on currently quiet links (`0.0` for all `dial >= 0`).
/// Note: `UtilityOptimizer` still enforces mandatory 0% redundancy on sustained clean links
/// (`clean_rtts >= 2 && p_eff == 0`) per spec, while using this floor during active/recent loss.
#[inline]
pub(super) fn dial_redundancy_cap(dial: i8) -> f64 {
    if dial >= 100 {
        0.0
    } else if dial >= 50 {
        let t = f64::from(100 - dial) / 50.0;
        0.22 * t
    } else if dial > 0 {
        let t = f64::from(50 - dial) / 50.0;
        0.22 + 0.23 * t
    } else if dial == 0 {
        0.48
    } else {
        0.65
    }
}

/// Fast upper-tail standard normal survival function `Phi(-z) = P(Z > z)` (Abramowitz & Stegun 7.1.26).
#[inline]
fn normal_sf(z: f64) -> f64 {
    if z >= 6.0 {
        return 0.0;
    }
    if z <= -6.0 {
        return 1.0;
    }
    // erfc(|z| / sqrt(2)) / 2
    let x = z.abs() / std::f64::consts::SQRT_2;
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let poly = t
        * (0.254829592
            + t * (-0.284496736
                + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let erfc_abs = poly * (-x * x).exp();
    let tail = 0.5 * erfc_abs;
    if z >= 0.0 { tail } else { 1.0 - tail }
}

/// Model-predicted residual packet failure probability `P_fail(p, L_b, K, y)` after FEC decoding.
///
/// Strictly continuous at `y = 0` (`P_fail = p`) and monotonically decreasing as `y` covers
/// mean + Gilbert-Elliott burst variance `(2 * L_b - 1)`.
pub fn fec_block_fail_prob(p: f64, l_burst: f64, window_k: u8, y: f64) -> f64 {
    let p = p.clamp(0.0, 0.85);
    if p < 1e-4 {
        return 0.0;
    }
    let y = y.max(0.0);
    if y <= 1e-4 {
        return p;
    }
    let k = f64::from(window_k.clamp(4, 64));
    let m = k * y;
    let n = k + m;
    let fb = (2.0 * l_burst.clamp(1.0, 8.0) - 1.0).clamp(1.0, 9.0);
    let mu = n * p;
    let sigma = (n * p * (1.0 - p) * fb).max(1e-9).sqrt();
    let z = (m - mu) / sigma;
    let denom = normal_sf(-mu / sigma).max(1e-6);
    let ratio = (normal_sf(z) / denom).clamp(0.0, 1.0);
    (p * ratio).clamp(0.0, p)
}

/// Simulate protocol-level average and P95 tail delivery delay `(D_avg_sim, D_p95_sim)` from
/// base propagation `D0`, controllable queuing `q_model_us`, and residual ARQ probability `p_fail`.
///
/// Deliberately excludes uncontrollable link-layer RTT jitter (e.g. Wi-Fi 400ms beacon spikes)
/// so the utility function optimizes only controllable queuing and loss/FEC tail delay.
pub fn simulate_delivery_delay_us(d0_us: f64, q_model_us: f64, p_fail: f64) -> (f64, f64) {
    let d1 = d0_us.max(100.0) + q_model_us.max(0.0);
    let pf = p_fail.clamp(0.0, 0.90);
    if pf < 1e-5 {
        return (d1, d1);
    }
    let r_retx = d1;
    let d_avg = d1 + (pf / (1.0 - pf)) * r_retx;
    let d_p95 = if pf < 0.05 {
        // Below 5% failure, 95th percentile finishes in 0 extra ARQ RTTs; add a gentle
        // quadratic boundary ramp so the solver feels the gradient approaching 5%.
        let frac = pf / 0.05;
        d1 + 0.15 * frac * frac * r_retx
    } else {
        // Geometric 95th percentile extra ARQ RTTs: ln(0.05) / ln(p_fail)
        let extra_rtts = (0.05_f64.ln() / pf.ln()).clamp(1.0, 6.0);
        d1 + extra_rtts * r_retx
    };
    (d_avg, d_p95)
}

/// Real-time telemetry observation fed into `UtilityOptimizer` (typically once per RTT / `FEC_ACK`).
#[derive(Clone, Copy, Debug)]
pub struct UtilityObservation {
    /// Latest measured RTT in microseconds.
    pub rtt_us: f64,
    /// Receiver-measured average one-way/delivery delay (or RTT avg) in microseconds (`0` -> use sender RTT).
    pub d_avg_us: f64,
    /// Receiver-measured P95 delay in microseconds (`0` -> use sender P95 RTT window).
    pub d_p95_us: f64,
    /// Effective application goodput delivered in this interval (bytes/sec, including FEC-recovered).
    pub goodput_bps: f64,
    /// Total physical delivery rate in this interval (bytes/sec, data + repair).
    pub delivery_rate_bps: f64,
    /// Physical packets lost in this interval (from `recv_ranges` gaps + `fec_ranges`, RFC 9265).
    pub phys_lost: u64,
    /// Physical packets received in this interval.
    pub phys_received: u64,
    /// Observed Gilbert-Elliott average burst length in this interval (`>= 1.0`).
    pub burst_len: f64,
    /// Receiver-reported FEC rank deficit (unrecoverable symbols in window).
    pub rank_deficit: u16,
}

/// Output control action from `UtilityOptimizer`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OptimizerDecision {
    /// Normalized in-flight budget `x` relative to estimated BDP.
    pub x: f64,
    /// FEC redundancy ratio `y ∈ [0.0, 0.60]`.
    pub y: f64,
    /// Target in-flight bytes (`cwnd` equivalent, including FEC).
    pub cwnd_bytes: usize,
    /// Target total pacing rate in bytes/sec (including FEC).
    pub pacing_rate_bps: f64,
    /// Estimated base minimum delay `D0` in microseconds.
    pub d0_us: f64,
    /// Estimated physical loss rate `p_hat`.
    pub p_hat: f64,
    /// Estimated Gilbert-Elliott burst length `L_b`.
    pub l_burst: f64,
    /// Latest computed normalized utility `U(x, y)`.
    pub utility: f64,
    /// Source block length chosen by the recovery model (`0`: use the engine's default rule).
    pub fec_block: u8,
}
