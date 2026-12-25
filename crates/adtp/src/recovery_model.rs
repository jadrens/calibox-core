//! Joint FEC / ARQ recovery model.
//!
//! Decides, from the sender's channel estimate, how much forward redundancy to send, over
//! which block length, and how long ARQ should wait for it. Derivation and measured results:
//! `adtp_adaptive_recovery_report.md`.
//!
//! Model. Erasure channel with loss rate `p` and mean burst length `L`; feedback arrives one
//! RTT later. A lost packet is repaired either by ARQ after `T_arq` (RTT + reorder window +
//! one packet gap) or by a block code `(s, r)` (`s` source packets followed by `r` repairs)
//! after a wait `W ~ U(0, (s + r - 1) / lambda)`, `lambda` being the source packet rate.
//!
//! * With feedback, selective-repeat ARQ already achieves the erasure capacity `C (1 - p)`.
//!   Every repair packet that turns out not to be needed displaces a source packet, so a
//!   backlogged (capacity-limited) sender maximises goodput at `r = 0`.
//! * An application-limited sender has spare capacity; redundancy costs wire bytes only and
//!   buys delay, but only when the repair beats ARQ, i.e. `(s + r - 1) / lambda < T_arq`.
//!
//! For an application-limited sender the plan minimises, over a small grid of `(s, r)`,
//!
//! ```text
//! J(s, r) = kappa * r / s + (E[extra delay] + Q99[extra delay]) / T_arq
//! ```
//!
//! where `kappa` is the price of one unit of redundancy in units of "one ARQ recovery time on
//! every packet". The delay terms are closed-form for the three-point mixture
//! {no loss: 0, FEC repaired: min(W, T_arq), FEC failed: T_arq}.

/// Largest block length the encoder is asked for.
pub const MAX_BLOCK: u8 = 32;
/// Largest redundancy ratio the engine accepts (`6500` basis points).
pub const MAX_REDUNDANCY: f64 = 0.65;

/// Channel and traffic estimate the plan is computed from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecoveryInput {
    /// Estimated packet loss probability.
    pub p: f64,
    /// Estimated mean loss-burst length in packets (`>= 1`).
    pub l_burst: f64,
    /// Source packets sent per ARQ recovery time, `lambda * T_arq`.
    pub pkts_per_arq: f64,
    /// Sender has more data queued than the path carries (capacity-limited).
    pub backlogged: bool,
    /// Redundancy that fits in spare capacity, `C (1 - p) / A - 1`; `f64::INFINITY` if unknown.
    pub headroom: f64,
    /// Price of redundancy `kappa`.
    pub overhead_price: f64,
    /// Upper limit on `r / s` (dial cap).
    pub y_cap: f64,
}

/// Chosen recovery plan.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecoveryPlan {
    /// Redundancy ratio `r / s` (0 = ARQ only).
    pub y: f64,
    /// Source block length `s` (0 when `y == 0`).
    pub block: u8,
    /// Repairs per block `r`.
    pub repairs: u8,
    /// Probability that a lost packet is not repaired by FEC and falls back to ARQ.
    pub p_fail: f64,
    /// Model cost `J` of the plan.
    pub cost: f64,
    /// Model cost of ARQ only.
    pub cost_arq: f64,
}

impl RecoveryPlan {
    pub const ARQ_ONLY: Self = Self {
        y: 0.0,
        block: 0,
        repairs: 0,
        p_fail: 1.0,
        cost: 0.0,
        cost_arq: 0.0,
    };
}

/// Probability that a given lost packet of an `(s, r)` block cannot be repaired, i.e. that at
/// least `r` of the other `s + r - 1` packets are lost too.
///
/// Computed by exact dynamic programming over a stationary two-state Gilbert-Elliott Markov chain
/// with loss probability `p` and mean burst length `l_eff = max(l_burst, 1 / (1 - p))`. This
/// accounts for both forward and backward burst continuation (length-biased sampling) as well as
/// multiple bursts within a single block.
pub fn block_fail_prob(p: f64, l_burst: f64, s: u8, r: u8) -> f64 {
    if r == 0 {
        return 1.0;
    }
    if s == 0 || !p.is_finite() || p <= 1e-9 {
        return 0.0;
    }
    let p = p.clamp(0.0, 0.999);
    let n = usize::from(s) + usize::from(r);
    let r_u = usize::from(r);
    if r_u >= n {
        return 0.0;
    }
    let l_eff = l_burst.max(1.0 / (1.0 - p));
    let p_bg = (1.0 / l_eff).clamp(1e-9, 1.0);
    let p_gb = (p * p_bg / (1.0 - p)).clamp(0.0, 1.0);
    let p_gg = 1.0 - p_gb;
    let p_bb = 1.0 - p_bg;

    let mut dp_g = [0.0_f64; 65];
    let mut dp_b = [0.0_f64; 65];
    let mut next_g = [0.0_f64; 65];
    let mut next_b = [0.0_f64; 65];
    // Stationary initial state for packet 0.
    dp_g[0] = 1.0 - p;
    dp_b[1] = p;
    for _ in 1..n {
        for k in 0..=r_u {
            next_g[k] = dp_g[k] * p_gg + dp_b[k] * p_bg;
        }
        next_b[0] = 0.0;
        for k in 1..=r_u {
            next_b[k] = dp_g[k - 1] * p_gb + dp_b[k - 1] * p_bb;
        }
        dp_g[..=r_u].copy_from_slice(&next_g[..=r_u]);
        dp_b[..=r_u].copy_from_slice(&next_b[..=r_u]);
    }
    // Fraction of lost packets that belong to recoverable blocks (total losses <= r).
    let repaired_lost: f64 = (1..=r_u).map(|k| k as f64 * (dp_g[k] + dp_b[k])).sum();
    let expected_lost = n as f64 * p;
    (1.0 - repaired_lost / expected_lost).clamp(0.0, 1.0)
}

/// Mean and 99th percentile of the extra delivery delay (in units of `T_arq`) for a block
/// whose repair wait is uniform on `[0, w_max]` (`w_max` also in units of `T_arq`).
pub fn extra_delay(p: f64, p_fail: f64, w_max: f64) -> (f64, f64) {
    let p = p.clamp(0.0, 1.0);
    let fec = p * (1.0 - p_fail);
    let arq = p * p_fail;
    // E[min(W, 1)] for W ~ U(0, w_max)
    let mean_w = if w_max <= 1.0 {
        0.5 * w_max
    } else {
        1.0 - 0.5 / w_max
    };
    let mean = fec * mean_w + arq;
    let q = 0.01;
    let q99 = if arq >= q {
        1.0
    } else if p <= q || fec <= 0.0 {
        0.0
    } else {
        // P(extra > t) = arq + fec * P(W > t) = q
        let tail = (q - arq) / fec;
        (w_max * (1.0 - tail)).clamp(0.0, 1.0)
    };
    (mean, q99)
}

/// Candidate block lengths; with `r in 1..=4` they cover redundancy from 3% to the cap.
const BLOCKS: [u8; 10] = [2, 3, 4, 5, 6, 8, 12, 16, 24, 32];

/// Minimise `J` over the `(s, r)` grid.
pub fn plan(input: &RecoveryInput) -> RecoveryPlan {
    let p = input.p;
    if !p.is_finite() || p < 0.001 || input.backlogged || input.y_cap <= 0.0 {
        return RecoveryPlan::ARQ_ONLY;
    }
    let (mean0, q0) = extra_delay(p, 1.0, 0.0);
    let cost_arq = mean0 + q0;
    let mut best = RecoveryPlan {
        cost: cost_arq,
        cost_arq,
        ..RecoveryPlan::ARQ_ONLY
    };
    let p_c = p.clamp(0.0, 0.999);
    let l_eff = input.l_burst.max(1.0 / (1.0 - p_c));
    let p_bg = (1.0 / l_eff).clamp(1e-9, 1.0);
    let p_gb = (p_c * p_bg / (1.0 - p_c)).clamp(0.0, 1.0);
    let p_gg = 1.0 - p_gb;
    let p_bb = 1.0 - p_bg;

    let mut dp_g = [0.0_f64; 9];
    let mut dp_b = [0.0_f64; 9];
    let mut next_g = [0.0_f64; 9];
    let mut next_b = [0.0_f64; 9];
    let mut pf_table = [[1.0_f64; 9]; 37];
    dp_g[0] = 1.0 - p_c;
    dp_b[1] = p_c;
    for (n, row) in pf_table.iter_mut().enumerate().skip(1) {
        if n > 1 {
            for k in 0..=8 {
                next_g[k] = dp_g[k] * p_gg + dp_b[k] * p_bg;
            }
            next_b[0] = 0.0;
            for k in 1..=8 {
                next_b[k] = dp_g[k - 1] * p_gb + dp_b[k - 1] * p_bb;
            }
            dp_g = next_g;
            dp_b = next_b;
        }
        let exp_lost = n as f64 * p_c;
        let mut rep = 0.0;
        for r in 1..=8 {
            rep += r as f64 * (dp_g[r] + dp_b[r]);
            row[r] = (1.0 - rep / exp_lost).clamp(0.0, 1.0);
        }
    }

    let n = input.pkts_per_arq.max(0.1);
    let y_max = input.y_cap.min(input.headroom).min(MAX_REDUNDANCY);
    for s in BLOCKS {
        for r in 1..=8u8 {
            if usize::from(s) + usize::from(r) > 36 {
                continue;
            }
            let y = f64::from(r) / f64::from(s);
            if y > y_max + 1e-9 {
                continue;
            }
            let p_fail = pf_table[usize::from(s) + usize::from(r)][usize::from(r)];
            let w_max = f64::from(s + r - 1) / n;
            let (mean, q99) = extra_delay(p, p_fail, w_max);
            let cost = input.overhead_price * y + mean + q99;
            if cost < best.cost - 1e-9 {
                best = RecoveryPlan {
                    y,
                    block: s,
                    repairs: r,
                    p_fail,
                    cost,
                    cost_arq,
                };
            }
        }
    }
    best
}

/// Discounted UCB over multipliers of the overhead price (online candidate).
///
/// Each arm scales `kappa`; the reward of an epoch is the negative measured cost
/// `kappa * y + (d_avg - d0 + d_p95 - d0) / T_arq`. Statistics decay so the bandit follows a
/// changing channel.
#[derive(Clone, Debug)]
pub struct PriceBandit {
    sum: [f64; Self::ARMS],
    cnt: [f64; Self::ARMS],
    arm: usize,
    epoch_cost: f64,
    epoch_n: u32,
}

impl Default for PriceBandit {
    fn default() -> Self {
        Self::new()
    }
}

impl PriceBandit {
    pub const ARMS: usize = 5;
    pub const MULT: [f64; Self::ARMS] = [0.25, 0.5, 1.0, 2.0, 4.0];
    const EPOCH: u32 = 8;
    const DISCOUNT: f64 = 0.92;

    pub fn new() -> Self {
        Self {
            sum: [0.0; Self::ARMS],
            cnt: [0.0; Self::ARMS],
            arm: 2,
            epoch_cost: 0.0,
            epoch_n: 0,
        }
    }

    pub fn multiplier(&self) -> f64 {
        Self::MULT[self.arm]
    }

    /// Feed the measured cost of one observation interval.
    pub fn observe(&mut self, cost: f64) {
        if !cost.is_finite() {
            return;
        }
        self.epoch_cost += cost;
        self.epoch_n += 1;
        if self.epoch_n < Self::EPOCH {
            return;
        }
        let reward = -self.epoch_cost / f64::from(self.epoch_n);
        self.epoch_cost = 0.0;
        self.epoch_n = 0;
        for i in 0..Self::ARMS {
            self.sum[i] *= Self::DISCOUNT;
            self.cnt[i] *= Self::DISCOUNT;
        }
        self.sum[self.arm] += reward;
        self.cnt[self.arm] += 1.0;
        let total: f64 = self.cnt.iter().sum();
        let mut best = self.arm;
        let mut best_score = f64::NEG_INFINITY;
        for i in 0..Self::ARMS {
            let score = if self.cnt[i] < 0.5 {
                f64::INFINITY
            } else {
                self.sum[i] / self.cnt[i] + 0.3 * (total.max(1.0).ln() / self.cnt[i]).sqrt()
            };
            if score > best_score {
                best_score = score;
                best = i;
            }
        }
        self.arm = best;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(p: f64, n: f64) -> RecoveryInput {
        RecoveryInput {
            p,
            l_burst: 1.0,
            pkts_per_arq: n,
            backlogged: false,
            headroom: f64::INFINITY,
            overhead_price: 0.25,
            y_cap: 0.65,
        }
    }

    #[test]
    fn block_fail_matches_binomial() {
        // (4, 1), p = 0.1: a lost packet is unrecoverable iff any of 4 others is lost.
        let pf = block_fail_prob(0.1, 1.0, 4, 1);
        assert!((pf - (1.0 - 0.9f64.powi(4))).abs() < 1e-12);
        // more repairs never hurt, bursts never help
        assert!(block_fail_prob(0.1, 1.0, 4, 2) < pf);
        assert!(block_fail_prob(0.1, 3.0, 4, 1) > pf);
    }

    /// Exhaustive Monte-Carlo grid check of exact Markov DP `block_fail_prob`.
    #[test]
    fn block_fail_matches_gilbert_elliott_simulation() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut rnd = move || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
        };
        let ps: [f64; 7] = [0.005, 0.01, 0.02, 0.05, 0.10, 0.20, 0.30];
        let srs = [
            (2u8, 1u8),
            (4, 1),
            (8, 1),
            (8, 2),
            (16, 2),
            (16, 4),
            (32, 4),
            (16, 6),
        ];
        let mut checked = 0usize;
        for &p in &ps {
            let l_iid = 1.0 / (1.0 - p);
            for &l in &[l_iid, 1.5, 2.0, 3.0, 5.0, 8.0] {
                if l + 1e-12 < l_iid {
                    continue;
                }
                let p_bg = 1.0 / l;
                let p_gb = (p * p_bg / (1.0 - p)).min(1.0);
                for &(s, r) in &srs {
                    let n = usize::from(s) + usize::from(r);
                    let (mut lost_total, mut lost_unrepaired) = (0u64, 0u64);
                    let mut bad = false;
                    // Stationary burn-in per (p, l, s, r) point.
                    for _ in 0..500 {
                        bad = if bad { rnd() >= p_bg } else { rnd() < p_gb };
                    }
                    let trials = if p <= 0.02 { 600_000 } else { 200_000 };
                    for _ in 0..trials {
                        let mut lost = 0usize;
                        for _ in 0..n {
                            bad = if bad { rnd() >= p_bg } else { rnd() < p_gb };
                            lost += usize::from(bad);
                        }
                        lost_total += lost as u64;
                        if lost > usize::from(r) {
                            lost_unrepaired += lost as u64;
                        }
                    }
                    let sim = lost_unrepaired as f64 / lost_total.max(1) as f64;
                    let model = block_fail_prob(p, l, s, r);
                    let mc_se = (model * (1.0 - model) / lost_total.max(1) as f64).sqrt();
                    let tol = (0.003_f64).max(5.0 * mc_se * l.sqrt()).max(0.05 * model);
                    assert!(
                        (sim - model).abs() <= tol,
                        "p={p} l={l:.4} s={s} r={r}: sim={sim:.4} model={model:.4} diff={:.4} tol={tol:.4} lost={lost_total}",
                        (sim - model).abs()
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 200, "checked only {checked} grid points");
        // Monotonicity in r (non-increasing) and l_burst (non-decreasing).
        for &p in &[0.02, 0.05, 0.15] {
            for &l in &[1.0, 2.0, 4.0] {
                let mut prev = block_fail_prob(p, l, 16, 0);
                for r in 1..=8u8 {
                    let cur = block_fail_prob(p, l, 16, r);
                    assert!(cur <= prev + 1e-12, "non-monotone in r: p={p} l={l} r={r}");
                    prev = cur;
                }
            }
            let mut prev = block_fail_prob(p, 1.0, 16, 4);
            for &l in &[1.5, 2.0, 3.0, 5.0, 8.0] {
                let cur = block_fail_prob(p, l, 16, 4);
                assert!(cur + 1e-12 >= prev, "non-monotone in L: p={p} l={l}");
                prev = cur;
            }
        }
    }

    #[test]
    fn plan_matches_direct_block_fail_prob() {
        for &(p, l) in &[(0.02, 1.0), (0.05, 2.5), (0.15, 4.0)] {
            let mut i = input(p, 50.0);
            i.l_burst = l;
            let pl = plan(&i);
            if pl.y > 0.0 {
                let direct = block_fail_prob(p, l, pl.block, pl.repairs);
                assert!(
                    (pl.p_fail - direct).abs() < 1e-12,
                    "p={p} l={l}: plan={} direct={direct}",
                    pl.p_fail
                );
            }
        }
    }

    #[test]
    fn backlogged_or_clean_is_arq_only() {
        assert_eq!(plan(&input(0.0, 50.0)).y, 0.0);
        let mut i = input(0.05, 50.0);
        i.backlogged = true;
        assert_eq!(plan(&i).y, 0.0);
    }

    #[test]
    fn loss_below_tail_quantile_is_arq_only() {
        // p < 1%: p99 is unaffected and the mean gain cannot pay for any block.
        assert_eq!(plan(&input(0.005, 50.0)).y, 0.0);
    }

    #[test]
    fn dense_app_limited_flow_gets_timely_fec() {
        let pl = plan(&input(0.03, 60.0));
        assert!(pl.y > 0.0 && pl.cost < pl.cost_arq);
        assert!(f64::from(pl.block + pl.repairs - 1) < 60.0);
    }

    #[test]
    fn headroom_and_cap_bound_redundancy() {
        let mut i = input(0.10, 60.0);
        i.headroom = 0.05;
        assert!(plan(&i).y <= 0.05 + 1e-9);
        i.headroom = f64::INFINITY;
        i.y_cap = 0.2;
        assert!(plan(&i).y <= 0.2 + 1e-9);
    }

    #[test]
    fn bandit_moves_to_cheaper_arm() {
        let mut b = PriceBandit::new();
        for _ in 0..400 {
            let cost = (b.multiplier() - 0.5).abs();
            b.observe(cost);
        }
        let mut hits = 0;
        for _ in 0..200 {
            let cost = (b.multiplier() - 0.5).abs();
            b.observe(cost);
            hits += u32::from(b.multiplier() == 0.5);
        }
        // uniform play would give 40
        assert!(hits > 100, "hits = {hits}");
    }
}
