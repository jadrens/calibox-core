// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Binomial tail tests and Fisher's exact test for packet-loss inference.

use std::sync::OnceLock;

/// How unlikely a count of lost packets has to be, under the share a path has
/// shown, for the path to be taken to lose otherwise: at another rate, or
/// since a change.
pub const LOSS_ALARM: f64 = 5e-4;

/// A chance that changes no decision taken here: decisions are of parts in ten
/// thousand and more.
const NEGLIGIBLE: f64 = 1e-15;

const LOG_FACTORIAL_LEN: usize = 1200;

static LOG_FACTORIALS: OnceLock<Box<[f64; LOG_FACTORIAL_LEN]>> = OnceLock::new();

fn log_factorial_table() -> &'static [f64; LOG_FACTORIAL_LEN] {
    LOG_FACTORIALS.get_or_init(|| {
        let mut table = Box::new([0.0_f64; LOG_FACTORIAL_LEN]);
        let mut acc = 0.0_f64;
        for (i, slot) in table.iter_mut().enumerate().skip(1) {
            acc += (i as f64).ln();
            *slot = acc;
        }
        table
    })
}

/// Lanczos approximation of `ln(Gamma(z))` for `z > 0` (`g = 7, n = 9`).
fn lgamma(z: f64) -> f64 {
    const P: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        let sin_pz = (std::f64::consts::PI * z).sin();
        return std::f64::consts::PI.ln() - sin_pz.abs().ln() - lgamma(1.0 - z);
    }
    let z = z - 1.0;
    let mut x = P[0];
    for (i, &c) in P[1..].iter().enumerate() {
        x += c / (z + (i + 1) as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}

/// `ln(x!)`, from a precomputed table for stripe-sized counts with a Lanczos
/// `lgamma` fallback.
#[inline]
pub(crate) fn log_factorial(x: usize) -> f64 {
    if x < LOG_FACTORIAL_LEN {
        log_factorial_table()[x]
    } else {
        lgamma(x as f64 + 1.0)
    }
}

/// Computes the probability of each count `0..=n` of `n` trials each occurring
/// with probability `q` (`0 < q < 1`), reusing `row`'s allocation.
///
/// Values are built outwards from the mode via neighbor ratios so neither tail
/// of a long row is lost to rounding, stopping below `NEGLIGIBLE` where entries
/// stay `0.0`.
pub fn binom_row(row: &mut Vec<f64>, n: usize, q: f64) {
    row.clear();
    row.resize(n + 1, 0.0);
    if n == 0 {
        row[0] = 1.0;
        return;
    }
    if q <= 0.0 {
        row[0] = 1.0;
        return;
    }
    if q >= 1.0 {
        row[n] = 1.0;
        return;
    }
    let mode = (((n + 1) as f64) * q) as usize;
    let mode = mode.min(n);
    let top = (log_factorial(n)
        - log_factorial(mode)
        - log_factorial(n - mode)
        + (mode as f64) * q.ln()
        + ((n - mode) as f64) * (-q).ln_1p())
    .exp();
    let odds = q / (1.0 - q);
    row[mode] = top;

    let mut p = top;
    let mut i = mode;
    while i < n && p > NEGLIGIBLE {
        p *= ((n - i) as f64) / ((i + 1) as f64) * odds;
        row[i + 1] = p;
        i += 1;
    }

    let inv_odds = 1.0 / odds;
    let mut p = top;
    let mut i = mode;
    while i > 0 && p > NEGLIGIBLE {
        p *= (i as f64) / ((n - i + 1) as f64) * inv_odds;
        row[i - 1] = p;
        i -= 1;
    }
}

/// Reports whether `k` or more of `n` events, each with probability `q`, is
/// less likely than [`LOSS_ALARM`]. Counts on the usual side of `n*q` or
/// within two standard deviations return `false` immediately.
pub fn too_many(n: usize, k: usize, q: f64) -> bool {
    if k == 0 {
        return false;
    }
    if k > n {
        return true;
    }
    if q <= 0.0 {
        return true;
    }
    if q >= 1.0 {
        return false;
    }
    let nf = n as f64;
    let d = k as f64 - nf * q;
    d > 0.0 && d * d > 4.0 * nf * q * (1.0 - q) && tail(n, k, q) < LOSS_ALARM
}

/// Reports whether `k` or fewer of `n` events, each with probability `q`, is
/// less likely than [`LOSS_ALARM`].
pub fn too_few(n: usize, k: usize, q: f64) -> bool {
    if k >= n {
        return false;
    }
    too_many(n, n - k, 1.0 - q)
}

/// Probability of `k` or more of `n` for `k > n*q`, summed from `k` upwards
/// and stopping once the sum reaches [`LOSS_ALARM`].
fn tail(n: usize, k: usize, q: f64) -> f64 {
    let mut t = (log_factorial(n)
        - log_factorial(k)
        - log_factorial(n - k)
        + (k as f64) * q.ln()
        + ((n - k) as f64) * (-q).ln_1p())
    .exp();
    let mut sum = t;
    let odds = q / (1.0 - q);
    let mut i = k;
    while i < n && sum < LOSS_ALARM && t > sum * 1e-17 {
        t *= ((n - i) as f64) / ((i + 1) as f64) * odds;
        sum += t;
        i += 1;
    }
    sum
}

/// One-sided Fisher's exact test: probability that, of `n1` and `n2` trials of
/// which `k1` and `k2` succeeded, `k1` or more fall in the first lot if every
/// trial shared the same unknown probability.
pub(crate) fn more_than(n1: usize, k1: usize, n2: usize, k2: usize) -> f64 {
    if k1 == 0 {
        return 1.0;
    }
    if k1 > n1 {
        return 0.0;
    }
    let n = n1 + n2;
    let k = k1 + k2;
    let lc = |a: usize, b: usize| log_factorial(a) - log_factorial(b) - log_factorial(a - b);
    let all = lc(n, n1);
    let mut sum = 0.0_f64;
    let upper = k.min(n1);
    for x in k1..=upper {
        if k - x > n2 {
            continue;
        }
        let t = (lc(k, x) + lc(n - k, n1 - x) - all).exp();
        sum += t;
        if t < sum * 1e-12 {
            break;
        }
    }
    sum.min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pmf(n: usize, k: usize, q: f64) -> f64 {
        (lgamma(n as f64 + 1.0)
            - lgamma(k as f64 + 1.0)
            - lgamma((n - k) as f64 + 1.0)
            + (k as f64) * q.ln()
            + ((n - k) as f64) * (-q).ln_1p())
        .exp()
    }

    #[test]
    fn binom_row_is_the_distribution() {
        let mut row = Vec::new();
        for q in [0.0005, 0.01, 0.2, 0.5, 0.7, 0.9, 0.997, 0.99995] {
            for n in [0, 1, 2, 7, 64, 200, 600] {
                binom_row(&mut row, n, q);
                let mut sum = 0.0;
                for (k, &got) in row.iter().enumerate() {
                    sum += got;
                    let want = pmf(n, k, q);
                    assert!(
                        (got - want).abs() <= 1e-9 + 1e-6 * want,
                        "q={q} n={n} k={k}: got {got}, want {want}"
                    );
                }
                assert!((sum - 1.0).abs() <= 1e-9, "q={q} n={n}: sum={sum}");
            }
        }
    }

    #[test]
    fn more_than_is_fishers_exact_test() {
        let cases = [
            (123, 63, 32, 11, 0.0660226),
            (272, 145, 34, 10, 0.00680607),
            (3355, 3047, 37, 2, 1.61478e-33),
            (3355, 3047, 37, 16, 8.72211e-13),
            (100, 50, 100, 50, 0.556208),
            (40, 1, 40, 0, 0.5),
            (10, 10, 10, 0, 5.41254e-06),
            (10, 0, 10, 5, 1.0),
        ];
        for (n1, k1, n2, k2, want) in cases {
            let got = more_than(n1, k1, n2, k2);
            assert!(
                (got - want).abs() <= 1e-5 * want,
                "more_than({n1}, {k1}, {n2}, {k2}) = {got:.6e}, want {want:.6e}"
            );
        }
    }

    #[test]
    fn too_many_and_too_few_match_row_tails() {
        let mut row = Vec::new();
        for n in [1, 2, 7, 64, 333, 4000] {
            for q in [
                1.0 / 512.0,
                0.01,
                0.05,
                0.2,
                0.5,
                0.6,
                0.9,
                1.0 - 1.0 / 512.0,
            ] {
                binom_row(&mut row, n, q);
                let mut above = vec![0.0; n + 2];
                for k in (0..=n).rev() {
                    above[k] = above[k + 1] + row[k];
                }
                let mut below = 0.0;
                for k in 0..=n {
                    below += row[k];
                    for (name, got, sum) in [
                        ("too_many", too_many(n, k, q), above[k]),
                        ("too_few", too_few(n, k, q), below),
                    ] {
                        if (sum - LOSS_ALARM).abs() < 1e-9 * LOSS_ALARM {
                            continue;
                        }
                        assert_eq!(
                            got,
                            sum < LOSS_ALARM,
                            "{name}({n}, {k}, {q}) = {got}, tail={sum:.3e}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn log_factorial_fallback_matches_lgamma() {
        for x in [1200, 1500, 4000, 10_000] {
            let got = log_factorial(x);
            let want = lgamma(x as f64 + 1.0);
            assert_eq!(got, want);
        }
        // Check recurrence table accuracy against Lanczos lgamma.
        let table_val = log_factorial(1199);
        let lanczos = lgamma(1200.0);
        assert!(
            (table_val - lanczos).abs() < 1e-9,
            "table={table_val} lanczos={lanczos}"
        );
    }
}
