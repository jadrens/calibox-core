//! 2D Joint Utility Optimizer (`UtilityOptimizer`) for ADTP default FEC Mode (`cid & 1 == 0`).
//!
//! Replaces BBR in FEC mode by jointly optimizing:
//! - `x`: normalized total in-flight budget (including FEC repair packets) relative to estimated BDP
//! - `y`: FEC redundancy ratio (`repair / data`, in `[0.0, 0.65]`)
//!
//! Controlled by a single continuous user knob `dial: i8 ∈ [-100, 100]` (default `0`):
//! - `dial == 0`: delay knee (maximize goodput `G(x,y)` near minimum delay `D0`)
//! - `dial > 0`: shift toward maximizing goodput `G(x,y)` with congestion safety guardrail
//! - `dial < 0`: exponential target recovery failure rate `δ(s) = 10^(-2 + s/25)` + jitter/tail minimization
//! - **Mandatory zero-loss suppression**: on a sustained 0%-loss clean link (`p_hat ≈ 0`), even at
//!   `dial = -100`, redundancy converges to `0%` and ramps up immediately upon real loss or burst.
//!
//! Absolute Delay Deadband & Real-World Scenario Adaptation:
//! - `Q_eff = max(0, D_avg - D0 - Δ_deadband)` with `Δ_deadband = max(1.5 ms, 0.03 * D0)`
//! - `J_eff = max(0, D_p95 - D0 - Δ_{J,deadband})` with `Δ_{J,deadband} = max(3.0 ms, 0.05 * D0)`
//! - Denominator floor `D_base = max(D0, 5.0 ms)` prevents sub-millisecond loopback `A, J` explosion
//! - Ultra-low-latency / loopback (`D0 < 2 ms`): releases cwnd/pacing floor so OS scheduling jitter
//!   never chokes local proxy throughput
//! - High-jitter Wi-Fi/wireless (`D95 - D50` elevated without saturation): adaptively raises deadband
//! - Sustained congestion guardrail: only backs off `x` on persistent queue inflation (`>= 2` RTTs
//!   with non-growing throughput, or sudden severe bufferbloat on low-jitter links) or congestive loss
//!
//! Three-timescale control loop:
//! 1. **Cold start + Fast loop (every RTT)**: HyStart++-style exponential ramp-up (ACK-clocked in
//!    live engine + multiplicative `x` growth) locking `D0` and knee `x0`; steady-state congestion
//!    guardrail that bypasses SPSA and backs off `x` on real standing queue inflation.
//! 2. **Medium loop (every 4 RTTs, or immediately on loss onset)**: analytic/model-based `y*(x, s)`
//!    from `(p_hat, l_burst, window_k, dial)` with zero-loss suppression.
//! 3. **Slow loop (every 10–16 RTTs)**: 2-point SPSA joint micro-tuning of `(x, y)` with
//!    EMA-smoothed gradients, alternating probe order, and clipped step sizes.

use crate::cc::InitialTrain;
use crate::config::{Startup, StartupOverrides};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default maximum number of peer IPs retained in `PathProfileCache`.
pub const DEFAULT_PATH_CACHE_CAPACITY: usize = 128;
/// Default TTL for cached per-IP path profiles (10 minutes).
pub const DEFAULT_PATH_CACHE_TTL_SECS: u64 = 600;

/// Learned historical path characteristics for a remote peer IP, used to warm-start
/// subsequent connections (Careful Resume) instead of probing from scratch.
#[derive(Clone, Debug)]
pub struct PathProfile {
    /// Base propagation RTT `D0` in microseconds.
    pub d0_us: f64,
    /// Estimated bottleneck bandwidth in bytes/sec.
    pub bw_est_bps: f64,
    /// Learned normalized maximum inflight `W_max / BDP` before policer/buffer cliff (if observed).
    pub w_max_ratio: Option<f64>,
    /// Empirical overload loss slope above `w_max_ratio`.
    pub overload_slope: f64,
    /// Learned baseline non-congestive physical loss rate.
    pub p_base: f64,
    /// Learned Gilbert-Elliott burst length.
    pub l_burst: f64,
    /// Self-learned probe aggressiveness multiplier.
    pub probe_aggressiveness: f64,
    /// Number of RTT intervals observed when this profile was exported.
    pub samples_rtts: u64,
    /// Monotonic timestamp of the most recent update.
    pub updated_at: Instant,
}

#[derive(Clone, Debug)]
struct PathCacheEntry {
    // Only one normal-mode dial may take the full-rate trial per fresh snapshot.
    full_trial: bool,
    profile: PathProfile,
    last_access: u64,
}

struct RetxEntry {
    peak: Arc<crate::cc::RetxPath>,
    last_access: u64,
}

struct PathCacheInner {
    entries: HashMap<IpAddr, PathCacheEntry>,
    retx: HashMap<(IpAddr, u64), RetxEntry>,
    tick: u64,
}

/// Thread-safe, bounded LRU (TTL only for FEC) in-memory cache of per-IP historical path profiles.
///
/// Keyed by peer `IpAddr` (ignoring ephemeral UDP ports) so consecutive or parallel
/// connections to the same host can skip cold-start guesswork while capping memory strictly
/// at `capacity` entries.
pub struct PathProfileCache {
    capacity: usize,
    ttl: Duration,
    inner: Mutex<PathCacheInner>,
}

impl std::fmt::Debug for PathProfileCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathProfileCache")
            .field("capacity", &self.capacity)
            .field("ttl", &self.ttl)
            .field("len", &self.len())
            .finish()
    }
}

impl Default for PathProfileCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_PATH_CACHE_CAPACITY,
            Duration::from_secs(DEFAULT_PATH_CACHE_TTL_SECS),
        )
    }
}

impl PathProfileCache {
    /// Create a bounded cache (`capacity == 0` disables caching).
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            inner: Mutex::new(PathCacheInner {
                entries: HashMap::with_capacity(capacity.min(256)),
                retx: HashMap::new(),
                tick: 0,
            }),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        inner.entries.len() + inner.retx.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.clear();
        inner.retx.clear();
    }

    /// Remove any cached profile for `ip` (e.g. after severe path change).
    pub fn invalidate(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.remove(&ip);
        inner.retx.retain(|(peer, _), _| *peer != ip);
    }

    // Keep the record across dials. Only one driver may use the same peak
    // concurrently. Dropping its Arc releases the lease even on cancellation.
    pub(crate) fn borrow_retx(
        &self,
        ip: IpAddr,
        generation: u64,
    ) -> Option<Arc<crate::cc::RetxPath>> {
        let mut inner = self.inner.lock().unwrap();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let entry = inner.retx.get_mut(&(ip, generation))?;
        entry.last_access = tick;
        (Arc::strong_count(&entry.peak) == 1).then(|| Arc::clone(&entry.peak))
    }

    pub(crate) fn put_retx(
        &self,
        ip: IpAddr,
        generation: u64,
        path: crate::cc::RetxPath,
        confirmed_against: Option<&Arc<crate::cc::RetxPath>>,
    ) {
        if self.capacity == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let key = (ip, generation);
        if let Some(entry) = inner.retx.get_mut(&key) {
            entry.last_access = tick;
            // An older probe cannot lower a newer concurrent measurement.
            // Any qualified local send estimate supersedes a reverse hint.
            // Never replace a measured send peak with incoming traffic.
            if entry.peak.reverse && !path.reverse {
                entry.peak = Arc::new(path);
            } else if path.reverse == entry.peak.reverse
                && (!path.reverse || Arc::strong_count(&entry.peak) == 1)
                && path.observed >= entry.peak.observed
                && (path.rate > entry.peak.rate
                    || confirmed_against.is_some_and(|old| Arc::ptr_eq(old, &entry.peak)))
            {
                entry.peak = Arc::new(path);
            }
            return;
        }
        if inner.entries.len() + inner.retx.len() >= self.capacity {
            let Some(&old) = inner
                .retx
                .iter()
                .min_by_key(|(_, e)| e.last_access)
                .map(|(k, _)| k)
            else {
                return;
            };
            inner.retx.remove(&old);
        }
        inner.retx.insert(
            key,
            RetxEntry {
                peak: Arc::new(path),
                last_access: tick,
            },
        );
    }

    /// Look up a fresh cached profile for `ip`, updating its LRU recency.
    pub fn get(&self, ip: IpAddr) -> Option<PathProfile> {
        self.get_at(ip, Instant::now())
    }

    pub(crate) fn get_at(&self, ip: IpAddr, now: Instant) -> Option<PathProfile> {
        self.lookup(ip, now, false).map(|(profile, _)| profile)
    }

    pub(crate) fn resume_fec(&self, ip: IpAddr, optimizer: &mut UtilityOptimizer) -> bool {
        let normal = optimizer.startup == Startup::Normal;
        self.lookup(ip, Instant::now(), normal)
            .is_some_and(|(profile, full)| optimizer.seed_trial(&profile, full))
    }

    fn lookup(&self, ip: IpAddr, now: Instant, normal: bool) -> Option<(PathProfile, bool)> {
        if self.capacity == 0 {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        let expired = match inner.entries.get(&ip) {
            Some(e) => now.saturating_duration_since(e.profile.updated_at) > self.ttl,
            None => return None,
        };
        if expired {
            inner.entries.remove(&ip);
            return None;
        }
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let entry = inner.entries.get_mut(&ip)?;
        entry.last_access = tick;
        let full = normal
            && entry.full_trial
            && now.saturating_duration_since(entry.profile.updated_at) <= Duration::from_secs(60);
        if full {
            entry.full_trial = false;
        }
        Some((entry.profile.clone(), full))
    }

    /// Insert or EWMA-merge a peer IP's learned path profile, enforcing the LRU capacity cap.
    pub fn put(&self, ip: IpAddr, profile: PathProfile) {
        self.put_at(ip, profile, Instant::now());
    }

    pub(crate) fn put_at(&self, ip: IpAddr, profile: PathProfile, now: Instant) {
        self.store(ip, profile, now, false);
    }

    pub(crate) fn save_fec(&self, ip: IpAddr, optimizer: &UtilityOptimizer) {
        if let Some(profile) = optimizer.export_path_profile() {
            self.store(ip, profile, Instant::now(), optimizer.stable_rtts >= 3);
        }
    }

    fn store(&self, ip: IpAddr, mut profile: PathProfile, now: Instant, mut full_trial: bool) {
        if self.capacity == 0 {
            return;
        }
        if !profile.d0_us.is_finite()
            || !profile.bw_est_bps.is_finite()
            || profile.d0_us < 200.0
            || profile.bw_est_bps < 16_000.0
        {
            return;
        }
        profile.updated_at = now;

        let mut inner = self.inner.lock().unwrap();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;

        if let Some(existing) = inner.entries.get_mut(&ip) {
            if now.saturating_duration_since(existing.profile.updated_at) <= self.ttl {
                // Smooth EWMA merge (70% latest session, 30% prior fresh record)
                let old = &existing.profile;
                // Never boost a stale EWMA when the latest session lost capacity.
                full_trial &= profile.bw_est_bps >= old.bw_est_bps * 0.90
                    && (profile.d0_us - old.d0_us).abs() <= old.d0_us * 0.15;
                profile.d0_us = (0.30 * old.d0_us + 0.70 * profile.d0_us).min(profile.d0_us * 1.15);
                profile.bw_est_bps = 0.30 * old.bw_est_bps + 0.70 * profile.bw_est_bps;
                profile.p_base = 0.30 * old.p_base + 0.70 * profile.p_base;
                profile.l_burst = (0.30 * old.l_burst + 0.70 * profile.l_burst).clamp(1.0, 8.0);
                profile.probe_aggressiveness =
                    (0.30 * old.probe_aggressiveness + 0.70 * profile.probe_aggressiveness)
                        .clamp(0.45, 2.50);
                profile.w_max_ratio = match (old.w_max_ratio, profile.w_max_ratio) {
                    (Some(a), Some(b)) => Some(0.30 * a + 0.70 * b),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
                profile.overload_slope = if profile.overload_slope > 0.0 {
                    0.30 * old.overload_slope + 0.70 * profile.overload_slope
                } else {
                    old.overload_slope
                };
                profile.samples_rtts = old.samples_rtts.saturating_add(profile.samples_rtts);
            }
            existing.full_trial = full_trial;
            existing.profile = profile;
            existing.last_access = tick;
            return;
        }

        // Enforce strict capacity ceiling: first purge expired entries, then evict LRU.
        if inner.entries.len() >= self.capacity {
            let ttl = self.ttl;
            inner
                .entries
                .retain(|_, e| now.saturating_duration_since(e.profile.updated_at) <= ttl);
        }
        if inner.entries.len() + inner.retx.len() >= self.capacity
            && let Some(&key) = inner.retx.keys().next()
        {
            inner.retx.remove(&key);
        }
        while inner.entries.len() >= self.capacity {
            if let Some((&lru_ip, _)) = inner.entries.iter().min_by_key(|(_, e)| e.last_access) {
                inner.entries.remove(&lru_ip);
            } else {
                break;
            }
        }
        inner.entries.insert(
            ip,
            PathCacheEntry {
                full_trial,
                profile,
                last_access: tick,
            },
        );
    }
}

/// Minimum cwnd floor on ultra-low-latency / local loopback links (`D0 < 2 ms`):
/// large enough for multi-Gbps loopback throughput while staying safely below the 2 MiB UDP SO_RCVBUF.
const LOOPBACK_MIN_CWND_BYTES: f64 = (1536 * 1024) as f64;
/// Hard upper bound on cwnd (32 MiB).
const MAX_CWND_BYTES: f64 = crate::cc::MAX_CWND_BYTES as f64;
/// Pacing floor on ultra-low-latency / loopback links (2 GB/s = 16 Gbps).
const LOOPBACK_PACING_BPS: f64 = 2_000_000_000.0;
/// Ultra-low-latency / loopback threshold (`D0 < 2.0 ms`).
const ULTRA_LOW_RTT_US: f64 = 2_000.0;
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
fn dial_redundancy_cap(dial: i8) -> f64 {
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptPhase {
    ColdStart,
    Steady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpsaState {
    Idle,
    ProbeFirst { remaining_rtts: u8 },
    ProbeSecond { remaining_rtts: u8 },
}

// Bound the faster initial train independently of the historical BDP.
const RESUME_TRAIN_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug)]
struct ResumeTrain {
    full_trial: bool,
    cached_rate: f64,
    sent: u64,
    first_ack: Option<Instant>,
    delivered: u64,
    acknowledgements: u32,
}

/// 2D Joint Utility Optimizer driving ADTP FEC Mode (`cid & 1 == 0`).
#[derive(Clone, Debug)]
pub struct UtilityOptimizer {
    dial: i8,
    mss: usize,
    window_k: u8,

    // Control variables
    x: f64,
    y: f64,

    // Channel & baseline estimators
    d0_us: f64,
    d_avg_us: f64,
    d_p95_us: f64,
    rtt_window: VecDeque<f64>,
    recent_rtts: VecDeque<f64>,
    jitter_spread_ema_us: f64,
    has_min_rtt: bool,
    has_bw_sample: bool,
    g_max_bps: f64,
    bw_est_bps: f64,
    bw_window: [f64; 12],
    bw_window_idx: usize,
    low_bw_rtts: u8,
    p_fast: f64,
    p_slow: f64,
    /// Baseline random/wireless loss rate `p_0` observed below `W_max` (independent of overload).
    p_base: f64,
    /// Estimated normalized maximum inflight `W_max / BDP` before policer/buffer overload cliff.
    w_max_ratio: Option<f64>,
    /// Empirical overload loss slope above `w_max_ratio`: `p(w) = p_base + slope * max(0, w - w_max)`.
    overload_slope: f64,
    l_burst: f64,
    clean_rtts: u32,
    stable_rtts: u8,
    pub(crate) resumed_full_rate: bool,

    // Phase & timescales
    phase: OptPhase,
    rtt_count: u64,
    cold_start_plateau: u8,
    startup: Startup,
    overrides: StartupOverrides,
    initial_train: InitialTrain,
    startup_queued: bool,
    startup_cwnd_bytes: f64,
    /// Self-learned ACK-clocked exponential growth factor during ColdStart (`+1.75` -> `2.75x/RTT`).
    startup_growth_gain: f64,
    sustained_q_rtts: u8,
    last_goodput_bps: f64,
    last_utility: f64,
    last_high_jitter: bool,
    probe_bw_cooldown: u8,
    probing_bw: bool,
    /// Consecutive successful upward bandwidth probes (drives exponential probe gain `2^streak`).
    probe_streak: u8,
    /// Consecutive ceiling-hit probes (drives self-learned exponential cooldown backoff).
    probe_fail_streak: u8,
    /// Self-learned probe aggressiveness multiplier in `[0.45, 2.50]`.
    probe_aggressiveness: f64,
    policer_cooldown: u8,
    policer_bw_cap_bps: Option<f64>,
    policer_cap_rtts: u16,

    // Careful-Resume state (when warm-started from PathProfileCache)
    resuming_from_cache: bool,
    resume_train: Option<ResumeTrain>,
    resume_pacing_limit: Option<f64>,
    resume_cached_d0_us: f64,
    resume_validate_rtts: u8,

    // Windowed base-RTT upward route-shift tracker (2 x 40 RTTs = 80..120 RTTs ~ 10s)
    d0_win_curr_min: f64,
    d0_win_prev_min: f64,
    d0_win_rtts: u16,

    // 1-RTT RACK loss causality memory (`loss_delay = 9/8 * RTT` reports RTT k's overshoot
    // tail-drops during RTT k+1 after `x` has already snapped back to ~1.0x)
    prev_rtt_x: f64,
    prev_rtt_wire_load: f64,
    prev_rtt_was_cold_start: bool,

    // SPSA slow-loop state
    spsa_state: SpsaState,
    spsa_cooldown: u8,
    spsa_iter: u64,
    spsa_base_x: f64,
    spsa_base_y: f64,
    spsa_x_first: f64,
    spsa_x_second: f64,
    spsa_y_first: f64,
    spsa_y_second: f64,
    spsa_delta_x: f64,
    spsa_delta_y: f64,
    spsa_sign_first: f64,
    spsa_u_accum: f64,
    spsa_u_count: u8,
    spsa_u_first: f64,
    spsa_grad_x_ema: f64,
    spsa_grad_y_ema: f64,
    spsa_rng: u64,
}

impl UtilityOptimizer {
    pub fn new(dial: i8, mss: usize, window_k: u8) -> Self {
        let dial = dial.clamp(-100, 100);
        Self {
            dial,
            mss: mss.max(512),
            window_k: window_k.clamp(4, 64),
            x: 1.0,
            y: 0.0, // Always start clean; ramp immediately if loss is observed
            d0_us: 20_000.0,
            d_avg_us: 20_000.0,
            d_p95_us: 20_000.0,
            rtt_window: VecDeque::with_capacity(64),
            recent_rtts: VecDeque::with_capacity(4),
            jitter_spread_ema_us: 0.0,
            has_min_rtt: false,
            has_bw_sample: false,
            g_max_bps: 16.0 * 1024.0 * 1024.0,
            bw_est_bps: 16.0 * 1024.0 * 1024.0,
            bw_window: [0.0; 12],
            bw_window_idx: 0,
            low_bw_rtts: 0,
            p_fast: 0.0,
            p_slow: 0.0,
            p_base: 0.0,
            w_max_ratio: None,
            overload_slope: 0.0,
            l_burst: 1.0,
            clean_rtts: 0,
            stable_rtts: 0,
            resumed_full_rate: false,
            phase: OptPhase::ColdStart,
            rtt_count: 0,
            cold_start_plateau: 0,
            startup: Startup::Normal,
            overrides: StartupOverrides::default(),
            initial_train: InitialTrain::default(),
            startup_queued: false,
            startup_cwnd_bytes: 0.0,
            startup_growth_gain: Startup::Normal.growth_quarters() as f64 / 4.0,
            sustained_q_rtts: 0,
            last_goodput_bps: 0.0,
            last_utility: 0.0,
            last_high_jitter: false,
            probe_bw_cooldown: 3,
            probing_bw: false,
            probe_streak: 0,
            probe_fail_streak: 0,
            probe_aggressiveness: 1.10,
            policer_cooldown: 0,
            policer_bw_cap_bps: None,
            policer_cap_rtts: 0,
            resuming_from_cache: false,
            resume_train: None,
            resume_pacing_limit: None,
            resume_cached_d0_us: 0.0,
            resume_validate_rtts: 0,
            d0_win_curr_min: f64::INFINITY,
            d0_win_prev_min: f64::INFINITY,
            d0_win_rtts: 0,
            prev_rtt_x: 1.0,
            prev_rtt_wire_load: 1.0,
            prev_rtt_was_cold_start: false,
            spsa_state: SpsaState::Idle,
            spsa_cooldown: 6,
            spsa_iter: 0,
            spsa_base_x: 1.0,
            spsa_base_y: 0.0,
            spsa_x_first: 1.0,
            spsa_x_second: 1.0,
            spsa_y_first: 0.0,
            spsa_y_second: 0.0,
            spsa_delta_x: 1.0,
            spsa_delta_y: 1.0,
            spsa_sign_first: 1.0,
            spsa_u_accum: 0.0,
            spsa_u_count: 0,
            spsa_u_first: 0.0,
            spsa_grad_x_ema: 0.0,
            spsa_grad_y_ema: 0.0,
            spsa_rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    #[cfg(test)]
    fn set_startup(&mut self, startup: Startup) {
        self.configure_startup(startup, StartupOverrides::default());
    }

    pub(crate) fn configure_startup(&mut self, startup: Startup, overrides: StartupOverrides) {
        self.overrides = overrides;
        self.startup = startup;
        self.startup_growth_gain = overrides.growth_percent(startup) as f64 / 100.0;
    }

    fn initial_window(&self) -> f64 {
        self.overrides.initial_cwnd(self.startup) as f64
    }

    /// Update the user dial at runtime (`DIAL_UPDATE` or local API).
    pub fn set_dial(&mut self, dial: i8) {
        let clamped = dial.clamp(-100, 100);
        if self.dial != clamped {
            self.dial = clamped;
            // Re-evaluate analytic y immediately (respecting zero-loss suppression)
            let p_eff = self.effective_loss();
            self.y = analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial);
            // Reset SPSA probe so it adapts cleanly to the new dial objective
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 2;
            self.spsa_grad_x_ema = 0.0;
            self.spsa_grad_y_ema = 0.0;
        }
    }

    #[inline]
    pub fn dial(&self) -> i8 {
        self.dial
    }

    #[inline]
    pub fn x(&self) -> f64 {
        self.x
    }

    #[inline]
    pub fn y(&self) -> f64 {
        self.y
    }

    #[inline]
    pub fn d0_us(&self) -> f64 {
        self.d0_us
    }

    #[inline]
    pub fn is_ultra_low_rtt(&self) -> bool {
        (self.rtt_count > 0 || self.has_min_rtt) && self.d0_us < ULTRA_LOW_RTT_US
    }

    #[inline]
    pub fn is_high_jitter(&self) -> bool {
        self.last_high_jitter
    }

    #[inline]
    pub fn probe_aggressiveness(&self) -> f64 {
        self.probe_aggressiveness
    }

    #[inline]
    pub fn rtt_count(&self) -> u64 {
        self.rtt_count
    }

    #[inline]
    pub fn is_resuming_from_cache(&self) -> bool {
        self.resuming_from_cache
    }

    /// Warm-start this optimizer from a cached per-IP `PathProfile` (Careful-Resume style).
    ///
    /// Bare profiles lack recent delivery evidence. A bounded initial
    /// train can reopen ACK-clocked growth before the two-window validation ends.
    pub fn seed_from_profile(&mut self, profile: &PathProfile) -> bool {
        self.seed_trial(profile, false)
    }

    fn seed_trial(&mut self, profile: &PathProfile, full_trial: bool) -> bool {
        if !profile.d0_us.is_finite()
            || !profile.bw_est_bps.is_finite()
            || profile.d0_us < 200.0
            || profile.bw_est_bps < 16_000.0
        {
            return false;
        }
        let d0 = profile.d0_us.max(200.0);
        self.d0_us = d0;
        self.d_avg_us = d0;
        self.d_p95_us = d0;
        self.has_min_rtt = true;
        self.has_bw_sample = true;

        self.resume_train = None;
        self.resumed_full_rate = false;
        self.resume_pacing_limit = None;
        if d0 < ULTRA_LOW_RTT_US {
            self.bw_est_bps = profile.bw_est_bps;
            self.g_max_bps = profile.bw_est_bps;
            self.bw_window = [0.0; 12];
            self.bw_window[0] = profile.bw_est_bps;
            self.bw_window_idx = 1;
            self.resuming_from_cache = false;
            self.resume_validate_rtts = 0;
            return true;
        }

        // Keep the historical estimate separate from the size of the trial.
        let warm = self.overrides.fec_warm_percent.unwrap_or(match self.startup {
            Startup::Conservative => 50,
            Startup::Normal => 85,
            Startup::Aggressive | Startup::Insane => 100,
        });
        // Never lift the shallow-policer guard with a preset override.
        let resume_frac = f64::from(if profile.w_max_ratio.is_some() { warm.min(80) } else { warm }) / 100.0;
        let seeded_bw = (profile.bw_est_bps * resume_frac).max(16_000.0);
        self.bw_est_bps = seeded_bw;
        self.g_max_bps = profile.bw_est_bps;
        self.bw_window = [0.0; 12];
        self.bw_window[0] = seeded_bw;
        self.bw_window_idx = 1;
        self.w_max_ratio = profile.w_max_ratio;
        self.overload_slope = profile.overload_slope.max(0.0);
        self.p_base = profile.p_base.clamp(0.0, 0.45);
        self.l_burst = profile.l_burst.clamp(1.0, 8.0);
        self.probe_aggressiveness = profile.probe_aggressiveness.clamp(0.45, 2.50);

        // Pre-arm FEC if the historical path has persistent random/wireless loss (`p_base >= 0.5%`),
        // while preserving mandatory 0% redundancy on clean links.
        if self.p_base >= 0.005 {
            self.p_slow = self.p_base;
            self.p_fast = self.p_base;
            self.y = analytic_redundancy(self.p_base, self.l_burst, self.window_k, self.dial);
        } else {
            self.y = 0.0;
        }

        let seeded_bdp = seeded_bw * (d0 / 1_000_000.0);
        self.startup_cwnd_bytes = seeded_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
        self.x = 1.0;
        self.phase = OptPhase::ColdStart;
        self.resuming_from_cache = true;
        self.resume_cached_d0_us = d0;
        self.resume_validate_rtts = self.overrides.fec_validation_rounds.unwrap_or(2) as u8;
        self.resume_train = Some(ResumeTrain {
            full_trial: full_trial
                && self.startup == Startup::Normal
                && self.overrides.fec_warm_percent.is_none()
                && profile.w_max_ratio.is_none()
                && profile.samples_rtts >= 6
                && profile.p_base < 0.001
                && profile.l_burst <= 1.25
                && profile.overload_slope == 0.0,
            cached_rate: profile.bw_est_bps,
            sent: 0,
            first_ack: None,
            delivered: 0,
            acknowledgements: 0,
        });
        true
    }

    /// Export a learned `PathProfile` snapshot suitable for `PathProfileCache::put`.
    ///
    /// Returns `None` if the connection has not yet observed enough RTTs or bandwidth samples
    /// (prevents idle/handshake-only connections from polluting the cache).
    pub fn export_path_profile(&self) -> Option<PathProfile> {
        if !self.has_bw_sample
            || !self.has_min_rtt
            || self.rtt_count < 3
            || self.bw_est_bps < 16_000.0
            || !self.d0_us.is_finite()
            || !self.bw_est_bps.is_finite()
        {
            return None;
        }
        Some(PathProfile {
            d0_us: self.d0_us,
            bw_est_bps: self.bw_est_bps,
            w_max_ratio: self.w_max_ratio,
            overload_slope: self.overload_slope,
            p_base: self.p_base,
            l_burst: self.l_burst,
            probe_aggressiveness: self.probe_aggressiveness,
            samples_rtts: self.rtt_count,
            updated_at: Instant::now(),
        })
    }

    #[inline]
    pub fn set_window_k(&mut self, k: u8) {
        self.window_k = k.clamp(4, 64);
    }

    /// Update the baseline minimum RTT (`D0`) directly from per-ACK `min_rtt_us` measurements
    /// (`RttEstimator::min_rtt_us`, which is a 10-second windowed minimum). Adopts both lower
    /// minimums immediately and genuine 10-second upward route-shift expirations without waiting
    /// >1,000 RTTs for the `0.999` EWMA drift.
    pub fn observe_min_rtt(&mut self, min_rtt_us: f64) {
        if !min_rtt_us.is_finite() || min_rtt_us <= 0.0 {
            return;
        }
        let rtt = min_rtt_us.max(200.0);
        if !self.has_min_rtt || rtt < self.d0_us || rtt > self.d0_us * 1.05 + 1_000.0 {
            self.d0_us = rtt;
            self.has_min_rtt = true;
            self.d0_win_curr_min = rtt;
            self.d0_win_prev_min = rtt;
            self.d0_win_rtts = 0;
        }
    }

    #[inline]
    pub fn on_spurious_losses(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        // Confirmed late physical arrivals prove prior "loss" was pure reordering:
        // decay `p_fast`/`p_slow`/`p_base` immediately so pure-reorder links don't hold stale FEC.
        let steps = count.min(6) as i32;
        self.p_fast *= 0.60_f64.powi(steps);
        self.p_slow *= 0.72_f64.powi(steps);
        self.p_base *= 0.70_f64.powi(steps);
        if self.p_fast < 0.001 && self.p_slow < 0.002 {
            self.p_fast = 0.0;
            self.p_slow = 0.0;
            self.p_base = 0.0;
            self.l_burst = 1.0;
            self.y = 0.0;
        }
    }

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

    #[inline]
    pub fn effective_loss(&self) -> f64 {
        if self.clean_rtts >= 2 && self.p_fast < 0.0005 && self.p_slow < 0.001 {
            0.0
        } else if self.w_max_ratio.is_some() && self.p_base < 0.015 {
            // Confirmed shallow policer / overload cliff with clean baseline: do not feed
            // overload tail-drops into baseline FEC redundancy.
            self.p_base
        } else {
            self.p_fast.max(self.p_slow)
        }
    }

    pub(crate) fn on_resume_sent(&mut self, bytes: u64) {
        if let Some(train) = &mut self.resume_train {
            train.sent = train.sent.saturating_add(bytes);
        }
    }

    // Use physical ACK spacing to bound startup. It may cut a stale ceiling,
    // but never raises the bandwidth filter or credits decoder recovery.
    pub(crate) fn on_startup_ack(&mut self, bytes: u64, loss: bool, rtt_us: u64, now: Instant) {
        if self.phase != OptPhase::ColdStart {
            return;
        }
        // Apply the same sub-RTT pressure signal as BBR3. A full window can
        // arrive too late to prevent the next burst from overflowing a FIFO.
        self.startup_queued = rtt_us as f64 - self.d0_us > (self.d0_us / 16.0).clamp(4_000.0, 10_000.0);
        let Some(train) = &mut self.resume_train else {
            if self.resume_cached_d0_us == 0.0 && !loss {
                self.initial_train.observe(bytes, now, self.d0_us as u64, self.overrides.initial_cwnd(self.startup));
            }
            return;
        };
        let base = self.resume_cached_d0_us;
        let drift = rtt_us as f64 - base;
        if loss || drift.abs() > (base * 0.25).max(4_000.0) {
            self.resume_train = None;
            return;
        }
        if bytes == 0 || train.sent == 0 {
            return;
        }
        let Some(first) = train.first_ack else {
            train.first_ack = Some(now);
            return;
        };
        train.delivered = train.delivered.saturating_add(bytes);
        train.acknowledgements += 1;
        let elapsed = now.saturating_duration_since(first).as_secs_f64();
        if elapsed > base / 1e6 || train.delivered > RESUME_TRAIN_BYTES {
            self.resume_train = None;
            return;
        }
        // Require multiple intervals. A single cumulative ACK or a compressed
        // burst cannot establish a higher delivery rate.
        if elapsed < 0.001 || train.acknowledgements < 2 {
            return;
        }
        let delivered = train.delivered as f64 / elapsed;
        // Allow the same bounded queue delay as BBR3 while the train drains.
        let queue_budget = (base / 8.0).clamp(4_000.0, 15_000.0);
        let reopen = self.overrides.fec_reopen_percent.unwrap_or(match self.startup {
            Startup::Conservative => 150,
            Startup::Normal => 115,
            Startup::Aggressive => 108,
            Startup::Insane => 100,
        });
        let normal = self.startup == Startup::Normal;
        let cut = self.overrides.fec_slow_percent.unwrap_or(if normal { 70 } else { 50 });
        let delay = self.overrides.fec_slow_delay_us.unwrap_or(if normal { 2_500 } else { 4_000 });
        if train.delivered >= 12 * 1024 && delivered < train.cached_rate * (f64::from(cut) / 100.0)
            && drift > f64::from(delay)
         {
            // Slow delivery and increasing queue delay justify an early cut.
            self.clamp_bw_window(delivered);
            self.g_max_bps = self.bw_est_bps;
            self.startup_cwnd_bytes = (self.bw_est_bps * base / 1e6).max(self.initial_window());
        } else if train.delivered < 40 * 1024 {
            return;
        } else if delivered > train.cached_rate * (f64::from(reopen) / 100.0) && drift <= queue_budget {
            self.resume_pacing_limit = Some(delivered.min(self.overrides.initial_pacing(self.startup) as f64));
            self.resuming_from_cache = false;
            self.resume_validate_rtts = 0;
        } else if train.full_trial && delivered >= train.cached_rate * 0.95 && drift <= queue_budget {
            // A fresh clean session and a matching physical ACK train allow
            // restoring the measured peak one RTT earlier. Never seed from
            // the train itself: ACK compression can overstate capacity.
            let peak = train.cached_rate;
            self.push_bw_sample(peak);
            self.startup_cwnd_bytes = (peak * base / 1e6).clamp(self.initial_window(), MAX_CWND_BYTES);
            self.resumed_full_rate = true;
        }
        self.resume_train = None;
    }

    /// ACK-clocked exponential startup growth (HyStart++ style) for the live engine.
    ///
    /// Called on every ACK with newly acknowledged bytes (`physical + fec_recovered`) so
    /// cold-start `cwnd` doubles per RTT without waiting for slow window closures.
    /// Offline discrete-RTT simulators that never call this method remain purely `x * BDP` driven.
    pub fn on_ack_progress(&mut self, acked_bytes: u64) {
        if self.phase == OptPhase::ColdStart && acked_bytes > 0 {
            if self.startup_queued && self.has_bw_sample && !self.resuming_from_cache {
                return;
            }
            let base = self.startup_cwnd_bytes.max(self.initial_window());
            // During Careful-Resume validation, hold cwnd near seeded BDP
            // so we never blast an unvalidated narrower path before RTT/loss check completes.
            if self.resuming_from_cache && self.has_bw_sample {
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                let cap_pct = self.overrides.fec_validation_cap_percent.unwrap_or(115);
                let gain_pct = self.overrides.fec_validation_growth_percent.unwrap_or(25);
                let cap = (bdp_bytes * (f64::from(cap_pct) / 100.0)).clamp(self.initial_window(), MAX_CWND_BYTES);
                self.startup_cwnd_bytes = (base + acked_bytes as f64 * (f64::from(gain_pct) / 100.0)).min(cap);
                return;
            }
            // Bound growth on lossy paths even when a fast preset was selected.
            let loss_active = self.p_fast >= 0.02 || self.p_base >= 0.02;
            let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
            let gain = if loss_active {
                self.startup_growth_gain.min(1.00 + 0.15 * dial_pos)
            } else {
                self.startup_growth_gain
            };
            let growth = (acked_bytes as f64) * gain;
            let cap = if self.has_bw_sample {
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                (bdp_bytes * (1.0 + self.startup_growth_gain + 0.25 * dial_pos))
                    .clamp(self.initial_window() * 4.0, MAX_CWND_BYTES)
            } else {
                MAX_CWND_BYTES
            };
            self.startup_cwnd_bytes = (base + growth).min(cap);
        }
    }

    /// Immediate sub-RTT loss/rank-deficit reaction for FEC redundancy `y` without corrupting
    /// the per-RTT bandwidth/delivery-rate window or advancing `rtt_count`.
    pub fn on_loss_onset(
        &mut self,
        instant_loss: f64,
        burst_len: f64,
        rank_deficit: u16,
    ) -> OptimizerDecision {
        if !instant_loss.is_finite() || (instant_loss <= 0.0 && rank_deficit == 0) {
            return self.decision();
        }
        self.stable_rtts = 0;
        if self.dial >= 100 {
            self.y = 0.0;
            return self.decision();
        }
        let recent_overpush = self.x > 1.15
            || self.prev_rtt_x > 1.15
            || self.probing_bw
            || self.prev_rtt_was_cold_start;
        // On a confirmed shallow policer with clean baseline, sub-RTT tail-drops are overload
        // drops when operating near/above W_max, not wireless random loss: do not inflate FEC.
        if self.p_base < 0.015
            && (self.policer_cooldown > 0
                || self
                    .w_max_ratio
                    .is_some_and(|w_max| (self.x * (1.0 + self.y)).max(self.prev_rtt_wire_load) > w_max * 0.96))
        {
            return self.decision();
        }
        // When a clean-baseline connection (`p_base < 0.015`) experiences sub-RTT loss right
        // during or 1 RTT after an exponential ColdStart / ProbeBW push (RACK 9/8*RTT reporting
        // lag), wait for the RTT window close (`on_observation`) to classify policer cliff vs
        // persistent wireless loss before turning on self-amplifying mid-RTT FEC!
        if (self.clean_rtts >= 2 || (self.phase == OptPhase::ColdStart && self.rtt_count <= 4))
            && self.p_base < 0.015
            && self.bw_est_bps >= 1_200_000.0
            && recent_overpush
        {
            return self.decision();
        }
        let raw_sample = instant_loss.clamp(0.002, 0.50);
        let loss_sample = if recent_overpush && self.bw_est_bps >= 1_200_000.0 {
            raw_sample.min((self.p_base * 1.35).max(0.04))
        } else {
            raw_sample
        };
        self.p_fast = (0.50 * self.p_fast + 0.50 * loss_sample).max(loss_sample * 0.90);
        self.p_slow = (0.85 * self.p_slow + 0.15 * loss_sample).max(self.p_slow);
        // Only attribute sub-RTT loss to baseline wireless `p_base` in Steady state below BDP
        // when neither the current nor previous RTT was an active probe/ColdStart push.
        let wire_load = self.x * (1.0 + self.y);
        if self.phase == OptPhase::Steady && wire_load <= 1.05 && !recent_overpush {
            self.p_base = (0.80 * self.p_base + 0.20 * loss_sample).max(self.p_base);
        }
        let b = burst_len.clamp(1.0, 8.0);
        self.l_burst = 0.70 * self.l_burst + 0.30 * b;

        let y_analytic = analytic_redundancy(
            self.effective_loss(),
            self.l_burst,
            self.window_k,
            self.dial,
        );
        let max_y = if self.policer_cooldown > 0 {
            dial_redundancy_cap(self.dial).min(0.12)
        } else {
            dial_redundancy_cap(self.dial)
        };
        if self.y < 1e-6 {
            self.y = y_analytic.clamp(0.0, max_y);
        } else if rank_deficit > 0 || y_analytic > self.y + 0.02 {
            self.y = (0.25 * self.y + 0.75 * y_analytic).clamp(0.0, max_y);
        }
        // If loss & FEC ramp up mid-RTT during bold exponential ColdStart, trim `x` gently
        // so `x * (1 + y)` stays bounded without freezing ColdStart growth at 1.0x on 2-8%
        // random WAN loss.
        if self.phase == OptPhase::ColdStart && self.y > 0.05 {
            let wire_budget = if instant_loss > 0.12 { 1.70 } else { 2.10 };
            let x_loss_cap = (wire_budget / (1.0 + self.y)).clamp(1.25, 1.85);
            self.x = self.x.min(x_loss_cap);
        }
        self.decision()
    }

    /// Current control decision (cwnd, pacing rate, x, y).
    pub fn decision(&self) -> OptimizerDecision {
        let min_cwnd = (self.mss * 4) as f64;

        let (cwnd_bytes, pacing_rate_bps) = if self.is_ultra_low_rtt() {
            // Ultra-low-latency / local loopback (D0 < 2 ms):
            // Sub-millisecond BDP is tiny; release cwnd & pacing floors so OS scheduling
            // jitter never chokes high-speed local proxy transfers.
            let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
            let cwnd = (self.x * bdp_bytes)
                .max(self.startup_cwnd_bytes)
                .max(LOOPBACK_MIN_CWND_BYTES)
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            let pacing = (self.x * self.bw_est_bps * 2.0)
                .clamp(LOOPBACK_PACING_BPS, 10_000_000_000.0);
            (cwnd, pacing)
        } else if !self.has_bw_sample {
            // Use the same initial flight and pacer as retransmit BBR3.
            let cwnd = self
                .startup_cwnd_bytes
                .max(self.initial_window())
                .clamp(min_cwnd, MAX_CWND_BYTES) as usize;
            (cwnd, self.overrides.initial_pacing(self.startup) as f64)
        } else {
            let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
            if self.phase == OptPhase::ColdStart {
                let cwnd_f = (self.x * bdp_bytes)
                    .max(self.startup_cwnd_bytes)
                    .clamp(min_cwnd, MAX_CWND_BYTES);
                let rtt_s = (self.d0_us / 1_000_000.0).max(0.002);
                let cwnd_rate = cwnd_f / rtt_s;
                let loss_active = self.p_fast >= 0.02 || self.p_base >= 0.02;
                let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
                let cwnd_pace_mult = if self.resuming_from_cache {
                    1.0
                } else if loss_active {
                    1.05 + 0.25 * dial_pos
                } else {
                    1.25 + 0.15 * dial_pos
                };
                // Never pace faster than `cwnd_rate * cwnd_pace_mult` during early ColdStart
                // (before `cwnd` has grown to BDP); otherwise a 24 KiB cwnd gets blasted out
                // at 2.77x rate in 2 ms and overflows shallow 32-64 KiB token-bucket policers!
                let pacing = (self.x * self.bw_est_bps * 1.035)
                    .max(cwnd_rate * cwnd_pace_mult)
                    .clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(t) = &self.resume_train {
                    let pace = if t.sent < RESUME_TRAIN_BYTES {
                        pacing.max(self.overrides.initial_pacing(self.startup) as f64)
                    } else {
                        pacing
                    };
                    (cwnd_f.min(self.overrides.warm_cap(self.startup) as f64) as usize, pace)
                } else if let Some(limit) = self.resume_pacing_limit {
                    // Bound exponential growth by the train until full windows take over.
                    let rate = limit.max(self.bw_est_bps) * 1.05;
                    let flight = (rate * rtt_s * 1.15).max(min_cwnd);
                    (cwnd_f.min(flight) as usize, pacing.min(rate))
                } else {
                    (cwnd_f as usize, pacing)
                }
            } else {
                // Pacer enforces the exact L2-compensated wire rate `x * bw_est_bps`; give `cwnd`
                // a BBRv3-style 2.25x BDP cushion (2.5x on high-jitter Wi-Fi/cellular links).
                let base_cwnd_gain = if self.last_high_jitter { 2.50 } else { 2.25 };
                let cwnd_gain = if self.probing_bw && self.x > 1.25 {
                    (2.60 / self.x).clamp(1.25, base_cwnd_gain)
                } else {
                    base_cwnd_gain
                };
                let mut cwnd_f = (self.x * bdp_bytes * cwnd_gain).clamp(min_cwnd, MAX_CWND_BYTES);
                // Account for ~3.5% L2 framing charged to `EdtPacer` (identical to `Bbr3`) so
                // `x == 1.0` cruises at 100% of bottleneck capacity on clean links across all dials >= 0.
                let mut pacing = (self.x * self.bw_est_bps * 1.035)
                    .clamp((self.mss * 10) as f64, 10_000_000_000.0);
                if let Some(cap) = self.policer_bw_cap_bps
                    && self.policer_cap_rtts > 0
                {
                    let cap_pacing = (cap * 1.035).max((self.mss * 10) as f64);
                    let cap_cwnd = (cap * (self.d0_us / 1_000_000.0) * 1.95).max(min_cwnd);
                    pacing = pacing.min(cap_pacing);
                    cwnd_f = cwnd_f.min(cap_cwnd);
                }
                (cwnd_f as usize, pacing)
            }
        };

        // A cold flight can overshoot a shallow queue well before the first
        // full RTT closes. As in BBR3, leave room to beat a low initial sample.
        let mut pacing_rate_bps = pacing_rate_bps;
        if self.phase == OptPhase::ColdStart && !self.is_ultra_low_rtt()
            && let Some(limit) = self.initial_train.limit
        {
            let ceiling = match self.overrides.probe_percent(self.startup) {
                0 => pacing_rate_bps,
                percent => limit as f64 * (percent as f64 / 100.0),
            };
            let measured = if self.has_bw_sample { self.bw_est_bps } else { 0.0 };
            let floor = self.initial_window() * 1e6 / self.d0_us.max(2_000.0);
            pacing_rate_bps = pacing_rate_bps.min(ceiling.max(measured * 1.05).max(floor));
        }

        if self.phase == OptPhase::ColdStart && self.startup_queued && self.has_bw_sample
            && !self.resuming_from_cache && !self.is_ultra_low_rtt()
        {
            pacing_rate_bps = pacing_rate_bps.min(self.bw_est_bps * 1.035);
        }

        OptimizerDecision {
            x: self.x,
            y: self.y,
            cwnd_bytes,
            pacing_rate_bps,
            d0_us: self.d0_us,
            p_hat: self.effective_loss(),
            l_burst: self.l_burst,
            utility: self.last_utility,
        }
    }

    #[inline]
    fn push_bw_sample(&mut self, bw: f64) {
        if bw <= 0.0 {
            return;
        }
        self.bw_window[self.bw_window_idx] = bw;
        self.bw_window_idx = (self.bw_window_idx + 1) % self.bw_window.len();
        let max_win = self
            .bw_window
            .iter()
            .copied()
            .fold(0.0_f64, f64::max)
            .max(bw);
        self.bw_est_bps = max_win;
    }

    #[inline]
    fn clamp_bw_window(&mut self, ceiling: f64) {
        self.bw_est_bps = self.bw_est_bps.min(ceiling);
        for slot in &mut self.bw_window {
            if *slot > ceiling {
                *slot = ceiling;
            }
        }
    }

    fn next_rademacher(&mut self) -> f64 {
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

    fn record_rtt_sample(&mut self, rtt_us: f64) {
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
    fn recent_median_rtt_us(&self) -> f64 {
        match self.recent_rtts.len() {
            0 => self.d0_us,
            1 => self.recent_rtts[0],
            2 => self.recent_rtts[0].min(self.recent_rtts[1]),
            _ => {
                let mut v = [self.recent_rtts[0], self.recent_rtts[1], self.recent_rtts[2]];
                v.sort_by(|a, b| a.total_cmp(b));
                v[1]
            }
        }
    }

    /// Returns `(avg, p50, p95)` over the sliding RTT window using a zero-alloc stack buffer.
    fn window_delay_stats(&self) -> (f64, f64, f64) {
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

    /// Feed a new RTT / `FEC_ACK` observation and run the 3-timescale update.
    pub fn on_observation(&mut self, obs: UtilityObservation) -> OptimizerDecision {
        self.record_rtt_sample(obs.rtt_us);
        self.rtt_count = self.rtt_count.saturating_add(1);

        // Update delay observables (prefer receiver-measured d_avg/d_p95 when non-zero)
        let (win_avg, win_p50, win_p95) = self.window_delay_stats();
        let cur_avg = if obs.d_avg_us > 100.0 {
            obs.d_avg_us
        } else {
            win_avg
        };
        let cur_p95 = if obs.d_p95_us > 100.0 {
            obs.d_p95_us.max(cur_avg)
        } else {
            win_p95.max(cur_avg)
        };
        self.d_avg_us = 0.7 * self.d_avg_us + 0.3 * cur_avg;
        self.d_p95_us = 0.65 * self.d_p95_us + 0.35 * cur_p95;

        // Track wireless/Wi-Fi jitter spread `(D95 - D50)` for adaptive deadband elevation
        let spread_sample = (win_p95 - win_p50)
            .max(cur_p95 - cur_avg)
            .max(0.0);
        if self.rtt_count <= 2 {
            self.jitter_spread_ema_us = spread_sample;
        } else {
            self.jitter_spread_ema_us = 0.80 * self.jitter_spread_ema_us + 0.20 * spread_sample;
        }

        let is_ultra_low_rtt = self.is_ultra_low_rtt();
        let base_deadband_us = delay_deadband_us(self.d0_us);

        // Detect high-jitter wireless/Wi-Fi link: large `(D95 - D50)` spread without monotonic
        // standing-RTT shift (distinguishes zero-mean Wi-Fi jitter / isolated spikes from a
        // 2-RTT step increase in standing bufferbloat).
        let standing_rtt_us = self.recent_median_rtt_us();
        let recent_shift_us = (standing_rtt_us - self.d0_us).max(win_p50 - self.d0_us);
        let jitter_thresh = (5_000.0_f64).max(0.15 * self.d0_us);
        let is_high_jitter = !is_ultra_low_rtt
            && self.jitter_spread_ema_us > jitter_thresh
            && recent_shift_us < self.jitter_spread_ema_us * 1.2;
        self.last_high_jitter = is_high_jitter;
        let adaptive_deadband_us = if is_high_jitter {
            let cap = (120_000.0_f64).max(2.0 * self.d0_us);
            base_deadband_us.max((self.jitter_spread_ema_us * 0.85).min(cap))
        } else {
            base_deadband_us
        };

        // Outlier-resistant standing queuing delay: use 3-point recent median (`med3`) and
        // sliding-window `p50` instead of raw single-sample `obs.rtt_us` so an isolated 400ms
        // Wi-Fi/cellular spike never triggers false congestion backoff or bandwidth collapse.
        let standing_q_us = (standing_rtt_us - self.d0_us - adaptive_deadband_us).max(0.0);
        let p50_q_us = (win_p50 - self.d0_us - adaptive_deadband_us).max(0.0);
        let eff_q_us = standing_q_us.max(p50_q_us);
        // Sub-queue tolerance (4 ms or 8% of D0): absorbs userspace pacing / delayed-ACK jitter
        // so clean, unqueued links still run ProbeBW and never decay bw_est_bps while self-limited.
        let unqueued = eff_q_us < (4_000.0_f64).max(0.08 * self.d0_us);

        // Update bottleneck capacity (`bw_est_bps`) & `G_max` estimators using a BBRv3-grade
        // 12-RTT sliding max-filter + non-congestive random loss compensation (<= 11%).
        let prev_bw = self.bw_est_bps;
        let total_pkts_pre = obs.phys_received + obs.phys_lost;
        let loss_pre = if total_pkts_pre > 0 {
            obs.phys_lost as f64 / total_pkts_pre as f64
        } else {
            0.0
        };
        let raw_rate_sample = obs.delivery_rate_bps.max(obs.goodput_bps);
        // Compensate non-congestive random WAN loss (full compensation <= 10%, smooth linear
        // taper across 10%..18%) when queueing delay is low so random drops do not underestimate
        // bottleneck capacity or suffer an abrupt discontinuity cliff at 12%.
        let rate_sample = if unqueued && loss_pre > 0.0 && loss_pre < 0.18 {
            let comp = if loss_pre <= 0.10 {
                loss_pre
            } else {
                0.10 * ((0.18 - loss_pre) / 0.08)
            };
            raw_rate_sample / (1.0 - comp)
        } else {
            raw_rate_sample
        };
        // Require sustained physical delivery near the measured peak. Short
        // application-limited or ACK-compressed samples cannot qualify alone.
        // A fixed-rate link may carry a small standing queue from pacing.
        // Bound both the recent median and the current RTT against the base.
        let queue_limit = (self.d0_us * 0.25).clamp(2_000.0, 10_000.0);
        if !is_high_jitter
            && !self.resuming_from_cache
            && self.policer_cooldown == 0
            && obs.phys_lost == 0
            && obs.rank_deficit == 0
            && obs.phys_received >= 16
            && obs.goodput_bps >= prev_bw * 0.80
            && raw_rate_sample <= prev_bw * 1.15
            && recent_shift_us <= queue_limit
            && obs.rtt_us <= self.d0_us + queue_limit * 1.5
        {
            self.stable_rtts = self.stable_rtts.saturating_add(1);
        } else {
            self.stable_rtts = 0;
        }
        let rate_growing = !self.has_bw_sample || rate_sample > prev_bw * 1.05;
        if rate_sample > 1000.0 {
            if !self.has_bw_sample {
                self.bw_window = [0.0; 12];
                self.push_bw_sample(rate_sample);
                self.g_max_bps = rate_sample;
                self.has_bw_sample = true;
                self.low_bw_rtts = 0;
            } else {
                if rate_sample >= self.bw_est_bps {
                    self.low_bw_rtts = 0;
                    self.push_bw_sample(rate_sample);
                } else if !is_ultra_low_rtt
                    && !self.probing_bw
                    && (self.x >= 0.90 || !unqueued)
                {
                    // Rapid downward adaptation on sustained bottleneck collapse (e.g. 50M -> 10M
                    // handover where delivered rate stays far below estimated BW for >= 3 RTTs).
                    // Single/double-RTT Wi-Fi stalls do NOT collapse bw_est_bps.
                    if raw_rate_sample < self.bw_est_bps * 0.65
                        && (loss_pre > 0.08 || eff_q_us > 5_000.0)
                    {
                        self.low_bw_rtts = self.low_bw_rtts.saturating_add(1);
                        if self.low_bw_rtts >= 3 {
                            let bw_floor = (self.g_max_bps * 0.18).max(128.0 * 1024.0);
                            let lowered =
                                (0.70 * self.bw_est_bps + 0.30 * raw_rate_sample).max(bw_floor);
                            self.clamp_bw_window(lowered);
                        }
                    } else {
                        self.low_bw_rtts = 0;
                        if self.x >= 0.98 || !unqueued {
                            // Push into 12-RTT sliding max-filter (no per-RTT 0.96x erosion!)
                            self.push_bw_sample(rate_sample);
                        }
                    }
                } else {
                    self.low_bw_rtts = 0;
                }
                if rate_sample > self.g_max_bps {
                    self.g_max_bps = rate_sample;
                } else if !is_ultra_low_rtt && (self.x >= 1.02 || !unqueued) {
                    self.g_max_bps = self.g_max_bps * 0.997 + rate_sample * 0.003;
                }
            }
        }

        // Update physical loss (RFC 9265) & Gilbert-Elliott burst length
        let total_pkts = obs.phys_received + obs.phys_lost;
        let instant_loss = if total_pkts > 0 {
            obs.phys_lost as f64 / total_pkts as f64
        } else {
            0.0
        };
        let cur_x = self.x;
        let wire_load = cur_x * (1.0 + self.y);
        let prev_overpushed = self.prev_rtt_x > 1.12;
        let eff_wire_load = if prev_overpushed {
            wire_load.max(self.prev_rtt_wire_load)
        } else {
            wire_load
        };
        let was_cold_start_prev = self.prev_rtt_was_cold_start;
        self.prev_rtt_x = cur_x;
        self.prev_rtt_wire_load = wire_load;
        self.prev_rtt_was_cold_start = self.phase == OptPhase::ColdStart;

        // Check if this RTT hit a shallow policer / overload cliff BEFORE polluting `p_base`:
        // clean baseline (`p_base < 0.03`) + unqueued (`eff_q < 8ms`) + sudden loss when
        // pushing above BDP or 1 RTT after ColdStart/ProbeBW burst overshoot (RACK 9/8*RTT lag).
        let bw_collapsed = rate_sample > 1000.0 && rate_sample < prev_bw * 0.65;
        let clean_history = self.clean_rtts >= 2 && self.p_base < 0.010;
        let policer_cliff = !is_ultra_low_rtt
            && self.has_bw_sample
            && self.rtt_count >= 3
            && prev_bw >= 1_200_000.0
            && eff_q_us < 8_000.0
            && ((clean_history
                && (((!rate_growing || prev_overpushed) && eff_wire_load > 1.10 && instant_loss > 0.06)
                    || ((self.phase == OptPhase::ColdStart || was_cold_start_prev)
                        && eff_wire_load > 1.30
                        && instant_loss > 0.045)))
                || (self.phase == OptPhase::Steady
                    && self.p_base < 0.012
                    && (((!rate_growing || prev_overpushed) && eff_wire_load > 1.10 && instant_loss > 0.06)
                        || (bw_collapsed && instant_loss > 0.10)
                        || (self.w_max_ratio.is_some()
                            && eff_wire_load > 1.02
                            && instant_loss > 0.04))));

        let cold_start_ceiling_hit = !is_ultra_low_rtt
            && (self.phase == OptPhase::ColdStart || was_cold_start_prev)
            && self.rtt_count >= 3
            && total_pkts >= 48
            && prev_bw >= 1_200_000.0
            && eff_wire_load > 1.25
            && instant_loss > (self.p_base * 2.5 + 0.08).max(0.12);

        if obs.phys_lost == 0 && obs.rank_deficit == 0 {
            self.clean_rtts = self.clean_rtts.saturating_add(1);
            self.p_fast *= 0.40;
            self.p_slow *= if self.clean_rtts >= 2 { 0.62 } else { 0.78 };
            self.p_base *= if self.clean_rtts >= 2 { 0.55 } else { 0.75 };
            if self.clean_rtts >= 2 && self.p_fast < 0.0005 && self.p_slow < 0.001 {
                self.p_fast = 0.0;
                self.p_slow = 0.0;
                self.p_base = 0.0;
                self.l_burst = 1.0;
            }
        } else {
            self.clean_rtts = 0;
            // Skip updating wireless loss estimators during the first 2 RTTs of RACK drain
            // immediately following a shallow-policer cliff (`policer_cooldown >= 5`).
            if !policer_cliff && self.policer_cooldown < 5 {
                // Filter out self-inflicted rate-overshoot drops when pushing > 1.12x into a
                // fixed-rate unqueued pipe (`!rate_growing`, 1-RTT RACK lag `prev_overpushed`, or
                // ColdStart ceiling hit) so ColdStart/ProbeBW overshoot never inflates random/wireless
                // loss estimators above true link loss.
                let loss_for_fec = if cold_start_ceiling_hit {
                    self.p_base.max(0.01)
                } else if !is_ultra_low_rtt
                    && eff_q_us < 8_000.0
                    && (!rate_growing || prev_overpushed)
                    && eff_wire_load > 1.12
                    && prev_bw >= 1_200_000.0
                {
                    let overshoot = ((eff_wire_load - 1.05) / eff_wire_load).max(0.0);
                    (instant_loss - overshoot).max(self.p_base)
                } else {
                    instant_loss
                };
                if loss_for_fec > self.p_fast * 2.0 + 0.02 {
                    // Genuine sudden loss onset / burst spike: fast jump
                    self.p_fast =
                        (0.45 * self.p_fast + 0.55 * loss_for_fec).max(loss_for_fec * 0.85);
                } else {
                    // Unbiased EWMA tracking true steady-state link loss (e.g. 3.0% -> 3.0%)
                    self.p_fast = 0.65 * self.p_fast + 0.35 * loss_for_fec;
                }
                self.p_slow = 0.85 * self.p_slow + 0.15 * loss_for_fec;
                if (eff_wire_load <= 1.08
                    || (self.phase == OptPhase::ColdStart
                        && !cold_start_ceiling_hit
                        && prev_bw < 1_500_000.0))
                    && self.policer_cooldown <= 4
                {
                    self.p_base = 0.65 * self.p_base + 0.35 * loss_for_fec;
                    if self.p_base >= 0.020 && self.w_max_ratio.is_some() {
                        self.w_max_ratio = None;
                        self.overload_slope = 0.0;
                        self.policer_bw_cap_bps = None;
                        self.policer_cap_rtts = 0;
                        self.policer_cooldown = 0;
                    }
                } else if self.policer_cooldown == 0 {
                    self.p_base = 0.88 * self.p_base + 0.12 * loss_for_fec;
                }
                let b = obs.burst_len.clamp(1.0, 8.0);
                self.l_burst = 0.75 * self.l_burst + 0.25 * b;
            }
        }

        // Evaluate utility using LOSS-SIMULATED delivery delay `(d_avg_sim, d_p95_sim)` rather
        // than raw link-layer RTT P95, so uncontrollable Wi-Fi jitter never distorts `U(x, y)`.
        let p_cur_fail = fec_block_fail_prob(self.effective_loss(), self.l_burst, self.window_k, self.y);
        let q_model_now_us = if is_high_jitter && self.dial >= 0 {
            self.d0_us * (wire_load - 1.0).max(0.0)
        } else {
            eff_q_us
        };
        let (d_avg_sim, d_p95_sim) = simulate_delivery_delay_us(self.d0_us, q_model_now_us, p_cur_fail);
        let u_now = evaluate_utility(
            obs.goodput_bps,
            self.g_max_bps.max(obs.goodput_bps),
            self.d0_us,
            d_avg_sim,
            d_p95_sim,
            self.dial,
        );
        self.last_utility = u_now;

        // Careful-Resume validation guard: verify cached path matches live RTT & loss on the
        // first 1–2 RTTs. If the route changed or link is congested, retreat safely immediately;
        // otherwise transition cleanly into Steady at full utilization without cold-start delay.
        if self.resuming_from_cache {
            let cached_d0 = self.resume_cached_d0_us.max(200.0);
            let rtt_diverged = obs.rtt_us > cached_d0 * 2.0 + 15_000.0
                || obs.rtt_us < cached_d0 * 0.45;
            let severe_loss = instant_loss > (self.p_base * 2.5).max(0.08);
            if rtt_diverged || severe_loss {
                // Safe Retreat: discard stale path assumptions and adapt from live measurements.
                self.resuming_from_cache = false;
                self.resume_validate_rtts = 0;
                self.resume_train = None;
                self.w_max_ratio = None;
                self.overload_slope = 0.0;
                self.policer_bw_cap_bps = None;
                self.policer_cap_rtts = 0;
                let safe_bw = if rate_sample > 16_000.0 {
                    rate_sample.min(self.bw_est_bps * 0.70)
                } else {
                    (self.bw_est_bps * 0.50).max(64_000.0)
                };
                self.bw_window = [0.0; 12];
                self.push_bw_sample(safe_bw);
                self.g_max_bps = safe_bw;
                self.x = 0.92;
                let safe_bdp = safe_bw * (self.d0_us / 1_000_000.0);
                self.startup_cwnd_bytes = safe_bdp.clamp(self.initial_window(), MAX_CWND_BYTES);
                self.phase = OptPhase::Steady;
                self.probe_bw_cooldown = 4;
                return self.decision();
            }
            if self.resume_validate_rtts > 1 {
                self.resume_validate_rtts -= 1;
                // Keep cruising at 1.0x seeded BW while validating; update bw_est & bw_window if live exceeds it.
                if rate_sample > self.bw_est_bps {
                    let updated_bw = 0.30 * self.bw_est_bps + 0.70 * rate_sample;
                    self.push_bw_sample(updated_bw);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                }
                return self.decision();
            } else {
                // Validation passed: promote cleanly to Steady near full cached capacity!
                self.resuming_from_cache = false;
                self.resume_validate_rtts = 0;
                self.resume_train = None;
                self.phase = OptPhase::Steady;
                if rate_sample > self.bw_est_bps {
                    let updated_bw = 0.25 * self.bw_est_bps + 0.75 * rate_sample;
                    self.push_bw_sample(updated_bw);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                } else if self.g_max_bps > self.bw_est_bps && unqueued {
                    // Restore from a discounted resume fraction toward full cached BtlBw
                    let updated_bw = 0.50 * self.bw_est_bps + 0.50 * self.g_max_bps;
                    self.push_bw_sample(updated_bw);
                }
                self.x = if self.w_max_ratio.is_some() { 0.98 } else { 1.05 };
                self.probe_bw_cooldown = 2;
                return self.decision();
            }
        }

        if policer_cliff {
            self.phase = OptPhase::Steady;
            if rate_sample > 1000.0 {
                let cap = (rate_sample * 0.99).max(prev_bw * 0.94);
                self.clamp_bw_window(cap);
                self.policer_bw_cap_bps = Some(cap);
                self.policer_cap_rtts = 16;
            }
            // Identify W_max right below the overload cliff & record steep overload loss slope.
            let learned_wmax = (wire_load * 0.94).clamp(0.98, 1.25);
            self.w_max_ratio = Some(self.w_max_ratio.map_or(learned_wmax, |cur| 0.5 * cur + 0.5 * learned_wmax));
            self.overload_slope = self.overload_slope.max((instant_loss / 0.15).clamp(1.0, 4.0));
            self.x = if self.dial >= 0 { 1.00 } else { 0.96 };
            self.y = if self.p_base < 0.015 {
                0.0
            } else {
                (self.y * 0.40).min(0.10)
            };
            self.policer_cooldown = 6;
            self.probing_bw = false;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.72).max(0.45);
            self.probe_bw_cooldown = (3u16 << self.probe_fail_streak.min(3)).min(24) as u8;
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 4;
            return self.decision();
        }
        if self.policer_cooldown > 0 {
            self.policer_cooldown -= 1;
        }
        if self.policer_cap_rtts > 0 {
            self.policer_cap_rtts -= 1;
            if let Some(cap) = self.policer_bw_cap_bps
                && self.clean_rtts >= 2
                && unqueued
            {
                if rate_sample > cap * 1.06 {
                    // Measured delivery already exceeded the cap cleanly: release cap immediately.
                    self.policer_bw_cap_bps = None;
                    self.policer_cap_rtts = 0;
                } else if cap < self.g_max_bps * 0.75 {
                    // Well below known link peak (e.g. competing flow exited): fast reclaim.
                    let lifted = (cap * 1.35).min(self.g_max_bps);
                    self.policer_bw_cap_bps = Some(lifted);
                    self.bw_est_bps = self.bw_est_bps.max(lifted);
                } else if self.clean_rtts.is_multiple_of(3) {
                    // Near policer ceiling (e.g. 20M/32K shallow bucket): gentle +3% probe.
                    let nudged = cap * 1.03;
                    self.policer_bw_cap_bps = Some(nudged);
                    self.bw_est_bps = self.bw_est_bps.max(nudged);
                    self.prev_rtt_wire_load = self.prev_rtt_wire_load.max(1.04);
                }
            }
            if self.policer_cap_rtts == 0 {
                self.policer_bw_cap_bps = None;
            }
        }

        // -------------------------------------------------------------------
        // 1) COLD START + FAST LOOP (every RTT)
        // -------------------------------------------------------------------
        if self.phase == OptPhase::ColdStart {
            // HyStart++-style fast ramp-up: keep growing until effective queue inflation
            // appears or delivery rate plateaus for 3 consecutive RTTs.
            let rate_grew = rate_sample > self.last_goodput_bps * 1.08;
            if !rate_grew && self.rtt_count >= 3 {
                self.cold_start_plateau = self.cold_start_plateau.saturating_add(1);
            } else {
                self.cold_start_plateau = 0;
            }
            self.last_goodput_bps = self.last_goodput_bps.max(rate_sample);

            // Immediately set analytic y if loss is observed during cold start
            let p_eff = self.effective_loss();
            self.y = analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial);

            // Effective queuing exit threshold (using outlier-resistant standing_q_us)
            let q_exit_us = (4_000.0_f64).max(0.10 * self.d0_us);
            let queue_exit = !is_ultra_low_rtt && !is_high_jitter && standing_q_us > q_exit_us;
            let plateau_limit = if p_eff >= 0.015 && eff_q_us < 8_000.0 {
                4
            } else {
                3
            };

            // Self-learning ColdStart: reward clean exponential growth when bandwidth expands
            // without queuing or loss; self-dampen on physical loss; brake immediately on ceiling.
            let preset_gain = self.overrides.growth_percent(self.startup) as f64 / 100.0;
            if rate_grew && eff_q_us < 4_000.0 && instant_loss < 0.02 {
                self.startup_growth_gain = (self.startup_growth_gain + 0.08).min(preset_gain);
                self.probe_aggressiveness = (self.probe_aggressiveness * 1.06).min(1.40);
            } else if instant_loss >= 0.03 {
                self.startup_growth_gain = (self.startup_growth_gain * 0.75).max(0.85_f64.min(preset_gain));
            }
            let loss_exit = cold_start_ceiling_hit
                || (!is_ultra_low_rtt
                    && self.rtt_count >= 3
                    && total_pkts >= 64
                    && prev_bw >= 1_200_000.0
                    && !rate_grew
                    && instant_loss > 0.15);

            let resume_plateau = self.resume_pacing_limit.is_some()
                && (instant_loss > 0.0 || !unqueued || (self.rtt_count >= 3 && !rate_growing));
            // Smaller ACK increments need more rounds to reach a large BDP.
            let max_rounds = self.overrides.fec_max_rounds
                .unwrap_or(if self.startup == Startup::Conservative { 18 } else { 10 });
            if resume_plateau
                || queue_exit
                || loss_exit
                || self.cold_start_plateau >= plateau_limit
                || self.rtt_count >= u64::from(max_rounds)
            {
                if loss_exit && rate_sample > 1000.0 {
                    self.clamp_bw_window(rate_sample.max(prev_bw * 0.94));
                }
                // Exit cold start at knee x0, slightly scaled by dial
                self.phase = OptPhase::Steady;
                let clean_link = p_eff < 0.001 && eff_q_us < 4_000.0;
                self.x = if self.dial < 0 {
                    0.98
                } else if clean_link {
                    // All non-negative dials (`dial ∈ [0, 100]`) converge to full line-rate
                    // capacity on sustained 0%-loss links; only probe aggressiveness differs.
                    1.03 + 0.03 * (f64::from(self.dial) / 100.0)
                } else if self.dial > 0 {
                    1.02 + 0.06 * (f64::from(self.dial) / 100.0)
                } else {
                    1.00
                };
                self.probe_aggressiveness = self.probe_aggressiveness.min(1.15);
                self.probe_bw_cooldown = 3;
                self.spsa_cooldown = 4;
                self.sustained_q_rtts = 0;
            } else if instant_loss >= 0.03 || self.p_base >= 0.02 {
                // Physical loss already present during ColdStart (random WAN/wireless loss
                // without standing queue): keep ramping `x` & `startup_cwnd_bytes` up toward
                // bottleneck BDP while scaling wire push with positive dial (up to 2.65x at dial=100).
                let dial_pos = (f64::from(self.dial.max(0)) / 100.0).clamp(0.0, 1.0);
                let wire_push = 2.15 + 0.50 * dial_pos;
                let x_loss_cap = (wire_push / (1.0 + self.y)).clamp(1.35, 2.45);
                let x_step = 1.35 + 0.35 * dial_pos;
                self.x = (self.x * x_step).min(x_loss_cap);
                let bdp_bytes = self.bw_est_bps * (self.d0_us / 1_000_000.0);
                let cwnd_cap =
                    (self.x * bdp_bytes * (1.55 + 0.45 * dial_pos)).max(self.initial_window() * 2.0);
                self.startup_cwnd_bytes = self.startup_cwnd_bytes.min(cwnd_cap);
            } else {
                // Do not let the per-window target override a conservative ACK clock.
                let gain = 1.0 + self.startup_growth_gain;
                self.x = (self.x * gain).min(gain);
            }
            return self.decision();
        }

        // Steady-state Fast Congestion Guardrail:
        // Uses absolute deadband + adaptive Wi-Fi jitter margin + sustained queue confirmation
        // so OS micro-jitter, loopback jitter, or wireless jitter never falsely collapses `x`.
        let dial_u = f64::from(self.dial) / 100.0;
        let q_frac = if dial_u <= 0.0 {
            0.25 + 0.10 * dial_u // 0.15 at dial=-100, 0.25 at dial=0
        } else {
            0.25 + 0.25 * dial_u // up to 0.50 at dial=+100
        };
        let q_thresh_us = if dial_u < 0.0 {
            (7_500.0_f64).max(q_frac * self.d0_us)
        } else {
            (10_000.0_f64).max(q_frac * self.d0_us)
        };

        let queue_inflated = if is_ultra_low_rtt {
            // On loopback, only treat genuinely severe sustained queuing (> 15 ms) as congestion
            eff_q_us > 15_000.0 && !rate_growing
        } else {
            standing_q_us > q_thresh_us && !rate_growing
        };

        if queue_inflated {
            self.sustained_q_rtts = self.sustained_q_rtts.saturating_add(1);
        } else {
            self.sustained_q_rtts = 0;
        }

        // Trigger fast backoff on:
        // (a) controllable standing queue inflation (never on inherent high-jitter wireless links
        //     when dial >= 0 — BBRv3 philosophy: do not fight uncontrollable Wi-Fi jitter), OR
        // (b) severe standing bufferbloat (> 2x threshold on 3-point median, non-jitter links), OR
        // (c) congestive physical loss surge (> 15% loss accompanied by standing queue inflation).
        let sudden_severe_queue =
            !is_ultra_low_rtt && !is_high_jitter && standing_q_us > q_thresh_us * 2.0 && !rate_growing;
        let congestive_loss_surge = !is_ultra_low_rtt && instant_loss > 0.15 && eff_q_us > q_thresh_us;
        let delay_backoff = if is_high_jitter && self.dial >= 0 {
            false
        } else if is_high_jitter {
            self.sustained_q_rtts >= 2
        } else {
            self.sustained_q_rtts >= 1
        };
        let guardrail_triggered = delay_backoff || sudden_severe_queue || congestive_loss_surge;

        if guardrail_triggered {
            // Immediately bypass SPSA and back off x to drain standing queue
            let backoff = if standing_q_us > q_thresh_us * 1.8 {
                0.80
            } else {
                0.90
            };
            self.x = (self.x * backoff).clamp(0.65, 2.00);
            self.spsa_state = SpsaState::Idle;
            self.spsa_cooldown = 4;
        }

        // -------------------------------------------------------------------
        // 2) MEDIUM LOOP: Dial-anchored analytic `y*(p_hat, dial)` + model solver
        // -------------------------------------------------------------------
        let p_eff = self.effective_loss();
        let y_cap = if self.policer_cooldown > 0 || (self.w_max_ratio.is_some() && self.p_base < 0.015) {
            0.0
        } else {
            dial_redundancy_cap(self.dial)
        };
        let y_analytic = analytic_redundancy(p_eff, self.l_burst, self.window_k, self.dial)
            .min(y_cap);
        let (_x_model, y_model, _u_model) = self.solve_model_xy(y_cap);
        // Honor explicit dial semantics:
        // - `w_max_ratio.is_some()` (shallow policer): trust model solver to avoid overload FEC.
        // - `dial == 100`: strictly 0% FEC (BBR-turbo pure goodput mode).
        // - `dial >= 0`: tightly track `y_analytic` (`dial = 50` -> ~mean loss `p/(1-p)`,
        //   `dial = 0` -> diminishing-returns knee `y_knee`) with gentle model refinement.
        // - `dial < 0`: guarantee at least `y_analytic = y_knee * (1 + |dial|/100)`.
        let y_target = if self.w_max_ratio.is_some() {
            y_model.min(y_cap)
        } else if self.dial < 0 {
            y_analytic.max(y_model).min(y_cap)
        } else {
            let model_clamped = y_model.clamp(y_analytic * 0.90, y_analytic * 1.10);
            (0.85 * y_analytic + 0.15 * model_clamped).min(y_cap)
        };

        if p_eff == 0.0 || y_cap == 0.0 {
            // Mandatory zero-loss / shallow-policer / dial=100 suppression
            self.y = 0.0;
        } else if obs.rank_deficit > 0 || y_target > self.y + 0.015 {
            // Loss onset or rank deficit: ramp up immediately
            self.y = (0.25 * self.y + 0.75 * y_target).clamp(0.0, y_cap);
        } else if (self.y - y_target).abs() > 0.005 || matches!(self.spsa_state, SpsaState::Idle) {
            // Converge cleanly downward/upward toward dial-specified target redundancy
            self.y = (0.45 * self.y + 0.55 * y_target).clamp(0.0, y_cap);
        } else if self.y > y_cap {
            self.y = y_cap;
        }

        if guardrail_triggered {
            self.probing_bw = false;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
            self.probe_bw_cooldown = if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                5
            } else {
                (3u16 << self.probe_fail_streak.min(3)).min(24) as u8
            };
            return self.decision();
        }

        // Steady-state self-learning exponential bandwidth probe on unqueued links (both clean and
        // non-congestive lossy links like T3/T5):
        // - Successful clean probes chain immediately with exponential gain (`1 + step * 2^streak`)
        //   and raise `probe_aggressiveness` so capacity jumps are filled in 2-3 RTTs.
        // - Wall hits (no rate growth / policer / queue) decay `probe_aggressiveness` and back off
        //   cooldown exponentially (`6 -> 12 -> 24` RTTs) so fixed shallow policers aren't hammered.
        let near_policer_cap = self.policer_bw_cap_bps.is_some()
            && self.policer_cap_rtts > 0
            && self.bw_est_bps >= self.g_max_bps * 0.70;
        if !is_ultra_low_rtt
            && self.policer_cooldown == 0
            && unqueued
            && !near_policer_cap
            && self.dial >= 0
        {
            let depressed_bw = self.bw_est_bps < self.g_max_bps * 0.70;
            if depressed_bw && !matches!(self.spsa_state, SpsaState::Idle) {
                // Never let slow SPSA micro-probing block fast bandwidth recovery on a clean link.
                self.spsa_state = SpsaState::Idle;
                self.spsa_cooldown = 4;
            }
            if self.probing_bw {
                let probe_loss_ok = obs.phys_lost == 0
                    || (self.p_base >= 0.015 && instant_loss <= self.p_base * 1.8 + 0.05);
                if rate_sample > prev_bw * 1.08 && probe_loss_ok {
                    // Probe discovered real unused headroom without overload loss:
                    // self-learn higher aggressiveness and chain exponentially immediately!
                    self.probe_streak = self.probe_streak.saturating_add(1).min(5);
                    self.probe_fail_streak = 0;
                    self.probe_aggressiveness = (self.probe_aggressiveness * 1.35).min(2.50);
                    self.bw_est_bps = self.bw_est_bps.max(rate_sample);
                    self.g_max_bps = self.g_max_bps.max(self.bw_est_bps);
                    let exp_step = 0.20
                        * self.probe_aggressiveness
                        * 2.0_f64.powi(i32::from(self.probe_streak.min(3)));
                    let x_hi = if self.p_base >= 0.02 {
                        (1.60 / (1.0 + self.y)).clamp(1.18, 1.45)
                    } else {
                        2.10
                    };
                    self.x = (1.0 + exp_step).clamp(1.18, x_hi);
                    return self.decision();
                }
                // Hit ceiling: snap back to nominal knee, self-decay aggressiveness & back off cooldown
                self.probing_bw = false;
                self.probe_streak = 0;
                self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
                self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
                self.probe_bw_cooldown = if depressed_bw {
                    0
                } else if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                    // On wireless lossy links (e.g. T3) or low-rate links, never stall probing
                    4
                } else {
                    (3u16 << self.probe_fail_streak.min(3)).min(20) as u8
                };
                let nominal = if self.w_max_ratio.is_some() {
                    1.00
                } else {
                    1.01 + 0.03 * (f64::from(self.dial.max(0)) / 100.0)
                };
                self.x = self.x.min(nominal);
            } else if matches!(self.spsa_state, SpsaState::Idle) {
                if self.clean_rtts >= 6 {
                    // Gently relax aggressiveness back toward bold baseline during quiet cruise
                    self.probe_aggressiveness = 0.92 * self.probe_aggressiveness + 0.08 * 1.15;
                }
                if self.probe_bw_cooldown > 0 {
                    self.probe_bw_cooldown -= 1;
                } else {
                    self.probing_bw = true;
                    if depressed_bw {
                        // Fast exponential reclaim after a competing flow exits or transient dip
                        self.bw_est_bps = (self.bw_est_bps * 1.65).min(self.g_max_bps);
                        self.x = (1.0 + 0.35 * self.probe_aggressiveness).clamp(1.25, 2.40);
                    } else if self.w_max_ratio.is_some() {
                        // Known policer / shallow bucket: gentle +5..12% probe that fits inside
                        // shallow token buckets without self-inflicted overload drops, while still
                        // chaining exponentially if real bandwidth headroom appears.
                        let base_step = 0.06;
                        self.x = (1.0 + base_step * self.probe_aggressiveness.min(1.20))
                            .clamp(1.05, 1.12);
                    } else {
                        // BBRv3-style gentle initial probe (`1.15..1.25x`), chaining exponentially
                        // up to `2.20x` on the next RTT only if bandwidth genuinely expands!
                        let base_step = if self.dial > 0 { 0.18 } else { 0.15 };
                        self.x = (1.0 + base_step * self.probe_aggressiveness.min(1.20))
                            .clamp(1.15, 1.30);
                    }
                    return self.decision();
                }
            }
        } else if self.probing_bw {
            self.probing_bw = false;
            self.probe_streak = 0;
            self.probe_fail_streak = self.probe_fail_streak.saturating_add(1).min(5);
            self.probe_aggressiveness = (self.probe_aggressiveness * 0.78).max(0.45);
            self.probe_bw_cooldown = if self.p_base >= 0.015 || self.bw_est_bps < 1_200_000.0 {
                4
            } else {
                (3u16 << self.probe_fail_streak.min(3)).min(20) as u8
            };
            self.x = self.x.min(1.05);
        }

        // -------------------------------------------------------------------
        // 3) SLOW LOOP (Live Residual ML v3 Micro-Compensation + SPSA 2D tuning)
        // -------------------------------------------------------------------
        let clean_cruise = p_eff == 0.0 && unqueued && self.policer_cooldown == 0;
        let turbo_unqueued = self.dial >= 100 && unqueued && self.policer_cooldown == 0;
        let x_min = if turbo_unqueued && p_eff > 0.0 {
            // At dial=100 (0% FEC BBR-turbo) on an unqueued link with random loss, ARQ
            // retransmissions consume ~p/(1-p) wire share; floor `x_min` at `1.03` so
            // steady-state wire pacing matches BBRv3 without dipping below bottleneck rate.
            1.03
        } else if (clean_cruise && self.dial >= 0) || turbo_unqueued {
            // All non-negative dials (`dial ∈ [0, 100]`) on clean 0%-loss links — and
            // `dial == 100` (BBR-turbo) on non-congestive unqueued links — must sustain
            // full BBR-grade line-rate throughput.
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
                (y_analytic / 0.60).clamp(0.0, 1.0) as f32,
            ];
            let (x_ml, y_ml) =
                crate::ml_residual::apply_residual(self.x, y_analytic, &feats, self.dial, p_eff);
            let x_ml_eff = if turbo_unqueued {
                x_ml.max(self.x)
            } else {
                x_ml
            };
            self.x = (0.70 * self.x + 0.30 * x_ml_eff).clamp(x_min, x_max);
            if y_max > 0.0 {
                let y_ml_clamped =
                    y_ml.clamp(y_analytic * 0.88, (y_analytic * 1.12).min(y_max));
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

        match self.spsa_state {
            SpsaState::Idle => {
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
                        .clamp(x_min, x_max);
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
                        .clamp(x_min, x_max);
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

        self.decision()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_d0_route_shift_recovery_and_turbo_loss_x_floor() {
        // 1) Standalone record_rtt_sample 2-bucket 60-RTT upward route-shift recovery:
        // Start at 20ms RTT for 10 RTTs, then jump route base RTT to 80ms for 125 RTTs.
        let mut opt = UtilityOptimizer::new(50, 1300, 16);
        for _ in 0..10 {
            opt.on_observation(UtilityObservation {
                rtt_us: 20_000.0,
                d_avg_us: 20_200.0,
                d_p95_us: 20_800.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(opt.d0_us() <= 21_000.0);
        for _ in 0..125 {
            opt.on_observation(UtilityObservation {
                rtt_us: 80_000.0,
                d_avg_us: 80_500.0,
                d_p95_us: 82_000.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 800,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            opt.d0_us() >= 78_000.0,
            "standalone 2x60-RTT tracker must adopt 80ms route shift, got d0_us={}",
            opt.d0_us()
        );

        // 2) dial=100 under 3% non-congestive random loss maintains 0% FEC and x >= 1.03
        let mut turbo = UtilityOptimizer::new(100, 1300, 16);
        let mut last = turbo.decision();
        for _ in 0..35 {
            last = turbo.on_observation(UtilityObservation {
                rtt_us: 80_000.0,
                d_avg_us: 80_500.0,
                d_p95_us: 82_000.0,
                goodput_bps: 11_800_000.0,
                delivery_rate_bps: 12_100_000.0,
                phys_lost: 24,
                phys_received: 776,
                burst_len: 1.05,
                rank_deficit: 0,
            });
            assert_eq!(last.y, 0.0, "dial=100 must keep 0.0% FEC under 3% loss");
        }
        assert!(
            last.x >= 1.03,
            "dial=100 unqueued under 3% random loss must hold x >= 1.03, got x={}",
            last.x
        );
    }

    #[test]
    fn zero_loss_suppression_even_at_dial_minus_100() {
        let mut opt = UtilityOptimizer::new(-100, 1300, 16);
        assert_eq!(opt.y(), 0.0);

        // Sustained 0% loss for 30 RTTs -> redundancy must stay strictly 0%
        for _ in 0..30 {
            let d = opt.on_observation(UtilityObservation {
                rtt_us: 20_000.0,
                d_avg_us: 20_500.0,
                d_p95_us: 21_500.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
            assert!(
                d.y < 1e-6,
                "clean link at dial=-100 must suppress FEC redundancy, got y={}",
                d.y
            );
        }

        // Sudden 5% bursty loss -> must immediately ramp redundancy up!
        let d_loss = opt.on_observation(UtilityObservation {
            rtt_us: 21_000.0,
            d_avg_us: 21_500.0,
            d_p95_us: 25_000.0,
            goodput_bps: 8_500_000.0,
            delivery_rate_bps: 9_000_000.0,
            phys_lost: 10,
            phys_received: 190,
            burst_len: 2.5,
            rank_deficit: 2,
        });
        assert!(
            d_loss.y > 0.15,
            "loss onset at dial=-100 must ramp FEC immediately, got y={}",
            d_loss.y
        );

        // Return to sustained 0% loss -> must converge back to 0%
        let mut final_y = d_loss.y;
        for _ in 0..25 {
            final_y = opt
                .on_observation(UtilityObservation {
                    rtt_us: 20_000.0,
                    d_avg_us: 20_200.0,
                    d_p95_us: 21_000.0,
                    goodput_bps: 10_000_000.0,
                    delivery_rate_bps: 10_000_000.0,
                    phys_lost: 0,
                    phys_received: 200,
                    burst_len: 1.0,
                    rank_deficit: 0,
                })
                .y;
        }
        assert!(
            final_y < 1e-6,
            "returning to clean link must decay FEC back to 0, got y={final_y}"
        );
    }

    #[test]
    fn dial_failure_prob_and_weights() {
        assert!((target_failure_prob(0) - 1e-2).abs() < 1e-9);
        assert!((target_failure_prob(-50) - 1e-4).abs() < 1e-9);
        assert!((target_failure_prob(-100) - 1e-6).abs() < 1e-9);

        for dial in [-100, -50, 0, 50, 100] {
            let w = UtilityWeights::from_dial(dial);
            assert!((w.a_goodput + w.b_avg_delay + w.c_p95_delay - 1.0).abs() < 1e-9);
        }

        // Under 5% loss, lower dial -> higher analytic redundancy
        let y_hi = analytic_redundancy(0.05, 2.0, 16, 100);
        let y_mid = analytic_redundancy(0.05, 2.0, 16, 0);
        let y_lo = analytic_redundancy(0.05, 2.0, 16, -100);
        assert!(y_hi < y_mid && y_mid < y_lo);
    }

    #[test]
    fn fast_guardrail_backs_off_on_queue_inflation() {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        for _ in 0..10 {
            opt.on_observation(UtilityObservation {
                rtt_us: 20_000.0,
                d_avg_us: 20_500.0,
                d_p95_us: 21_000.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        let x_before = opt.x();
        // Sustained queue inflation (>= 2 consecutive RTTs without throughput growth) triggers backoff
        let mut d_after = opt.decision();
        for _ in 0..2 {
            d_after = opt.on_observation(UtilityObservation {
                rtt_us: 45_000.0,
                d_avg_us: 45_000.0,
                d_p95_us: 60_000.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            d_after.x < x_before,
            "sustained queue inflation must trigger fast guardrail backoff: before={x_before}, after={}",
            d_after.x
        );
    }

    #[test]
    fn absolute_deadband_protects_loopback_and_wifi_jitter() {
        // 1) Sub-ms loopback (D0 = 0.25 ms) with 0.8 ms OS scheduling jitter:
        // utility must suffer zero delay penalty and cwnd/pacing must stay unlocked.
        let u_lo = evaluate_utility(100_000_000.0, 100_000_000.0, 250.0, 1_000.0, 2_500.0, 0);
        assert!(
            (u_lo - 1.0).abs() < 1e-9,
            "sub-ms loopback within deadband must have U=1.0, got {u_lo}"
        );

        let mut opt_lo = UtilityOptimizer::new(0, 1300, 16);
        for i in 0..20 {
            let jitter = if i % 2 == 0 { 250.0 } else { 1_200.0 };
            let d = opt_lo.on_observation(UtilityObservation {
                rtt_us: jitter,
                d_avg_us: 700.0,
                d_p95_us: 1_400.0,
                goodput_bps: 120_000_000.0,
                delivery_rate_bps: 120_000_000.0,
                phys_lost: 0,
                phys_received: 1000,
                burst_len: 1.0,
                rank_deficit: 0,
            });
            assert!(
                d.cwnd_bytes >= 1536 * 1024,
                "loopback cwnd must stay unlocked (>= 1.5 MiB), got {}",
                d.cwnd_bytes
            );
            assert!(
                d.pacing_rate_bps >= 1_000_000_000.0,
                "loopback pacing must stay unlocked, got {}",
                d.pacing_rate_bps
            );
        }

        // 2) High-jitter Wi-Fi (40 ms base + 15-25 ms random jitter) must not collapse x
        let mut opt_wifi = UtilityOptimizer::new(0, 1300, 16);
        for i in 0..30 {
            let jitter = ((i * 7) % 25) as f64 * 1_000.0;
            let rtt = 40_000.0 + jitter;
            opt_wifi.on_observation(UtilityObservation {
                rtt_us: rtt,
                d_avg_us: 50_000.0,
                d_p95_us: 64_000.0,
                goodput_bps: 20_000_000.0,
                delivery_rate_bps: 20_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            opt_wifi.x() >= 0.85,
            "Wi-Fi random jitter without saturation must not collapse x, got x={}",
            opt_wifi.x()
        );
    }

    #[test]
    fn wifi_isolated_400ms_spike_does_not_collapse_bandwidth_or_x() {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        // Warm up on a 20 ms, 40 Mbps Wi-Fi link
        for _ in 0..10 {
            opt.on_observation(UtilityObservation {
                rtt_us: 20_000.0,
                d_avg_us: 22_000.0,
                d_p95_us: 26_000.0,
                goodput_bps: 40_000_000.0,
                delivery_rate_bps: 40_000_000.0,
                phys_lost: 0,
                phys_received: 250,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        // Inject periodic isolated 400 ms Wi-Fi beacon/roaming spikes every 6 RTTs
        for i in 0..24 {
            let is_spike = i % 6 == 0;
            opt.on_observation(UtilityObservation {
                rtt_us: if is_spike { 400_000.0 } else { 21_000.0 },
                d_avg_us: if is_spike { 60_000.0 } else { 25_000.0 },
                d_p95_us: 400_000.0,
                goodput_bps: if is_spike { 2_000_000.0 } else { 38_000_000.0 },
                delivery_rate_bps: if is_spike { 2_000_000.0 } else { 38_000_000.0 },
                phys_lost: if is_spike { 2 } else { 0 },
                phys_received: if is_spike { 18 } else { 240 },
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            opt.x() >= 0.85,
            "isolated 400 ms Wi-Fi spikes must not collapse x, got x={}",
            opt.x()
        );
        assert!(
            opt.bw_est_bps >= 30_000_000.0,
            "isolated 400 ms Wi-Fi spikes must not collapse bw_est_bps, got {}",
            opt.bw_est_bps
        );
    }

    #[test]
    fn ge_wireless_burst_does_not_falsely_trigger_policer_cliff() {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        // Simulate 100 ms wireless link with ~8% Gilbert-Elliott bursty loss
        for i in 0..25 {
            let burst_hit = i % 5 == 2;
            opt.on_observation(UtilityObservation {
                rtt_us: 102_000.0,
                d_avg_us: 103_000.0,
                d_p95_us: 108_000.0,
                goodput_bps: 8_000_000.0,
                delivery_rate_bps: 9_000_000.0,
                phys_lost: if burst_hit { 16 } else { 4 },
                phys_received: if burst_hit { 34 } else { 96 },
                burst_len: if burst_hit { 3.0 } else { 2.0 },
                rank_deficit: if burst_hit { 2 } else { 0 },
            });
        }
        assert_eq!(
            opt.policer_bw_cap_bps, None,
            "GE wireless bursts must not falsely engage policer_bw_cap_bps"
        );
        assert!(
            opt.y() >= 0.15,
            "GE wireless bursts at dial=0 must keep FEC active, got y={}",
            opt.y()
        );
    }

    #[test]
    fn simulated_tail_delay_ignores_link_jitter_and_tracks_loss_and_fec() {
        // 1) Pure 0% loss -> simulated D_avg and D_p95 equal D0 regardless of FEC
        let pf0 = fec_block_fail_prob(0.0, 1.0, 16, 0.0);
        assert_eq!(pf0, 0.0);
        let (avg0, p95_0) = simulate_delivery_delay_us(20_000.0, 0.0, pf0);
        assert!((avg0 - 20_000.0).abs() < 1e-6);
        assert!((p95_0 - 20_000.0).abs() < 1e-6);

        // 2) 8% GE loss without FEC (y=0) -> P_fail=0.08 >= 0.05 -> D_p95 jumps >= 2 * D0
        let pf_no_fec = fec_block_fail_prob(0.08, 2.0, 16, 0.0);
        assert!((pf_no_fec - 0.08).abs() < 1e-6);
        let (_, p95_no_fec) = simulate_delivery_delay_us(100_000.0, 0.0, pf_no_fec);
        assert!(p95_no_fec >= 200_000.0, "expected >= 2*D0 tail, got {p95_no_fec}");

        // 3) 8% GE loss with 35% FEC -> P_fail drops well below 0.05 -> D_p95 collapses back near D0
        let pf_with_fec = fec_block_fail_prob(0.08, 2.0, 16, 0.35);
        assert!(pf_with_fec < 0.03, "expected P_fail < 0.03, got {pf_with_fec}");
        let (_, p95_with_fec) = simulate_delivery_delay_us(100_000.0, 0.0, pf_with_fec);
        assert!(
            p95_with_fec < 115_000.0,
            "FEC should pull simulated P95 back near D0, got {p95_with_fec}"
        );
    }

    #[test]
    fn shallow_policer_model_locks_wmax_and_suppresses_useless_fec() {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        // Clean warmup at 20 Mbps, 40 ms RTT
        for _ in 0..4 {
            opt.on_observation(UtilityObservation {
                rtt_us: 40_000.0,
                d_avg_us: 40_500.0,
                d_p95_us: 41_000.0,
                goodput_bps: 2_400_000.0,
                delivery_rate_bps: 2_400_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        // Overshoot shallow 32 KiB policer: 20% tail-drop with 0 ms queue growth
        opt.on_observation(UtilityObservation {
            rtt_us: 41_000.0,
            d_avg_us: 41_000.0,
            d_p95_us: 42_000.0,
            goodput_bps: 2_200_000.0,
            delivery_rate_bps: 2_200_000.0,
            phys_lost: 40,
            phys_received: 160,
            burst_len: 1.2,
            rank_deficit: 0,
        });
        assert!(
            opt.w_max_ratio.is_some(),
            "shallow policer cliff must identify w_max_ratio"
        );
        assert!(
            opt.y() <= 0.01,
            "shallow policer with clean baseline must suppress useless FEC, got y={}",
            opt.y()
        );
        // Subsequent steady RTTs under the policer must keep FEC suppressed
        for _ in 0..6 {
            opt.on_observation(UtilityObservation {
                rtt_us: 40_500.0,
                d_avg_us: 40_500.0,
                d_p95_us: 41_500.0,
                goodput_bps: 2_350_000.0,
                delivery_rate_bps: 2_350_000.0,
                phys_lost: 2,
                phys_received: 198,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            opt.y() <= 0.02,
            "steady shallow policer must keep FEC near 0, got y={}",
            opt.y()
        );
    }

    #[test]
    fn exponential_startup_and_self_learning_probe_bw() {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        let init_aggr = opt.probe_aggressiveness();

        // ColdStart grows the initial window on newly acknowledged bytes.
        let d0 = opt.decision();
        opt.on_ack_progress(d0.cwnd_bytes as u64);
        let d1 = opt.decision();
        assert!(
            d1.cwnd_bytes as f64 >= d0.cwnd_bytes as f64 * 2.0,
            "ColdStart must grow exponentially (>=2.0x/RTT): {} -> {}",
            d0.cwnd_bytes,
            d1.cwnd_bytes
        );

        // Ramp cleanly on a 10 MB/s pipe until Steady
        for i in 0..8 {
            let bw = if i < 2 { 2_000_000.0 * (i as f64 + 1.0) } else { 4_000_000.0 };
            opt.on_observation(UtilityObservation {
                rtt_us: 30_000.0,
                d_avg_us: 30_000.0,
                d_p95_us: 31_000.0,
                goodput_bps: bw,
                delivery_rate_bps: bw,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert_eq!(opt.phase, OptPhase::Steady);

        // Now link expands 5x (4 MB/s -> 20 MB/s): probe should chain exponentially and raise aggressiveness
        let mut max_probe_x = 1.0_f64;
        let mut bw = 4_000_000.0_f64;
        for _ in 0..8 {
            if opt.probing_bw {
                bw = (bw * 1.45).min(20_000_000.0);
            }
            let dec = opt.on_observation(UtilityObservation {
                rtt_us: 30_000.0,
                d_avg_us: 30_000.0,
                d_p95_us: 31_000.0,
                goodput_bps: bw,
                delivery_rate_bps: bw,
                phys_lost: 0,
                phys_received: 250,
                burst_len: 1.0,
                rank_deficit: 0,
            });
            max_probe_x = max_probe_x.max(dec.x);
        }
        assert!(
            max_probe_x >= 1.75,
            "successful chained probes must ramp exponentially, got max_probe_x={max_probe_x:.2}"
        );
        assert!(
            opt.probe_aggressiveness() > init_aggr,
            "successful probes must self-learn higher aggressiveness: {} <= {}",
            opt.probe_aggressiveness(),
            init_aggr
        );

        // Repeated wall hits (ceiling flat at 20 MB/s) must self-decay aggressiveness and back off cooldown
        let peak_aggr = opt.probe_aggressiveness();
        for _ in 0..10 {
            opt.on_observation(UtilityObservation {
                rtt_us: 30_000.0,
                d_avg_us: 30_000.0,
                d_p95_us: 31_000.0,
                goodput_bps: 20_000_000.0,
                delivery_rate_bps: 20_000_000.0,
                phys_lost: 0,
                phys_received: 250,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(
            opt.probe_aggressiveness() < peak_aggr,
            "hitting ceiling must self-decay aggressiveness: {} >= {}",
            opt.probe_aggressiveness(),
            peak_aggr
        );
    }

    #[test]
    fn send_history_always_wins_over_reverse_estimates() {
        let cache = PathProfileCache::default();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let rx = crate::cc::RetxPath {
            reverse: true,
            rate: 16_000_000,
            rtt_us: 40_000,
            observed: Instant::now(),
        };
        cache.put_retx(ip, 1, rx, None);
        let reverse = cache.borrow_retx(ip, 1).unwrap();
        assert!(reverse.reverse);
        let tx = crate::cc::RetxPath {
            reverse: false,
            rate: 1_000_000,
            ..rx
        };
        cache.put_retx(ip, 1, tx, None);
        cache.put_retx(ip, 1, rx, None);
        let direct = cache.borrow_retx(ip, 1).unwrap();
        assert!(!direct.reverse);
        assert_eq!(direct.rate, tx.rate);
    }

    #[test]
    fn retx_history_persists_until_lru_eviction() {
        let path = crate::cc::RetxPath {
            reverse: false,
            rate: 5_000_000,
            rtt_us: 40_000,
            observed: Instant::now(),
        };
        let a = IpAddr::from([192, 0, 2, 1]);
        let b = IpAddr::from([192, 0, 2, 2]);
        let c = IpAddr::from([192, 0, 2, 3]);
        let cache = PathProfileCache::new(2, Duration::ZERO);
        cache.put_retx(a, 1, path, None);
        cache.put_retx(b, 1, path, None);
        assert!(cache.borrow_retx(a, 2).is_none());
        let lease = cache.borrow_retx(a, 1).unwrap();
        assert!(cache.borrow_retx(a, 1).is_none());
        drop(lease);
        cache.put_retx(c, 1, path, None);
        assert_eq!(cache.len(), 2);
        assert!(cache.borrow_retx(b, 1).is_none());
        assert!(cache.borrow_retx(a, 1).is_some());
        assert!(cache.borrow_retx(a, 1).is_some());
        cache.invalidate(a);
        assert!(cache.borrow_retx(a, 1).is_none());
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn retx_only_confirmed_probes_can_lower_their_own_peak() {
        let ip = IpAddr::from([192, 0, 2, 1]);
        let cache = PathProfileCache::default();
        assert_eq!(cache.capacity(), 128);
        let path = |rate| crate::cc::RetxPath {
            reverse: false,
            rate,
            rtt_us: 40_000,
            observed: Instant::now(),
        };
        cache.put_retx(ip, 1, path(5_000_000), None);
        cache.put_retx(ip, 1, path(1_000_000), None);
        let first = cache.borrow_retx(ip, 1).unwrap();
        assert_eq!(first.rate, 5_000_000);
        cache.put_retx(ip, 1, path(8_000_000), None);
        cache.put_retx(ip, 1, path(2_000_000), Some(&first));
        let latest = cache.borrow_retx(ip, 1).unwrap();
        assert_eq!(latest.rate, 8_000_000);
        cache.put_retx(ip, 1, path(3_000_000), Some(&latest));
        assert_eq!(cache.borrow_retx(ip, 1).unwrap().rate, 3_000_000);
    }

    #[test]
    fn path_profile_cache_enforces_lru_capacity_and_ttl() {
        let base = Instant::now();
        let cache = PathProfileCache::new(3, Duration::from_secs(60));
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();
        let ip4: IpAddr = "10.0.0.4".parse().unwrap();

        let mk = |bw: f64, d0: f64| PathProfile {
            d0_us: d0,
            bw_est_bps: bw,
            w_max_ratio: None,
            overload_slope: 0.0,
            p_base: 0.0,
            l_burst: 1.0,
            probe_aggressiveness: 1.2,
            samples_rtts: 10,
            updated_at: base,
        };

        cache.put_at(ip1, mk(10_000_000.0, 40_000.0), base);
        cache.put_at(ip2, mk(20_000_000.0, 50_000.0), base);
        cache.put_at(ip3, mk(30_000_000.0, 60_000.0), base);
        assert_eq!(cache.len(), 3);

        // Touch ip1 so ip2 becomes least-recently-used
        assert!(cache.get_at(ip1, base + Duration::from_secs(1)).is_some());
        cache.put_at(ip4, mk(40_000_000.0, 70_000.0), base + Duration::from_secs(2));
        assert_eq!(cache.len(), 3);
        assert!(cache.get_at(ip2, base + Duration::from_secs(3)).is_none(), "LRU ip2 must be evicted");
        assert!(cache.get_at(ip1, base + Duration::from_secs(3)).is_some(), "recently touched ip1 must stay");
        assert!(cache.get_at(ip4, base + Duration::from_secs(3)).is_some());

        // EWMA merge on fresh update
        cache.put_at(ip1, mk(20_000_000.0, 40_000.0), base + Duration::from_secs(5));
        let merged = cache.get_at(ip1, base + Duration::from_secs(6)).unwrap();
        assert!((merged.bw_est_bps - 17_000_000.0).abs() < 1.0, "expected 0.3*10M + 0.7*20M = 17M");

        // TTL expiry
        assert!(
            cache.get_at(ip1, base + Duration::from_secs(70)).is_none(),
            "entry past TTL must expire"
        );

        // Zero capacity disables caching
        let disabled = PathProfileCache::new(0, Duration::from_secs(60));
        disabled.put_at(ip1, mk(10_000_000.0, 40_000.0), base);
        assert!(disabled.is_empty());
        assert!(disabled.get_at(ip1, base).is_none());
    }

    #[test]
    fn fec_queued_startup_holds_growth_until_delay_recovers() {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        opt.has_bw_sample = true;
        opt.bw_est_bps = 2_500_000.0;
        opt.d0_us = 40_000.0;
        opt.startup_cwnd_bytes = 200_000.0;
        let before = opt.decision();
        let now = Instant::now();
        opt.on_startup_ack(1200, false, 46_000, now);
        opt.on_ack_progress(1200);
        assert_eq!(before.cwnd_bytes, opt.decision().cwnd_bytes);
        assert!(opt.decision().pacing_rate_bps < before.pacing_rate_bps);
        opt.on_startup_ack(1200, false, 40_000, now + Duration::from_millis(10));
        opt.on_ack_progress(1200);
        assert!(opt.decision().cwnd_bytes > before.cwnd_bytes);
    }

    #[test]
    fn fec_startup_controls_initial_window_growth_and_warm_cap() {
        for (tier, initial_kib, quarters, expected_flight) in [
            (Startup::Conservative, 12, 2, 128 * 1024),
            (Startup::Normal, 24, 7, 512 * 1024),
            (Startup::Aggressive, 48, 10, 2 * 1024 * 1024),
            (Startup::Insane, 96, 16, 4_000_000),
        ] {
            let mut opt = UtilityOptimizer::new(0, 1200, 16);
            opt.set_startup(tier);
            let initial = initial_kib * 1024;
            assert_eq!(opt.decision().cwnd_bytes, initial);
            assert_eq!(opt.decision().pacing_rate_bps, tier.initial_pacing() as f64);
            opt.on_ack_progress(initial as u64);
            assert_eq!(opt.decision().cwnd_bytes, initial + initial * quarters / 4);
            let mut warm = UtilityOptimizer::new(0, 1200, 16);
            warm.set_startup(tier);
            assert!(warm.seed_from_profile(&warm_profile(100_000_000.0)));
            assert_eq!(warm.decision().cwnd_bytes, expected_flight);
            assert_eq!(warm.y(), 0.0);
        }
    }

    #[test]
    fn fec_resume_reopens_on_moderate_growth_only_for_faster_tiers() {
        for tier in [Startup::Conservative, Startup::Normal, Startup::Aggressive, Startup::Insane] {
            let mut opt = UtilityOptimizer::new(0, 1200, 16);
            opt.set_startup(tier);
            assert!(opt.seed_from_profile(&warm_profile(2_500_000.0)));
            opt.on_resume_sent(RESUME_TRAIN_BYTES);
            let start = Instant::now();
            for n in 0..=10 {
                opt.on_startup_ack(4096, false, 40_000, start + Duration::from_micros(1250 * n));
            }
            assert_eq!(opt.is_resuming_from_cache(), tier == Startup::Conservative);
        }
    }

    fn warm_profile(bw_est_bps: f64) -> PathProfile {
        PathProfile {
            d0_us: 40_000.0,
            bw_est_bps,
            w_max_ratio: None,
            overload_slope: 0.0,
            p_base: 0.0,
            l_burst: 1.0,
            probe_aggressiveness: 1.0,
            samples_rtts: 10,
            updated_at: Instant::now(),
        }
    }

    #[test]
    fn fec_full_trial_requires_recent_stable_delivery_and_is_single_use() {
        let ip = "192.0.2.1".parse().unwrap();
        let cache = PathProfileCache::new(2, Duration::from_secs(600));
        let mut sender = UtilityOptimizer::new(0, 1200, 16);
        let obs = UtilityObservation {
            rtt_us: 40_000.0,
            d_avg_us: 40_000.0,
            d_p95_us: 41_000.0,
            goodput_bps: 2_500_000.0,
            delivery_rate_bps: 2_500_000.0,
            phys_lost: 0,
            phys_received: 80,
            burst_len: 1.0,
            rank_deficit: 0,
        };
        for _ in 0..8 {
            sender.on_observation(obs);
        }
        cache.save_fec(ip, &sender);
        let trial = |startup| {
            let mut opt = UtilityOptimizer::new(0, 1200, 16);
            opt.set_startup(startup);
            assert!(cache.resume_fec(ip, &mut opt));
            opt.resume_train.unwrap().full_trial
        };
        assert!(!trial(Startup::Conservative));
        assert!(trial(Startup::Normal));
        assert!(!trial(Startup::Normal));
        assert!(!trial(Startup::Aggressive));
        cache.save_fec(ip, &sender);
        let later = Instant::now() + Duration::from_secs(61);
        assert!(!cache.lookup(ip, later, true).unwrap().1);
        sender.on_observation(UtilityObservation { rtt_us: 60_000.0, ..obs });
        cache.save_fec(ip, &sender);
        assert!(!trial(Startup::Normal));
    }

    #[test]
    fn fec_full_trial_rejects_weak_or_changed_history() {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        let p = warm_profile(2_500_000.0);
        for profile in [
            PathProfile { samples_rtts: 5, ..p.clone() },
            PathProfile { p_base: 0.001, ..p.clone() },
            PathProfile { l_burst: 2.0, ..p.clone() },
            PathProfile { overload_slope: 0.5, ..p.clone() },
        ] {
            assert!(opt.seed_trial(&profile, true));
            assert!(!opt.resume_train.as_ref().unwrap().full_trial);
        }
        assert!(opt.seed_trial(&PathProfile { w_max_ratio: Some(1.2), ..p.clone() }, true));
        assert_eq!(opt.bw_est_bps, 2_000_000.0);
        let cache = PathProfileCache::new(1, Duration::from_secs(600));
        let ip = "192.0.2.1".parse().unwrap();
        cache.put(ip, p);
        cache.store(ip, warm_profile(1_250_000.0), Instant::now(), true);
        assert!(!cache.lookup(ip, Instant::now(), true).unwrap().1);
    }

    #[test]
    fn fec_peak_reuse_requires_matching_live_acks() {
        for (eligible, step_us, loss, rtt, restored) in [
            (true, 1600, false, 40_000, true),
            (false, 1600, false, 40_000, false),
            (true, 2600, false, 40_000, false),
            (true, 1600, true, 40_000, false),
            (true, 1600, false, 46_000, false),
        ] {
            let mut opt = UtilityOptimizer::new(0, 1200, 16);
            assert!(opt.seed_trial(&warm_profile(2_500_000.0), eligible));
            assert_eq!(opt.bw_est_bps, 2_125_000.0);
            opt.on_resume_sent(RESUME_TRAIN_BYTES);
            let start = Instant::now();
            for n in 0..=10 {
                opt.on_startup_ack(4096, loss, rtt, start + Duration::from_micros(n * step_us));
            }
            assert_eq!(opt.resumed_full_rate, restored);
            assert_eq!(opt.bw_est_bps, if restored { 2_500_000.0 } else { 2_125_000.0 });
        }
    }

    #[test]
    fn fec_normal_reduces_stale_peak_before_queue_overflows() {
        let mut opt = warm_optimizer();
        let start = Instant::now();
        for n in 0..=3 {
            opt.on_startup_ack(4096, false, 43_000, start + Duration::from_micros(n * 2700));
        }
        assert!(opt.bw_est_bps < 1_600_000.0);
        assert_eq!(opt.g_max_bps, opt.bw_est_bps);
        assert!(!opt.resumed_full_rate);
    }

    fn warm_optimizer() -> UtilityOptimizer {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        assert!(opt.seed_from_profile(&warm_profile(2_500_000.0)));
        opt.on_resume_sent(RESUME_TRAIN_BYTES);
        opt
    }

    #[test]
    fn resume_fast_delivery_reopens_startup_without_inflating_bandwidth() {
        let mut opt = warm_optimizer();
        let start = Instant::now();
        let seeded = opt.bw_est_bps;
        let before = opt.decision();
        opt.on_startup_ack(4096, false, 40_000, start);
        for n in 1..=10 {
            opt.on_startup_ack(4096, false, 44_500, start + Duration::from_millis(n));
            opt.on_ack_progress(4096);
        }
        assert!(!opt.is_resuming_from_cache());
        assert_eq!(opt.bw_est_bps, seeded);
        // A fast train reopens growth, but the pacing brake waits for the queue to drain.
        assert!(opt.decision().pacing_rate_bps <= before.pacing_rate_bps);
        opt.on_startup_ack(4096, false, 40_000, start + Duration::from_millis(11));
        opt.on_ack_progress(4096);
        assert!(opt.decision().pacing_rate_bps > before.pacing_rate_bps);
        assert_eq!(opt.phase, OptPhase::ColdStart);
    }

    #[test]
    fn resume_rejects_compressed_sparse_lossy_and_queued_trains() {
        let start = Instant::now();
        for (micros, loss, rtt) in [
            (200, false, 40_000),
            (80_000, false, 40_000),
            (8_000, true, 40_000),
            (8_000, false, 46_000),
            (8_000, false, 15_000),
            (17_000, false, 40_000),
        ] {
            let mut opt = warm_optimizer();
            opt.on_startup_ack(4096, false, 40_000, start);
            opt.on_startup_ack(20 * 1024, false, 40_000, start + Duration::from_micros(micros / 2));
            opt.on_startup_ack(20 * 1024, loss, rtt, start + Duration::from_micros(micros));
            assert!(opt.is_resuming_from_cache());
        }
    }

    #[test]
    fn resume_slow_queued_delivery_cuts_stale_window() {
        let mut opt = warm_optimizer();
        let start = Instant::now();
        let before = opt.decision();
        for n in 0..=2 {
            opt.on_startup_ack(8192, false, 46_000, start + Duration::from_millis(10 * n));
        }
        assert!(opt.is_resuming_from_cache());
        assert!(opt.decision().cwnd_bytes < before.cwnd_bytes / 2);
        assert!(opt.decision().pacing_rate_bps < before.pacing_rate_bps / 2.0);
    }

    #[test]
    fn careful_resume_warm_starts_and_retreats_on_rtt_mismatch() {
        // Conn 1 learns a 25 MB/s (200 Mbps), 60 ms RTT clean link
        let mut opt1 = UtilityOptimizer::new(0, 1200, 16);
        for _ in 0..6 {
            opt1.on_observation(UtilityObservation {
                rtt_us: 60_000.0,
                d_avg_us: 60_000.0,
                d_p95_us: 61_000.0,
                goodput_bps: 25_000_000.0,
                delivery_rate_bps: 25_000_000.0,
                phys_lost: 0,
                phys_received: 500,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        let profile = opt1.export_path_profile().expect("learned profile must export");

        // Conn 2 uses a bounded initial flight until physical ACKs validate the path.
        let mut opt2 = UtilityOptimizer::new(0, 1200, 16);
        assert!(opt2.seed_from_profile(&profile));
        assert!(opt2.is_resuming_from_cache());
        let init_dec = opt2.decision();
        assert_eq!(init_dec.cwnd_bytes, 512 * 1024);
        assert!(
            init_dec.pacing_rate_bps > 18_000_000.0,
            "warm-start pacing must allow the initial train, got {}",
            init_dec.pacing_rate_bps
        );

        // Matching RTT validates cleanly and promotes to Steady in 2 RTTs
        for _ in 0..2 {
            opt2.on_observation(UtilityObservation {
                rtt_us: 61_000.0,
                d_avg_us: 61_000.0,
                d_p95_us: 62_000.0,
                goodput_bps: 22_000_000.0,
                delivery_rate_bps: 22_000_000.0,
                phys_lost: 0,
                phys_received: 400,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert!(!opt2.is_resuming_from_cache());
        assert_eq!(opt2.phase, OptPhase::Steady);

        // Conn 3 hits a route change / congested narrower path (RTT jumps 3x + 20% loss): must retreat!
        let mut opt3 = UtilityOptimizer::new(0, 1200, 16);
        assert!(opt3.seed_from_profile(&profile));
        let dec_retreat = opt3.on_observation(UtilityObservation {
            rtt_us: 190_000.0,
            d_avg_us: 190_000.0,
            d_p95_us: 210_000.0,
            goodput_bps: 3_000_000.0,
            delivery_rate_bps: 3_000_000.0,
            phys_lost: 40,
            phys_received: 160,
            burst_len: 2.0,
            rank_deficit: 0,
        });
        assert!(!opt3.is_resuming_from_cache());
        assert!(
            dec_retreat.pacing_rate_bps < 5_000_000.0,
            "safe retreat must immediately drop pacing toward live rate, got {}",
            dec_retreat.pacing_rate_bps
        );
    }

    #[test]
    fn dial_curve_calibration_and_clean_link_parity() {
        // 1) Analytic calibration at 3% random loss (p = 0.03, L_b = 1.0, K = 16):
        //    - dial = 100: strictly 0% FEC (pure goodput + ARQ)
        //    - dial = 50: ~3.1% FEC (balanced sweet spot p / (1 - p))
        //    - dial = 0: diminishing-returns knee y_knee (~10-12%)
        //    - dial = -50: +50% protective margin over dial=0 knee (1.5 * y_knee)
        let y100 = analytic_redundancy(0.03, 1.0, 16, 100);
        let y50 = analytic_redundancy(0.03, 1.0, 16, 50);
        let y0 = analytic_redundancy(0.03, 1.0, 16, 0);
        let ym50 = analytic_redundancy(0.03, 1.0, 16, -50);
        assert_eq!(y100, 0.0, "dial=100 must output 0% FEC");
        assert!(
            (y50 - 0.0309).abs() < 0.005,
            "dial=50 at 3% loss must be ~3.1% FEC, got {y50:.4}"
        );
        assert!(
            (0.09..=0.14).contains(&y0),
            "dial=0 at 3% loss must sit at diminishing-returns knee, got {y0:.4}"
        );
        assert!(
            (ym50 - 1.50 * y0).abs() < 0.01,
            "dial=-50 must add +50% extra margin over dial=0 knee: ym50={ym50:.4}, y0={y0:.4}"
        );

        // 2) All non-negative dials (0, 50, 100) on sustained 0%-loss link must converge to
        //    0% FEC and full line-rate pacing (>= 1.0 * BtlBw * 1.035).
        for dial in [0i8, 50, 100] {
            let mut opt = UtilityOptimizer::new(dial, 1350, 16);
            let mut dec = opt.decision();
            for _ in 0..16 {
                dec = opt.on_observation(UtilityObservation {
                    rtt_us: 80_000.0,
                    d_avg_us: 80_500.0,
                    d_p95_us: 81_500.0,
                    goodput_bps: 12_500_000.0,
                    delivery_rate_bps: 12_500_000.0,
                    phys_lost: 0,
                    phys_received: 750,
                    burst_len: 1.0,
                    rank_deficit: 0,
                });
            }
            assert_eq!(dec.y, 0.0, "dial={dial} on 0% loss must suppress FEC to 0");
            assert!(
                dec.pacing_rate_bps >= 12_500_000.0 * 1.03,
                "dial={dial} on 0% loss must sustain full line-rate pacing, got {}",
                dec.pacing_rate_bps
            );
        }
    }

    #[test]
    fn fec_startup_overrides_apply_per_connection_without_changing_defaults() {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        let overrides = StartupOverrides {
            initial_cwnd_kib: Some(40),
            initial_pacing_mib_s: Some(80),
            ack_growth_percent: Some(50),
            warm_cap_kib: Some(256),
            fec_warm_percent: Some(95),
            fec_validation_rounds: Some(4),
            fec_validation_growth_percent: Some(10),
            fec_validation_cap_percent: Some(105),
            fec_reopen_percent: Some(140),
            fec_slow_percent: Some(80),
            fec_slow_delay_us: Some(1_000),
            fec_max_rounds: Some(3),
            ..StartupOverrides::default()
        };
        opt.configure_startup(Startup::Normal, overrides);
        let base = UtilityOptimizer::new(0, 1200, 16);

        // Initial window, pacing, and ACK growth are isolated to the overridden instance.
        assert_eq!(opt.decision().cwnd_bytes, 40 * 1024);
        assert_eq!(opt.decision().pacing_rate_bps, 80.0 * 1024.0 * 1024.0);
        assert_eq!(base.decision().cwnd_bytes, 24 * 1024);
        assert_eq!(base.decision().pacing_rate_bps, 64.0 * 1024.0 * 1024.0);

        opt.on_ack_progress(40 * 1024);
        assert_eq!(opt.decision().cwnd_bytes, 60 * 1024);

        // Warm-start respects fec_warm_percent, warm_cap_kib, validation rounds/cap/growth,
        // and disables full_trial when fec_warm_percent is explicitly overridden.
        let mut warm = UtilityOptimizer::new(0, 1200, 16);
        warm.configure_startup(Startup::Normal, overrides);
        assert!(warm.seed_trial(&warm_profile(100_000_000.0), true));
        assert!(!warm.resume_train.as_ref().unwrap().full_trial);
        assert_eq!(warm.resume_validate_rtts, 4);
        assert_eq!(warm.bw_est_bps, 95_000_000.0);
        assert_eq!(warm.decision().cwnd_bytes, 256 * 1024);

        // Shallow-policer guard still caps fec_warm_percent at 80%.
        let mut policed = UtilityOptimizer::new(0, 1200, 16);
        policed.configure_startup(Startup::Normal, overrides);
        let mut p = warm_profile(100_000_000.0);
        p.w_max_ratio = Some(1.2);
        assert!(policed.seed_trial(&p, true));
        assert_eq!(policed.bw_est_bps, 80_000_000.0);

        // Validation growth & cap overrides apply while resuming from cache.
        let mut val = UtilityOptimizer::new(0, 1200, 16);
        val.configure_startup(Startup::Normal, overrides);
        assert!(val.seed_from_profile(&warm_profile(2_500_000.0)));
        let seeded_cwnd = val.startup_cwnd_bytes;
        let bdp = val.bw_est_bps * (val.d0_us / 1_000_000.0);
        val.on_ack_progress(10_000);
        assert_eq!(val.startup_cwnd_bytes, (seeded_cwnd + 1_000.0).min(bdp * 1.05));

        // fec_slow_percent and fec_slow_delay_us trigger an early cut.
        let mut slow = UtilityOptimizer::new(0, 1200, 16);
        slow.configure_startup(Startup::Normal, overrides);
        assert!(slow.seed_from_profile(&warm_profile(2_500_000.0)));
        slow.on_resume_sent(RESUME_TRAIN_BYTES);
        let start = Instant::now();
        slow.on_startup_ack(1024, false, 41_500, start);
        slow.on_startup_ack(8 * 1024, false, 41_500, start + Duration::from_millis(5));
        slow.on_startup_ack(8 * 1024, false, 41_500, start + Duration::from_millis(10));
        assert!(slow.bw_est_bps < 2_500_000.0 * 0.95);

        // fec_reopen_percent holds resume closed below 140% even when Normal (115%) would reopen.
        let mut reopen = UtilityOptimizer::new(0, 1200, 16);
        reopen.configure_startup(Startup::Normal, overrides);
        assert!(reopen.seed_from_profile(&warm_profile(2_500_000.0)));
        reopen.on_resume_sent(RESUME_TRAIN_BYTES);
        for n in 0..=10 {
            reopen.on_startup_ack(4096, false, 40_000, start + Duration::from_micros(1250 * n));
        }
        assert!(reopen.is_resuming_from_cache());

        // fec_max_rounds exits ColdStart after 3 rounds.
        let mut rounds = UtilityOptimizer::new(0, 1200, 16);
        rounds.configure_startup(Startup::Normal, overrides);
        let obs = UtilityObservation {
            rtt_us: 40_000.0,
            d_avg_us: 40_000.0,
            d_p95_us: 41_000.0,
            goodput_bps: 1_000_000.0,
            delivery_rate_bps: 1_000_000.0,
            phys_lost: 0,
            phys_received: 50,
            burst_len: 1.0,
            rank_deficit: 0,
        };
        for i in 0..3 {
            let mut o = obs;
            o.delivery_rate_bps = 1_000_000.0 * (1.0 + i as f64);
            o.goodput_bps = o.delivery_rate_bps;
            rounds.on_observation(o);
        }
        assert_ne!(rounds.phase, OptPhase::ColdStart);
    }
}
