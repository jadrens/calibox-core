use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::clock::Instant;

use crate::config::Startup;

use super::UtilityOptimizer;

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

/// Evict entries to make room for one new insert while enforcing the unified capacity bound.
///
/// 1. If `capacity == 0`, return immediately.
/// 2. When `entries.len() + retx.len() >= capacity`, purge expired **FEC `entries`** ONLY
///    (`now.saturating_duration_since(e.profile.updated_at) > ttl`). Retransmit peaks are
///    intentionally NOT expired by the short FEC TTL.
/// 3. While still at or above `capacity`, compare oldest `last_access` in `entries` against
///    oldest evictable `last_access` in `retx` (prefer `Arc::strong_count == 1`, fallback to
///    any `retx` entry if all are pinned) and evict the globally older one.
fn evict_for_insert(inner: &mut PathCacheInner, capacity: usize, ttl: Duration, now: Instant) {
    if capacity == 0 {
        return;
    }
    if inner.entries.len() + inner.retx.len() >= capacity {
        inner
            .entries
            .retain(|_, e| now.saturating_duration_since(e.profile.updated_at) <= ttl);
    }
    while inner.entries.len() + inner.retx.len() >= capacity {
        let oldest_fec = inner
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_access)
            .map(|(&ip, e)| (ip, e.last_access));

        let oldest_retx = inner
            .retx
            .iter()
            .filter(|(_, e)| Arc::strong_count(&e.peak) == 1)
            .min_by_key(|(_, e)| e.last_access)
            .or_else(|| inner.retx.iter().min_by_key(|(_, e)| e.last_access))
            .map(|(&key, e)| (key, e.last_access));

        match (oldest_fec, oldest_retx) {
            (Some((fec_ip, fec_ts)), Some((retx_key, retx_ts))) => {
                if fec_ts <= retx_ts {
                    inner.entries.remove(&fec_ip);
                } else {
                    inner.retx.remove(&retx_key);
                }
            }
            (Some((fec_ip, _)), None) => {
                inner.entries.remove(&fec_ip);
            }
            (None, Some((retx_key, _))) => {
                inner.retx.remove(&retx_key);
            }
            (None, None) => break,
        }
    }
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
    // Do NOT expire by the short FEC TTL; only bump `last_access` on actual hit.
    pub(crate) fn borrow_retx(
        &self,
        ip: IpAddr,
        generation: u64,
    ) -> Option<Arc<crate::cc::RetxPath>> {
        let mut inner = self.inner.lock().unwrap();
        let available = inner
            .retx
            .get(&(ip, generation))
            .is_some_and(|entry| Arc::strong_count(&entry.peak) == 1);
        if !available {
            return None;
        }
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let entry = inner.retx.get_mut(&(ip, generation))?;
        entry.last_access = tick;
        Some(Arc::clone(&entry.peak))
    }

    pub(crate) fn put_retx(
        &self,
        ip: IpAddr,
        generation: u64,
        path: crate::cc::RetxPath,
        confirmed_against: Option<&Weak<crate::cc::RetxPath>>,
    ) {
        self.put_retx_at(ip, generation, path, confirmed_against, Instant::now());
    }

    pub(crate) fn put_retx_at(
        &self,
        ip: IpAddr,
        generation: u64,
        path: crate::cc::RetxPath,
        confirmed_against: Option<&Weak<crate::cc::RetxPath>>,
        now: Instant,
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
                    || confirmed_against
                        .and_then(Weak::upgrade)
                        .is_some_and(|old| Arc::ptr_eq(&old, &entry.peak)))
            {
                entry.peak = Arc::new(path);
            }
            return;
        }
        evict_for_insert(&mut inner, self.capacity, self.ttl, now);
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
        let normal = optimizer.pacing.startup == Startup::Normal;
        self.lookup(ip, Instant::now(), normal)
            .is_some_and(|(profile, full)| optimizer.seed_trial(&profile, full))
    }

    pub(super) fn lookup(
        &self,
        ip: IpAddr,
        now: Instant,
        normal: bool,
    ) -> Option<(PathProfile, bool)> {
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
        self.store_inner(ip, profile, now, false, None);
    }

    #[cfg(test)]
    pub(crate) fn save_fec(&self, ip: IpAddr, optimizer: &UtilityOptimizer) {
        if let Some(profile) = optimizer.export_path_profile() {
            self.store_inner(
                ip,
                profile,
                Instant::now(),
                optimizer.bw.stable_rtts >= 3,
                None,
            );
        }
    }

    /// Save an FEC `UtilityOptimizer` snapshot while tracking `last_saved_samples_rtts`
    /// so periodic saves (e.g. every 16 RTTs + close) never double-count `samples_rtts`.
    pub(crate) fn save_fec_with_delta(
        &self,
        ip: IpAddr,
        optimizer: &UtilityOptimizer,
        last_saved_samples_rtts: &mut u64,
    ) {
        if let Some(profile) = optimizer.export_path_profile() {
            let total_rtts = profile.samples_rtts;
            let delta = total_rtts.saturating_sub(*last_saved_samples_rtts);
            if *last_saved_samples_rtts > 0 && delta == 0 {
                return;
            }
            *last_saved_samples_rtts = total_rtts;
            self.store_inner(
                ip,
                profile,
                Instant::now(),
                optimizer.bw.stable_rtts >= 3,
                Some(delta),
            );
        }
    }

    #[cfg(test)]
    pub(super) fn store(&self, ip: IpAddr, profile: PathProfile, now: Instant, full_trial: bool) {
        self.store_inner(ip, profile, now, full_trial, None);
    }

    fn store_inner(
        &self,
        ip: IpAddr,
        mut profile: PathProfile,
        now: Instant,
        mut full_trial: bool,
        delta_samples_rtts: Option<u64>,
    ) {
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
                profile.probe_aggressiveness = (0.30 * old.probe_aggressiveness
                    + 0.70 * profile.probe_aggressiveness)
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
                let add_rtts = delta_samples_rtts.unwrap_or(profile.samples_rtts);
                profile.samples_rtts = old.samples_rtts.saturating_add(add_rtts);
            }
            existing.full_trial = full_trial;
            existing.profile = profile;
            existing.last_access = tick;
            return;
        }

        // Enforce strict unified capacity ceiling across FEC entries and Retx entries.
        evict_for_insert(&mut inner, self.capacity, self.ttl, now);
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
