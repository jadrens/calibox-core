use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::clock::Instant;

/// Default maximum number of peer IPs retained in `PathProfileCache`.
pub const DEFAULT_PATH_CACHE_CAPACITY: usize = 128;
/// Default TTL for cached per-IP path profiles (10 minutes).
pub const DEFAULT_PATH_CACHE_TTL_SECS: u64 = 600;

/// What a connection in FEC mode learned about the path to a peer, for the next one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathProfile {
    /// Bytes per second.
    pub bandwidth: u64,
    pub min_rtt: Duration,
    /// The bandwidth is what the path carries, not only what the application needed.
    pub full: bool,
}

struct PathCacheEntry {
    profile: PathProfile,
    updated_at: Instant,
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
///    (`now.saturating_duration_since(e.updated_at) > ttl`). Retransmit peaks are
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
            .retain(|_, e| now.saturating_duration_since(e.updated_at) <= ttl);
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
            #[allow(clippy::if_same_then_else)]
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
        let mut inner = self.inner.lock().unwrap();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let entry = inner.entries.get_mut(&ip)?;
        if entry.updated_at.elapsed() > self.ttl {
            inner.entries.remove(&ip);
            return None;
        }
        entry.last_access = tick;
        Some(entry.profile)
    }

    pub fn put(&self, ip: IpAddr, profile: PathProfile) {
        if self.capacity == 0 {
            return;
        }
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        inner.tick = inner.tick.wrapping_add(1);
        let last_access = inner.tick;
        if let Some(old) = inner.entries.get(&ip) {
            let fresh = now.saturating_duration_since(old.updated_at) <= self.ttl;
            if fresh && !profile.full && profile.bandwidth < old.profile.bandwidth {
                return;
            }
        } else {
            evict_for_insert(&mut inner, self.capacity, self.ttl, now);
        }
        let entry = PathCacheEntry {
            profile,
            updated_at: now,
            last_access,
        };
        inner.entries.insert(ip, entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(bandwidth: u64, full: bool) -> PathProfile {
        PathProfile {
            bandwidth,
            min_rtt: Duration::from_millis(50),
            full,
        }
    }

    #[test]
    fn little_traffic_does_not_replace_a_measured_bandwidth() {
        let cache = PathProfileCache::default();
        let ip = IpAddr::from([192, 0, 2, 1]);
        cache.put(ip, profile(1000, true));
        cache.put(ip, profile(10, false));
        assert_eq!(cache.get(ip), Some(profile(1000, true)));
        cache.put(ip, profile(500, true));
        assert_eq!(cache.get(ip), Some(profile(500, true)));
    }

    #[test]
    fn it_forgets_the_peer_not_used_for_longest() {
        let cache = PathProfileCache::new(2, Duration::from_secs(60));
        let ip = |n| IpAddr::from([192, 0, 2, n]);
        cache.put(ip(1), profile(1, true));
        cache.put(ip(2), profile(2, true));
        cache.get(ip(1));
        cache.put(ip(3), profile(3, true));
        assert_eq!((cache.len(), cache.get(ip(2))), (2, None));
        assert!(cache.get(ip(1)).is_some());
        let none = PathProfileCache::new(2, Duration::ZERO);
        none.put(ip(1), profile(1, true));
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(none.get(ip(1)), None);
    }
}
