use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use calibox_sniffer::ProtocolSet;

use crate::predicate::OriginTest;
use crate::{Context, Origin, Owner, OwnerLookup, Predicate, RuleInfo};

/// Context dimensions actually referenced by a compiled router's static rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheKeyMask {
    pub network: bool,
    pub inbound: bool,
    pub process: bool,
    pub uid: bool,
    pub source_ip: bool,
    pub user: bool,
    pub src_port: bool,
    pub in_port: bool,
    pub interface: bool,
    pub dscp: bool,
    pub mark: bool,
    pub gid: bool,
    pub label: bool,
    pub protocols: ProtocolSet,
}

impl CacheKeyMask {
    /// Fold all context dimensions referenced by `predicate` (recursively) into `self`.
    pub(crate) fn include_predicate(&mut self, predicate: &Predicate) {
        match predicate {
            Predicate::Match
            | Predicate::Domain(_)
            | Predicate::Suffix(_)
            | Predicate::Keyword(_)
            | Predicate::DomainRegex(_)
            | Predicate::GeoSite(_, _) => {}
            Predicate::Cidr { source, .. }
            | Predicate::GeoIp { source, .. }
            | Predicate::Ip { source, .. } => {
                if *source {
                    self.source_ip = true;
                }
            }
            Predicate::Origin(test) => match test {
                OriginTest::Port(_) => self.in_port = true,
                OriginTest::Interface(_) => self.interface = true,
                OriginTest::Dscp(_) => self.dscp = true,
                OriginTest::Mark(_) => self.mark = true,
                OriginTest::Gid(_) => self.gid = true,
                OriginTest::Label(_) => self.label = true,
            },
            Predicate::Protocol(wanted) => self.protocols = self.protocols | *wanted,
            Predicate::Port { source, .. } => {
                if *source {
                    self.src_port = true;
                }
            }
            Predicate::Inbound(_) => self.inbound = true,
            Predicate::InboundUser(_) | Predicate::InboundUserId(_) => self.user = true,
            Predicate::Uid(_) => self.uid = true,
            Predicate::Network(_) => self.network = true,
            Predicate::Process { .. } | Predicate::App(..) => self.process = true,
            Predicate::All(rules) | Predicate::Any(rules) => {
                for rule in rules {
                    self.include_predicate(rule);
                }
            }
            Predicate::Not(rule) | Predicate::NoResolve(rule) => self.include_predicate(rule),
            Predicate::Set { set, .. } => {
                for rule in set.classical() {
                    self.include_predicate(rule);
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RouteCacheKey {
    host: Box<str>,
    dst_port: u16,
    ip: Option<IpAddr>,
    network: Option<Box<str>>,
    inbound: Option<Box<str>>,
    process: Option<Box<str>>,
    process_path: Option<Vec<u8>>,
    uid: Option<u32>,
    source_ip: Option<IpAddr>,
    user: Option<Box<str>>,
    user_id: Option<Box<str>>,
    origin: Origin,
    /// What was known of the owner. A decision without it holds whoever the owner is.
    known: OwnerLookup,
    /// The protocols that rules ask for, as far as they were looked for. A decision without one
    /// holds whether the connection uses it or not.
    detected: ProtocolSet,
    protocol: ProtocolSet,
    /// A decision that holds whatever domain the first data shows.
    domain_pending: bool,
}

/// What the first data of the client has shown so far, see [`Flow`](crate::Flow).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Detected {
    pub(crate) looked_for: ProtocolSet,
    pub(crate) protocol: ProtocolSet,
    pub(crate) domain_pending: bool,
}

pub(crate) fn build_key(
    mask: CacheKeyMask,
    ctx: &Context,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    owner: &Owner,
    known: OwnerLookup,
    detected: Detected,
) -> RouteCacheKey {
    let name = owner.name.as_deref();
    RouteCacheKey {
        host: domain.unwrap_or("").into(),
        dst_port: ctx.port,
        ip: ip.map(|addr| addr.to_canonical()),
        network: mask
            .network
            .then(|| ctx.network.to_ascii_lowercase().into_boxed_str()),
        inbound: mask.inbound.then(|| ctx.inbound.as_str().into()),
        process: if mask.process {
            #[cfg(windows)]
            {
                name.map(|n| n.to_ascii_lowercase().into_boxed_str())
            }
            #[cfg(not(windows))]
            {
                name.map(Into::into)
            }
        } else {
            None
        },
        process_path: if mask.process {
            owner.path.as_deref().map(|path| {
                let raw = path.as_os_str().as_encoded_bytes();
                #[cfg(windows)]
                {
                    raw.iter().map(u8::to_ascii_lowercase).collect()
                }
                #[cfg(not(windows))]
                {
                    raw.to_vec()
                }
            })
        } else {
            None
        },
        uid: owner.uid.filter(|_| mask.uid),
        source_ip: mask.source_ip.then(|| ctx.source.ip().to_canonical()),
        user: if mask.user {
            ctx.user.as_deref().map(Into::into)
        } else {
            None
        },
        user_id: if mask.user {
            ctx.user_id.as_deref().map(Into::into)
        } else {
            None
        },
        origin: Origin {
            port: ctx.origin.port.filter(|_| mask.in_port),
            interface: ctx.origin.interface.clone().filter(|_| mask.interface),
            dscp: ctx.origin.dscp.filter(|_| mask.dscp),
            mark: ctx.origin.mark.or(owner.mark).filter(|_| mask.mark),
            gid: ctx.origin.gid.or(owner.gid).filter(|_| mask.gid),
            label: ctx.origin.label.clone().filter(|_| mask.label),
            protocol: None,
        },
        detected: detected.looked_for & mask.protocols,
        protocol: detected.protocol & mask.protocols,
        domain_pending: detected.domain_pending,
        known: known
            & OwnerLookup {
                process: mask.process,
                uid: mask.uid,
                gid: mask.gid,
                mark: mask.mark,
            },
    }
}

/// The time to within a few milliseconds, for entries that live for seconds. Reading the exact time
/// can take a microsecond, longer than checking the rules.
pub(crate) fn coarse_now() -> Instant {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        static START: std::sync::OnceLock<(Instant, Duration)> = std::sync::OnceLock::new();
        let coarse = || {
            let mut time = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `time` is valid for writing.
            let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut time) };
            (result == 0).then(|| Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
        };
        if let Some(now) = coarse() {
            let (start, since) = START.get_or_init(|| (Instant::now(), now));
            return *start + now.saturating_sub(*since);
        }
    }
    Instant::now()
}

struct CacheEntry {
    target: Arc<str>,
    info: Arc<RuleInfo>,
    expires_at: Instant,
    last_hit: Instant,
    seq: u64,
}

struct CacheState {
    min_cap: usize,
    max_cap: usize,
    current_cap: usize,
    ttl: Duration,
    dynamic_scaling: bool,
    mask: CacheKeyMask,
    entries: HashMap<RouteCacheKey, CacheEntry>,
    /// Size of `entries`, its highest `capacity()` after an insert. `capacity()` alone leaves out
    /// slots of removed entries that are not reusable yet, depending on the random hash seed.
    allocated: usize,
    order: VecDeque<(RouteCacheKey, u64)>,
    next_seq: u64,
    hits: u64,
    misses: u64,
    evict_clock: u64,
}

impl CacheState {
    fn has_healthy_reuse(&self) -> bool {
        // Refuse to grow under random one-shot miss floods (`misses >= 64 && hits * 10 < misses`),
        // and only expand when hits demonstrate real reuse (`hits >= 20% of misses`).
        if self.misses >= 64 && self.hits.saturating_mul(10) < self.misses {
            return false;
        }
        self.hits > 0 && self.hits.saturating_mul(5) >= self.misses
    }

    fn is_miss_flood(&self) -> bool {
        self.misses >= 64 && self.hits.saturating_mul(10) < self.misses
    }

    fn compact_order(&mut self) {
        self.order
            .retain(|(k, seq)| self.entries.get(k).is_some_and(|e| e.seq == *seq));
    }

    fn evict_one(&mut self, now: Instant) {
        if self.entries.is_empty() {
            return;
        }

        // Exact scan for small caches gives optimal LRU + eager expiry eviction.
        if self.entries.len() <= 64 {
            let mut victim: Option<(RouteCacheKey, bool, Instant)> = None;
            for (k, v) in &self.entries {
                let expired = v.expires_at <= now;
                let replace = match &victim {
                    None => true,
                    Some((_, v_exp, v_hit)) => {
                        (expired && !*v_exp) || (expired == *v_exp && v.last_hit < *v_hit)
                    }
                };
                if replace {
                    victim = Some((k.clone(), expired, v.last_hit));
                    if expired {
                        break;
                    }
                }
            }
            if let Some((key, _, _)) = victim {
                self.entries.remove(&key);
            }
            return;
        }

        // Amortized O(1) second-chance / clock eviction for large caches.
        let half_ttl = self.ttl / 2;
        let mut best_key: Option<RouteCacheKey> = None;
        let mut best_hit = now;
        let mut inspected = 0usize;

        while inspected < 16 {
            let Some((candidate_key, candidate_seq)) = self.order.pop_front() else {
                break;
            };
            let Some(entry) = self.entries.get(&candidate_key) else {
                continue;
            };
            if entry.seq != candidate_seq {
                continue;
            }
            inspected += 1;
            if entry.expires_at <= now {
                self.entries.remove(&candidate_key);
                return;
            }
            if entry.last_hit < best_hit || best_key.is_none() {
                best_hit = entry.last_hit;
                best_key = Some(candidate_key.clone());
            }
            if now.saturating_duration_since(entry.last_hit) >= half_ttl {
                self.entries.remove(&candidate_key);
                return;
            }
            self.order.push_back((candidate_key, candidate_seq));
        }

        if let Some(key) = best_key {
            self.entries.remove(&key);
            return;
        }

        // Fallback if `order` was unexpectedly empty: sample up to 16 entries.
        let len = self.entries.len();
        let skip = (self.evict_clock as usize) % len;
        self.evict_clock = self.evict_clock.wrapping_add(1);
        let mut fallback: Option<(RouteCacheKey, Instant)> = None;
        for (k, v) in self.entries.iter().skip(skip).take(16) {
            if v.expires_at <= now {
                let k = k.clone();
                self.entries.remove(&k);
                return;
            }
            if fallback.as_ref().is_none_or(|(_, t)| v.last_hit < *t) {
                fallback = Some((k.clone(), v.last_hit));
            }
        }
        if let Some((key, _)) = fallback {
            self.entries.remove(&key);
        }
    }
}

/// Adaptive auto-growing and auto-shrinking cache for deterministic static route decisions.
pub struct AdaptiveRouteCache {
    state: Mutex<CacheState>,
}

impl AdaptiveRouteCache {
    pub fn new(
        min_cap: usize,
        max_cap: usize,
        ttl: Duration,
        dynamic_scaling: bool,
        mask: CacheKeyMask,
    ) -> Self {
        let min_cap = min_cap.min(max_cap);
        let current_cap = if max_cap == 0 {
            0
        } else if dynamic_scaling {
            min_cap.max(1).min(max_cap)
        } else {
            max_cap
        };
        Self {
            state: Mutex::new(CacheState {
                min_cap,
                max_cap,
                current_cap,
                ttl,
                dynamic_scaling,
                mask,
                entries: HashMap::new(),
                allocated: 0,
                order: VecDeque::new(),
                next_seq: 0,
                hits: 0,
                misses: 0,
                evict_clock: 0,
            }),
        }
    }

    pub(crate) fn build_key(
        &self,
        ctx: &Context,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        owner: &Owner,
        known: OwnerLookup,
        detected: Detected,
    ) -> RouteCacheKey {
        let mask = self.state.lock().unwrap_or_else(|e| e.into_inner()).mask;
        build_key(mask, ctx, domain, ip, owner, known, detected)
    }

    pub(crate) fn get(&self, key: &RouteCacheKey, now: Instant) -> Option<(String, Arc<RuleInfo>)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get_mut(key) {
            if entry.expires_at > now {
                entry.last_hit = now;
                let res = (entry.target.to_string(), Arc::clone(&entry.info));
                state.hits = state.hits.saturating_add(1);
                return Some(res);
            }
            state.entries.remove(key);
        }
        state.misses = state.misses.saturating_add(1);
        None
    }

    pub(crate) fn insert(
        &self,
        key: RouteCacheKey,
        target: &str,
        info: Arc<RuleInfo>,
        now: Instant,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.max_cap == 0 || state.ttl.is_zero() {
            return;
        }
        let expires_at = now.checked_add(state.ttl).unwrap_or(now);

        if state.entries.contains_key(&key) {
            state.next_seq = state.next_seq.wrapping_add(1);
            let seq = state.next_seq;
            if let Some(existing) = state.entries.get_mut(&key) {
                existing.target = Arc::from(target);
                existing.info = info;
                existing.expires_at = expires_at;
                existing.last_hit = now;
                existing.seq = seq;
            }
            state.order.push_back((key, seq));
            if state.order.len() > state.entries.len().saturating_mul(2).saturating_add(64) {
                state.compact_order();
            }
            return;
        }

        if state.current_cap == 0 {
            state.current_cap = 1;
        }

        if state.entries.len() >= state.current_cap {
            if state.dynamic_scaling
                && state.current_cap < state.max_cap
                && state.has_healthy_reuse()
            {
                state.current_cap = state.current_cap.saturating_mul(2).min(state.max_cap);
            }
            if state.entries.len() >= state.current_cap {
                state.evict_one(now);
            }
        }

        state.next_seq = state.next_seq.wrapping_add(1);
        let seq = state.next_seq;
        state.order.push_back((key.clone(), seq));
        state.entries.insert(
            key,
            CacheEntry {
                target: Arc::from(target),
                info,
                expires_at,
                last_hit: now,
                seq,
            },
        );
        state.allocated = state.allocated.max(state.entries.capacity());
        if state.order.len() > state.entries.len().saturating_mul(2).saturating_add(64) {
            state.compact_order();
        }
    }

    /// Evict expired (and, under dynamic scaling, idle) entries, adjust capacity,
    /// decay hit/miss counters, and shrink backing storage if warranted.
    /// Returns `true` only when backing container capacity actually shrank.
    pub fn maintain(&self, now: Instant, idle_timeout: Duration) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.max_cap == 0 {
            return false;
        }
        let before_len = state.entries.len();
        let dynamic = state.dynamic_scaling;

        state.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                return false;
            }
            if dynamic && now.saturating_duration_since(entry.last_hit) >= idle_timeout {
                return false;
            }
            true
        });

        let mut removed = before_len - state.entries.len();

        if dynamic && (state.is_miss_flood() || state.entries.len() < state.current_cap / 4) {
            let floor = state.min_cap.max(1).min(state.max_cap);
            if state.current_cap > floor {
                state.current_cap = (state.current_cap / 2).max(floor);
            }
        }

        if state.entries.len() > state.current_cap {
            let excess = state.entries.len() - state.current_cap;
            for _ in 0..excess {
                state.evict_one(now);
            }
            removed = before_len - state.entries.len();
        }

        if removed > 0 {
            state.compact_order();
        }

        state.hits >>= 1;
        state.misses >>= 1;

        let threshold = state.entries.len().max(state.min_cap).saturating_mul(2);
        if state.allocated <= threshold {
            return false;
        }
        state.entries.shrink_to_fit();
        state.order.shrink_to_fit();
        state.allocated = state.entries.capacity();
        true
    }

    /// Return `(entries, current_cap, hits, misses)`.
    pub fn metrics(&self) -> (usize, usize, u64, u64) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            state.entries.len(),
            state.current_cap,
            state.hits,
            state.misses,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_info(target: &str) -> Arc<RuleInfo> {
        Arc::new(RuleInfo {
            kind: "DOMAIN".into(),
            payload: "example.com".into(),
            target: target.into(),
            qos: None,
        })
    }

    fn base_ctx(host: &str) -> Context {
        Context {
            host: host.into(),
            ip: None,
            source: "10.0.0.1:12345".parse().unwrap(),
            port: 443,
            inbound: "tproxy".into(),
            user: Some("alice".into()),
            user_id: Some("u1".into()),
            network: "tcp".into(),
            process: Some("/usr/bin/curl".into()),
            origin: Default::default(),
        }
    }

    fn host_key(host: &str) -> RouteCacheKey {
        RouteCacheKey {
            host: host.into(),
            dst_port: 443,
            ip: None,
            network: None,
            inbound: None,
            process: None,
            process_path: None,
            uid: None,
            source_ip: None,
            user: None,
            user_id: None,
            origin: Default::default(),
            known: Default::default(),
            detected: Default::default(),
            protocol: Default::default(),
            domain_pending: false,
        }
    }

    #[test]
    fn dynamic_grows_on_healthy_reuse() {
        let cache = AdaptiveRouteCache::new(
            4,
            32,
            Duration::from_secs(60),
            true,
            CacheKeyMask::default(),
        );
        let now = Instant::now();
        let info = dummy_info("PROXY");

        for i in 0..4 {
            let k = host_key(&format!("h{i}.example"));
            assert!(cache.get(&k, now).is_none());
            cache.insert(k, "PROXY", Arc::clone(&info), now);
        }
        assert_eq!(cache.metrics().1, 4);

        // Build healthy reuse ratio before inserting the 5th key.
        for i in 0..4 {
            let k = host_key(&format!("h{i}.example"));
            assert_eq!(cache.get(&k, now).unwrap().0, "PROXY");
        }
        let k5 = host_key("h4.example");
        assert!(cache.get(&k5, now).is_none());
        cache.insert(k5, "PROXY", Arc::clone(&info), now);

        let (len, cap, hits, misses) = cache.metrics();
        assert_eq!(len, 5);
        assert_eq!(cap, 8);
        assert_eq!(hits, 4);
        assert_eq!(misses, 5);

        // Keep growing with reuse up to max_cap=32.
        for i in 5..20 {
            let existing = host_key(&format!("h{}.example", i % 5));
            let _ = cache.get(&existing, now);
            let k = host_key(&format!("h{i}.example"));
            let _ = cache.get(&k, now);
            cache.insert(k, "PROXY", Arc::clone(&info), now);
        }
        let (_, cap, _, _) = cache.metrics();
        assert!(
            cap >= 16 && cap <= 32,
            "expected growth up to max_cap, got {cap}"
        );
    }

    #[test]
    fn refuses_to_grow_under_random_miss_flood() {
        let cache = AdaptiveRouteCache::new(
            16,
            1024,
            Duration::from_secs(60),
            true,
            CacheKeyMask::default(),
        );
        let now = Instant::now();
        let info = dummy_info("DIRECT");

        for i in 0..500 {
            let k = host_key(&format!("oneshot-{i}.example"));
            assert!(cache.get(&k, now).is_none());
            cache.insert(k, "DIRECT", Arc::clone(&info), now);
        }
        let (len, cap, hits, misses) = cache.metrics();
        assert_eq!(len, 16);
        assert_eq!(cap, 16);
        assert_eq!(hits, 0);
        assert_eq!(misses, 500);
    }

    #[test]
    fn idle_maintain_shrinks_and_releases_memory() {
        let cache = AdaptiveRouteCache::new(
            4,
            128,
            Duration::from_secs(300),
            true,
            CacheKeyMask::default(),
        );
        let t0 = Instant::now();
        let info = dummy_info("PROXY");

        let hot = host_key("h0.example");
        for i in 0..64 {
            let now = t0 + Duration::from_millis(i + 1);
            let _ = cache.get(&hot, now);
            let k = host_key(&format!("h{i}.example"));
            let _ = cache.get(&k, now);
            cache.insert(k, "PROXY", Arc::clone(&info), now);
        }
        let cap_peak = cache.metrics().1;
        assert!(cap_peak > 4, "cache should have grown, got {cap_peak}");

        // Advance past idle_timeout (but within TTL): dynamic scaling drops idle entries and shrinks.
        let t1 = t0 + Duration::from_secs(120);
        assert!(cache.maintain(t1, Duration::from_secs(60)));
        let (len, cap_after, _, _) = cache.metrics();
        assert_eq!(len, 0);
        assert!(
            cap_after < cap_peak,
            "cap {cap_after} should be < {cap_peak}"
        );

        while cache.metrics().1 > 4 {
            cache.maintain(t1, Duration::from_secs(60));
        }
        assert_eq!(cache.metrics().1, 4);
        assert!(!cache.maintain(t1, Duration::from_secs(60)));
    }

    #[test]
    fn ttl_expiry_evicts_on_get_and_maintain() {
        let cache = AdaptiveRouteCache::new(
            8,
            8,
            Duration::from_secs(10),
            false,
            CacheKeyMask::default(),
        );
        let t0 = Instant::now();
        let k1 = host_key("a.example");
        let k2 = host_key("b.example");
        cache.insert(k1.clone(), "PROXY", dummy_info("PROXY"), t0);
        cache.insert(
            k2.clone(),
            "DIRECT",
            dummy_info("DIRECT"),
            t0 + Duration::from_secs(5),
        );

        assert_eq!(
            cache.get(&k1, t0 + Duration::from_secs(9)).unwrap().0,
            "PROXY"
        );
        // At t0+10s, k1 is expired while k2 is still valid.
        assert!(cache.get(&k1, t0 + Duration::from_secs(10)).is_none());
        assert_eq!(cache.metrics().0, 1);

        // At t0+15s, k2 expires and maintain removes it without shrinking backing capacity (L1).
        assert!(!cache.maintain(t0 + Duration::from_secs(15), Duration::from_secs(100)));
        assert_eq!(cache.metrics().0, 0);
    }

    #[test]
    fn m1_decay_recovers_from_cold_flood_and_reacts_to_late_flood() {
        // Part 1: Cold-start miss flood shrinks/stays at floor, then decays so steady hits recover.
        let cache = AdaptiveRouteCache::new(
            4,
            64,
            Duration::from_secs(300),
            true,
            CacheKeyMask::default(),
        );
        let t0 = Instant::now();
        let info = dummy_info("PROXY");

        for i in 0..200u32 {
            let ti = t0 + Duration::from_millis(u64::from(i));
            let k = host_key(&format!("cold-{i}.example"));
            assert!(cache.get(&k, ti).is_none());
            cache.insert(k, "PROXY", Arc::clone(&info), ti);
        }
        assert_eq!(cache.metrics().1, 4);

        let t1 = t0 + Duration::from_secs(1);
        // Maintain decays stale misses without evicting live entries (idle_timeout > 0).
        for _ in 0..5 {
            cache.maintain(t1, Duration::from_secs(600));
        }
        assert!(cache.metrics().3 <= 10);

        // Steady hits on the 4 surviving entries now restore healthy reuse and allow growth.
        for i in 196..200u32 {
            let k = host_key(&format!("cold-{i}.example"));
            assert!(cache.get(&k, t1).is_some());
        }
        let grow_key = host_key("recover-grow.example");
        assert!(cache.get(&grow_key, t1).is_none());
        cache.insert(grow_key, "PROXY", Arc::clone(&info), t1);
        assert!(
            cache.metrics().1 > 4,
            "cache should recover and grow after decay + hits, metrics={:?}",
            cache.metrics()
        );

        // Part 2: Huge historical hits followed by sustained miss flood shrinks within a few ticks.
        let steady = AdaptiveRouteCache::new(
            4,
            64,
            Duration::from_secs(300),
            true,
            CacheKeyMask::default(),
        );
        // Seed initial 4 keys and build healthy reuse before expanding to 64.
        for i in 0..4u32 {
            let ti = t0 + Duration::from_millis(u64::from(i));
            let k = host_key(&format!("s{i}.example"));
            steady.insert(k, "PROXY", Arc::clone(&info), ti);
        }
        let hot0 = host_key("s0.example");
        for i in 4..64u32 {
            let ti = t0 + Duration::from_millis(u64::from(i));
            assert!(steady.get(&hot0, ti).is_some());
            let k = host_key(&format!("s{i}.example"));
            let _ = steady.get(&k, ti);
            steady.insert(k, "PROXY", Arc::clone(&info), ti);
        }
        let t2 = t0 + Duration::from_secs(1);
        let peak_cap = steady.metrics().1;
        assert!(peak_cap >= 32, "expected growth, got {peak_cap}");

        for _ in 0..5_000 {
            assert!(steady.get(&hot0, t2).is_some());
        }

        let mut shrank_cap = false;
        for tick in 0..12u32 {
            for j in 0..100u32 {
                let k = host_key(&format!("flood-{tick}-{j}.example"));
                let _ = steady.get(&k, t2);
            }
            steady.maintain(t2, Duration::from_secs(600));
            if steady.metrics().1 < peak_cap {
                shrank_cap = true;
                break;
            }
        }
        assert!(
            shrank_cap,
            "steady cache with huge prior hits must shrink under sustained miss flood: {:?}",
            steady.metrics()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn m2_preserves_process_case_and_non_utf8_unix_paths() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::PathBuf;

        let mask = CacheKeyMask {
            process: true,
            ..Default::default()
        };

        let ctx = base_ctx("example.com");
        let key = |name: Option<&str>, path: Option<PathBuf>| {
            let owner = Owner {
                name: name.map(str::to_owned),
                path,
                ..Default::default()
            };
            build_key(
                mask,
                &ctx,
                Some("example.com"),
                None,
                &owner,
                OwnerLookup::ALL,
                Detected::default(),
            )
        };
        let lower_path = Some(PathBuf::from("/opt/app/bin"));
        assert_ne!(
            key(Some("bin"), lower_path.clone()),
            key(Some("bin"), Some("/opt/App/bin".into()))
        );
        assert_ne!(
            key(Some("app"), lower_path.clone()),
            key(Some("App"), lower_path)
        );

        let k_raw_a = key(
            None,
            Some(PathBuf::from(OsStr::from_bytes(b"/opt/\xff/bin"))),
        );
        let k_raw_b = key(
            None,
            Some(PathBuf::from(OsStr::from_bytes(b"/opt/\xfe/bin"))),
        );
        assert_ne!(k_raw_a, k_raw_b);
        assert_eq!(k_raw_a.process_path.as_deref(), Some(&b"/opt/\xff/bin"[..]));
        assert_eq!(k_raw_b.process_path.as_deref(), Some(&b"/opt/\xfe/bin"[..]));
    }

    #[test]
    fn l1_maintain_returns_false_on_single_ttl_expiry_and_true_on_backing_shrink() {
        let cache = AdaptiveRouteCache::new(
            4,
            128,
            Duration::from_secs(10),
            false,
            CacheKeyMask::default(),
        );
        let t0 = Instant::now();
        let info = dummy_info("PROXY");

        // 1 naturally expired entry out of 64 does not shrink backing capacity -> false.
        cache.insert(host_key("exp-0.example"), "PROXY", Arc::clone(&info), t0);
        for i in 1..64u32 {
            cache.insert(
                host_key(&format!("live-{i}.example")),
                "PROXY",
                Arc::clone(&info),
                t0 + Duration::from_secs(5),
            );
        }
        assert!(!cache.maintain(t0 + Duration::from_secs(10), Duration::from_secs(600)));
        assert_eq!(cache.metrics().0, 63);

        // When all 63 remaining entries expire, backing capacity actually shrinks -> true.
        assert!(cache.maintain(t0 + Duration::from_secs(16), Duration::from_secs(600)));
        assert_eq!(cache.metrics().0, 0);
        // Once shrunk, subsequent maintain() returns false.
        assert!(!cache.maintain(t0 + Duration::from_secs(20), Duration::from_secs(600)));
    }

    #[test]
    fn key_mask_isolates_only_referenced_dimensions() {
        let ctx_a = base_ctx("Example.COM.");
        let mut ctx_b = base_ctx("example.com");
        ctx_b.network = "udp".into();
        ctx_b.inbound = "socks".into();
        ctx_b.user = Some("bob".into());
        ctx_b.user_id = Some("u2".into());
        ctx_b.source = "192.0.2.1:54321".parse().unwrap();
        let owner = |name: &str, uid| Owner {
            name: Some(name.into()),
            path: Some(format!("/usr/bin/{name}").into()),
            uid: Some(uid),
            ..Default::default()
        };
        let (owner_a, owner_b) = (owner("curl", 100), owner("wget", 200));
        let key_a = |mask| {
            build_key(
                mask,
                &ctx_a,
                Some("example.com"),
                None,
                &owner_a,
                OwnerLookup::ALL,
                Detected::default(),
            )
        };
        let key_b = |mask| {
            build_key(
                mask,
                &ctx_b,
                Some("example.com"),
                None,
                &owner_b,
                OwnerLookup::ALL,
                Detected::default(),
            )
        };

        // Empty mask: all unreferenced context differences collapse to the same key.
        let k_a = key_a(CacheKeyMask::default());
        let k_b = key_b(CacheKeyMask::default());
        assert_eq!(k_a, k_b);

        // Enabling each individual flag isolates that dimension.
        let flags = [
            CacheKeyMask {
                network: true,
                ..Default::default()
            },
            CacheKeyMask {
                inbound: true,
                ..Default::default()
            },
            CacheKeyMask {
                process: true,
                ..Default::default()
            },
            CacheKeyMask {
                uid: true,
                ..Default::default()
            },
            CacheKeyMask {
                source_ip: true,
                ..Default::default()
            },
            CacheKeyMask {
                user: true,
                ..Default::default()
            },
        ];
        for mask in flags {
            let ka = key_a(mask);
            let kb = key_b(mask);
            assert_ne!(ka, kb, "mask {mask:?} failed to isolate dimension");
        }
    }
}
