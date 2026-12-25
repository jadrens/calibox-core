use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use tokio::sync::watch;

use super::{
    decay_counters, evict_excess_entries, initial_cache_cap, is_miss_flood, should_grow,
    shrink_map_if_excess,
};

pub(crate) const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_CACHE_CAPACITY: usize = 1024;
pub(crate) const DEFAULT_MSG_CACHE_CAPACITY: usize = 2048;
pub(crate) const DEFAULT_MAX_CONCURRENT: usize = 1024;
const MAX_MSG_CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_NEGATIVE_MSG_CACHE_TTL: Duration = Duration::from_secs(60);

type InFlightResult = Option<std::result::Result<Vec<IpAddr>, String>>;

#[derive(Debug, Clone)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires_at: Instant,
    last_hit: u64,
    last_hit_at: Instant,
    seq: u64,
}

#[derive(Debug)]
struct CacheState {
    generation: u64,
    next_seq: u64,
    tick: u64,
    current_cap: usize,
    hits: u64,
    misses: u64,
    entries: HashMap<String, CacheEntry>,
    allocated: usize,
    in_flight: HashMap<String, (u64, watch::Receiver<InFlightResult>)>,
}

impl CacheState {
    fn new(current_cap: usize) -> Self {
        Self {
            generation: 0,
            next_seq: 0,
            tick: 0,
            current_cap,
            hits: 0,
            misses: 0,
            entries: HashMap::new(),
            allocated: 0,
            in_flight: HashMap::new(),
        }
    }
}

struct InFlightGuard<'a> {
    cache: &'a AnswerCache,
    key: String,
    flight_id: u64,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.cache.lock_state();
        if state
            .in_flight
            .get(&self.key)
            .is_some_and(|(id, _)| *id == self.flight_id)
        {
            state.in_flight.remove(&self.key);
        }
    }
}

/// Shared, bounded positive cache for real addresses, separate from Fake-IP leases.
///
/// Network I/O must never run while holding the cache lock. Concurrent misses for
/// the same normalized name are deduplicated via singleflight. To prevent an
/// in-flight resolution started before [`AnswerCache::flush`] from repopulating
/// stale addresses after a flush, callers should use
/// [`AnswerCache::lookup_or_resolve`], or capture [`AnswerCache::generation`]
/// before resolving and commit via [`AnswerCache::insert_for_generation`].
#[derive(Debug)]
pub(crate) struct AnswerCache {
    ttl: Duration,
    min_entries: usize,
    max_entries: usize,
    dynamic_scaling: bool,
    state: Mutex<CacheState>,
}

impl Default for AnswerCache {
    fn default() -> Self {
        Self::with_config(DEFAULT_CACHE_TTL, DEFAULT_CACHE_CAPACITY)
    }
}

impl AnswerCache {
    pub(crate) fn with_config(ttl: Duration, max_entries: usize) -> Self {
        Self::with_perf(ttl, max_entries, max_entries, false)
    }

    pub(crate) fn with_perf(
        ttl: Duration,
        min_entries: usize,
        max_entries: usize,
        dynamic_scaling: bool,
    ) -> Self {
        let min_entries = min_entries.min(max_entries);
        let current_cap = initial_cache_cap(min_entries, max_entries, dynamic_scaling);
        Self {
            ttl,
            min_entries,
            max_entries,
            dynamic_scaling,
            state: Mutex::new(CacheState::new(current_cap)),
        }
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        let state = self.lock_state();
        (
            state.entries.len(),
            state.current_cap,
            state.hits,
            state.misses,
        )
    }

    #[cfg(test)]
    pub(crate) fn get(&self, name: &str) -> Option<Vec<IpAddr>> {
        if self.max_entries == 0 {
            return None;
        }
        let key = normalize_cache_key(name)?;
        let now = Instant::now();
        let mut state = self.lock_state();
        let CacheState {
            entries,
            hits,
            misses,
            tick,
            ..
        } = &mut *state;
        if let Some(entry) = entries.get_mut(&key) {
            if entry.expires_at > now {
                *tick = tick.saturating_add(1);
                entry.last_hit = *tick;
                entry.last_hit_at = now;
                let addresses = entry.addresses.clone();
                *hits = hits.saturating_add(1);
                return Some(addresses);
            }
            entries.remove(&key);
        }
        *misses = misses.saturating_add(1);
        None
    }

    #[cfg(test)]
    pub(crate) fn insert(&self, name: &str, addresses: Vec<IpAddr>) {
        if addresses.is_empty() || self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }
        let Some(key) = normalize_cache_key(name) else {
            return;
        };
        let mut state = self.lock_state();
        self.insert_locked(&mut state, key, addresses, self.ttl);
    }

    pub(crate) fn flush(&self) {
        let mut state = self.lock_state();
        state.entries.clear();
        state.entries.shrink_to_fit();
        state.allocated = state.entries.capacity();
        state.in_flight.clear();
        state.hits = 0;
        state.misses = 0;
        if self.dynamic_scaling {
            state.current_cap = initial_cache_cap(self.min_entries, self.max_entries, true);
        }
        state.generation = state.generation.wrapping_add(1);
    }

    /// Expire stale/idle entries, adjust dynamic capacity, decay hit/miss counters,
    /// and shrink backing storage if warranted.
    /// Returns `true` only when the backing container capacity actually shrank.
    pub(crate) fn maintain(&self, idle_timeout: Duration) -> bool {
        if self.max_entries == 0 {
            return false;
        }
        let now = Instant::now();
        let mut state = self.lock_state();
        let dynamic = self.dynamic_scaling;
        state.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                return false;
            }
            if dynamic && now.saturating_duration_since(entry.last_hit_at) >= idle_timeout {
                return false;
            }
            true
        });

        if self.dynamic_scaling {
            let floor = self.min_entries.min(self.max_entries).max(1);
            let under_utilized = state.entries.len() < state.current_cap / 4;
            let flood = is_miss_flood(state.hits, state.misses);
            if (under_utilized || flood) && state.current_cap > floor {
                state.current_cap = (state.current_cap / 2).max(floor);
            }
            if state.entries.len() > state.current_cap {
                let target_len = state.current_cap;
                evict_excess_entries(&mut state.entries, target_len, |entry| {
                    (entry.last_hit, entry.expires_at, entry.seq)
                });
            }
        }

        let state = &mut *state;
        decay_counters(&mut state.hits, &mut state.misses);
        shrink_map_if_excess(&mut state.entries, &mut state.allocated)
    }

    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.lock_state().generation
    }

    #[cfg(test)]
    pub(crate) fn insert_for_generation(
        &self,
        name: &str,
        addresses: Vec<IpAddr>,
        generation: u64,
    ) -> bool {
        if addresses.is_empty() || self.max_entries == 0 || self.ttl.is_zero() {
            return false;
        }
        let Some(key) = normalize_cache_key(name) else {
            return false;
        };
        let mut state = self.lock_state();
        if state.generation != generation {
            return false;
        }
        self.insert_locked(&mut state, key, addresses, self.ttl);
        true
    }

    pub(crate) async fn lookup_or_resolve<F, Fut, E>(
        &self,
        name: &str,
        resolve: F,
    ) -> std::result::Result<Vec<IpAddr>, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::result::Result<(Vec<IpAddr>, Duration), E>>,
        E: std::fmt::Display + From<anyhow::Error>,
    {
        let Some(key) = normalize_cache_key(name) else {
            return Box::pin(resolve()).await.map(|(addresses, _)| addresses);
        };

        let (generation, flight_id, tx) = loop {
            let wait_rx = {
                let now = Instant::now();
                let mut state = self.lock_state();
                if self.max_entries > 0 {
                    let CacheState {
                        entries,
                        hits,
                        misses,
                        tick,
                        ..
                    } = &mut *state;
                    if let Some(entry) = entries.get_mut(&key) {
                        if entry.expires_at > now {
                            *tick = tick.saturating_add(1);
                            entry.last_hit = *tick;
                            entry.last_hit_at = now;
                            let addresses = entry.addresses.clone();
                            *hits = hits.saturating_add(1);
                            return Ok(addresses);
                        }
                        entries.remove(&key);
                    }
                    *misses = misses.saturating_add(1);
                }
                if let Some((_, rx)) = state.in_flight.get(&key) {
                    Some(rx.clone())
                } else {
                    let flight_id = state.next_seq;
                    state.next_seq = state.next_seq.wrapping_add(1);
                    let (tx, rx) = watch::channel(None);
                    state.in_flight.insert(key.clone(), (flight_id, rx));
                    break (state.generation, flight_id, tx);
                }
            };

            if let Some(mut rx) = wait_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref() {
                        Some(Ok(ips)) => return Ok(ips.clone()),
                        Some(Err(msg)) => return Err(anyhow::anyhow!("{msg}").into()),
                        None => continue,
                    },
                    // Leader dropped/cancelled before completing; retry loop.
                    Err(_) => continue,
                }
            }
        };

        let _guard = InFlightGuard {
            cache: self,
            key: key.clone(),
            flight_id,
        };

        // Boxed: callers would hold its size even when the answer is cached.
        match Box::pin(resolve()).await {
            Ok((addresses, answer_ttl)) => {
                let ttl = self.ttl.min(answer_ttl);
                if !addresses.is_empty() && self.max_entries > 0 && !ttl.is_zero() {
                    let mut state = self.lock_state();
                    if state.generation == generation {
                        self.insert_locked(&mut state, key, addresses.clone(), ttl);
                    }
                }
                let _ = tx.send(Some(Ok(addresses.clone())));
                Ok(addresses)
            }
            Err(err) => {
                let _ = tx.send(Some(Err(err.to_string())));
                Err(err)
            }
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn insert_locked(
        &self,
        state: &mut CacheState,
        key: String,
        addresses: Vec<IpAddr>,
        ttl: Duration,
    ) {
        if self.max_entries == 0 {
            return;
        }
        if state.current_cap == 0 {
            state.current_cap = self.min_entries.min(self.max_entries).max(1);
        }
        let now = Instant::now();
        if !state.entries.contains_key(&key) && state.entries.len() >= state.current_cap {
            state.entries.retain(|_, entry| entry.expires_at > now);
            if state.entries.len() >= state.current_cap
                && self.dynamic_scaling
                && state.current_cap < self.max_entries
                && should_grow(state.hits, state.misses)
            {
                state.current_cap = state.current_cap.saturating_mul(2).min(self.max_entries);
            }
            if state.entries.len() >= state.current_cap {
                let target_len = state.current_cap.saturating_sub(1);
                evict_excess_entries(&mut state.entries, target_len, |entry| {
                    (entry.last_hit, entry.expires_at, entry.seq)
                });
            }
        }

        state.tick = state.tick.saturating_add(1);
        let last_hit = state.tick;
        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.entries.insert(
            key,
            CacheEntry {
                addresses,
                expires_at: now.checked_add(ttl).unwrap_or(now),
                last_hit,
                last_hit_at: now,
                seq,
            },
        );
        state.allocated = state.allocated.max(state.entries.capacity());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MessageCacheKey {
    /// The outbound that carried the query. Servers can answer differently through another one.
    node: Option<std::sync::Arc<str>>,
    name: String,
    query_type: RecordType,
    query_class: DNSClass,
    checking_disabled: bool,
    dnssec_ok: bool,
}

#[derive(Debug, Clone)]
struct CachedMessage {
    message: Message,
    inserted_at: Instant,
    expires_at: Instant,
    last_hit: u64,
    last_hit_at: Instant,
    seq: u64,
}

type MsgInFlightResult = Option<std::result::Result<(Message, Instant), String>>;

#[derive(Debug)]
struct MessageCacheState {
    generation: u64,
    next_seq: u64,
    tick: u64,
    current_cap: usize,
    hits: u64,
    misses: u64,
    entries: HashMap<MessageCacheKey, CachedMessage>,
    allocated: usize,
    in_flight: HashMap<MessageCacheKey, (u64, watch::Receiver<MsgInFlightResult>)>,
}

impl MessageCacheState {
    fn new(current_cap: usize) -> Self {
        Self {
            generation: 0,
            next_seq: 0,
            tick: 0,
            current_cap,
            hits: 0,
            misses: 0,
            entries: HashMap::new(),
            allocated: 0,
            in_flight: HashMap::new(),
        }
    }
}

struct MsgInFlightGuard<'a> {
    cache: &'a MessageCache,
    key: MessageCacheKey,
    flight_id: u64,
}

impl Drop for MsgInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.cache.lock_state();
        if state
            .in_flight
            .get(&self.key)
            .is_some_and(|(id, _)| *id == self.flight_id)
        {
            state.in_flight.remove(&self.key);
        }
    }
}

/// Bounded DNS response message cache with TTL tracking, transaction ID rewriting,
/// and singleflight deduplication for upstream raw-packet exchanges.
#[derive(Debug)]
pub(crate) struct MessageCache {
    min_entries: usize,
    max_entries: usize,
    dynamic_scaling: bool,
    state: Mutex<MessageCacheState>,
}

impl Default for MessageCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MSG_CACHE_CAPACITY)
    }
}

impl MessageCache {
    pub(crate) fn with_capacity(max_entries: usize) -> Self {
        Self::with_perf(max_entries, max_entries, false)
    }

    pub(crate) fn with_perf(min_entries: usize, max_entries: usize, dynamic_scaling: bool) -> Self {
        let min_entries = min_entries.min(max_entries);
        let current_cap = initial_cache_cap(min_entries, max_entries, dynamic_scaling);
        Self {
            min_entries,
            max_entries,
            dynamic_scaling,
            state: Mutex::new(MessageCacheState::new(current_cap)),
        }
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        let state = self.lock_state();
        (
            state.entries.len(),
            state.current_cap,
            state.hits,
            state.misses,
        )
    }

    pub(crate) fn flush(&self) {
        let mut state = self.lock_state();
        state.entries.clear();
        state.entries.shrink_to_fit();
        state.allocated = state.entries.capacity();
        state.in_flight.clear();
        state.hits = 0;
        state.misses = 0;
        if self.dynamic_scaling {
            state.current_cap = initial_cache_cap(self.min_entries, self.max_entries, true);
        }
        state.generation = state.generation.wrapping_add(1);
    }

    /// Expire stale/idle entries, adjust dynamic capacity, decay hit/miss counters,
    /// and shrink backing storage if warranted.
    /// Returns `true` only when the backing container capacity actually shrank.
    pub(crate) fn maintain(&self, idle_timeout: Duration) -> bool {
        if self.max_entries == 0 {
            return false;
        }
        let now = Instant::now();
        let mut state = self.lock_state();
        let dynamic = self.dynamic_scaling;
        state.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                return false;
            }
            if dynamic && now.saturating_duration_since(entry.last_hit_at) >= idle_timeout {
                return false;
            }
            true
        });

        if self.dynamic_scaling {
            let floor = self.min_entries.min(self.max_entries).max(1);
            let under_utilized = state.entries.len() < state.current_cap / 4;
            let flood = is_miss_flood(state.hits, state.misses);
            if (under_utilized || flood) && state.current_cap > floor {
                state.current_cap = (state.current_cap / 2).max(floor);
            }
            if state.entries.len() > state.current_cap {
                let target_len = state.current_cap;
                evict_excess_entries(&mut state.entries, target_len, |entry| {
                    (entry.last_hit, entry.expires_at, entry.seq)
                });
            }
        }

        let state = &mut *state;
        decay_counters(&mut state.hits, &mut state.misses);
        shrink_map_if_excess(&mut state.entries, &mut state.allocated)
    }

    pub(crate) async fn lookup_or_exchange<F, Fut>(
        &self,
        request: &Message,
        node: Option<&std::sync::Arc<str>>,
        exchange: F,
    ) -> Result<Message>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Message>>,
    {
        let Some(key) = message_cache_key(request, node) else {
            return exchange().await;
        };

        let (generation, flight_id, tx) = loop {
            let wait_rx = {
                let now = Instant::now();
                let mut state = self.lock_state();
                if self.max_entries > 0 {
                    let MessageCacheState {
                        entries,
                        hits,
                        misses,
                        tick,
                        ..
                    } = &mut *state;
                    if let Some(entry) = entries.get_mut(&key) {
                        if entry.expires_at > now {
                            *tick = tick.saturating_add(1);
                            entry.last_hit = *tick;
                            entry.last_hit_at = now;
                            let resp = prepare_cached_response(
                                &entry.message,
                                entry.inserted_at,
                                request,
                                now,
                            );
                            *hits = hits.saturating_add(1);
                            return Ok(resp);
                        }
                        entries.remove(&key);
                    }
                    *misses = misses.saturating_add(1);
                }
                if let Some((_, rx)) = state.in_flight.get(&key) {
                    Some(rx.clone())
                } else {
                    let flight_id = state.next_seq;
                    state.next_seq = state.next_seq.wrapping_add(1);
                    let (tx, rx) = watch::channel(None);
                    state.in_flight.insert(key.clone(), (flight_id, rx));
                    break (state.generation, flight_id, tx);
                }
            };

            if let Some(mut rx) = wait_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref() {
                        Some(Ok((msg, inserted_at))) => {
                            return Ok(prepare_cached_response(
                                msg,
                                *inserted_at,
                                request,
                                Instant::now(),
                            ));
                        }
                        Some(Err(msg)) => bail!("{msg}"),
                        None => continue,
                    },
                    Err(_) => continue,
                }
            }
        };

        let _guard = MsgInFlightGuard {
            cache: self,
            key: key.clone(),
            flight_id,
        };

        match exchange().await {
            Ok(resp) => {
                let now = Instant::now();
                if self.max_entries > 0
                    && let Some(ttl) = response_cache_ttl(&resp)
                {
                    let mut state = self.lock_state();
                    if state.generation == generation {
                        self.insert_locked(&mut state, key, resp.clone(), now, ttl);
                    }
                }
                let _ = tx.send(Some(Ok((resp.clone(), now))));
                Ok(resp)
            }
            Err(err) => {
                let _ = tx.send(Some(Err(err.to_string())));
                Err(err)
            }
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, MessageCacheState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn insert_locked(
        &self,
        state: &mut MessageCacheState,
        key: MessageCacheKey,
        message: Message,
        now: Instant,
        ttl: Duration,
    ) {
        if self.max_entries == 0 {
            return;
        }
        if state.current_cap == 0 {
            state.current_cap = self.min_entries.min(self.max_entries).max(1);
        }
        if !state.entries.contains_key(&key) && state.entries.len() >= state.current_cap {
            state.entries.retain(|_, entry| entry.expires_at > now);
            if state.entries.len() >= state.current_cap
                && self.dynamic_scaling
                && state.current_cap < self.max_entries
                && should_grow(state.hits, state.misses)
            {
                state.current_cap = state.current_cap.saturating_mul(2).min(self.max_entries);
            }
            if state.entries.len() >= state.current_cap {
                let target_len = state.current_cap.saturating_sub(1);
                evict_excess_entries(&mut state.entries, target_len, |entry| {
                    (entry.last_hit, entry.expires_at, entry.seq)
                });
            }
        }

        state.tick = state.tick.saturating_add(1);
        let last_hit = state.tick;
        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.entries.insert(
            key,
            CachedMessage {
                message,
                inserted_at: now,
                expires_at: now.checked_add(ttl).unwrap_or(now),
                last_hit,
                last_hit_at: now,
                seq,
            },
        );
        state.allocated = state.allocated.max(state.entries.capacity());
    }
}

fn message_cache_key(
    request: &Message,
    node: Option<&std::sync::Arc<str>>,
) -> Option<MessageCacheKey> {
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        return None;
    }
    let query = &request.queries()[0];
    let name = normalize_cache_key(&query.name().to_ascii())?;
    Some(MessageCacheKey {
        node: node.cloned(),
        name,
        query_type: query.query_type(),
        query_class: query.query_class(),
        checking_disabled: request.checking_disabled(),
        dnssec_ok: request.extensions().as_ref().is_some_and(|e| e.dnssec_ok()),
    })
}

fn response_cache_ttl(response: &Message) -> Option<Duration> {
    if response.truncated() {
        return None;
    }
    match response.response_code() {
        ResponseCode::NoError => {
            if !response.answers().is_empty() {
                let min_ttl = response
                    .answers()
                    .iter()
                    .map(|r| u64::from(r.ttl()))
                    .min()?;
                if min_ttl == 0 {
                    return None;
                }
                return Some(Duration::from_secs(min_ttl).min(MAX_MSG_CACHE_TTL));
            }
            soa_negative_ttl(response)
        }
        ResponseCode::NXDomain => soa_negative_ttl(response),
        _ => None,
    }
}

fn soa_negative_ttl(response: &Message) -> Option<Duration> {
    let min_ttl = response
        .name_servers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::SOA(soa)) => Some(u64::from(r.ttl().min(soa.minimum()))),
            _ => None,
        })
        .min()?;
    if min_ttl == 0 {
        return None;
    }
    Some(Duration::from_secs(min_ttl).min(MAX_NEGATIVE_MSG_CACHE_TTL))
}

fn prepare_cached_response(
    cached: &Message,
    inserted_at: Instant,
    request: &Message,
    now: Instant,
) -> Message {
    let elapsed = now
        .saturating_duration_since(inserted_at)
        .as_secs()
        .min(u64::from(u32::MAX)) as u32;
    let mut msg = cached.clone();
    msg.set_id(request.id());
    msg.set_recursion_desired(request.recursion_desired());
    if let Some(q) = request.queries().first() {
        let queries = msg.queries_mut();
        queries.clear();
        queries.push(q.clone());
    }
    let adjust = |records: &mut [Record]| {
        for r in records {
            if r.record_type() != RecordType::OPT {
                r.set_ttl(r.ttl().saturating_sub(elapsed).max(1));
            }
        }
    };
    adjust(msg.answers_mut());
    adjust(msg.name_servers_mut());
    adjust(msg.additionals_mut());
    if request.extensions().is_none() {
        *msg.extensions_mut() = None;
    }
    msg
}

fn normalize_cache_key(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}
