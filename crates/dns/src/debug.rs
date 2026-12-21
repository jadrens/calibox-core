use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use serde_json::{Map, Value, json};
use tokio::sync::watch;

use super::Resolver;

pub(crate) const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_CACHE_CAPACITY: usize = 1024;
pub(crate) const DEFAULT_MSG_CACHE_CAPACITY: usize = 2048;
pub(crate) const DEFAULT_MAX_CONCURRENT: usize = 1024;
const MAX_MSG_CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_NEGATIVE_MSG_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsPerf {
    pub answer_cache_min: usize,
    pub answer_cache_max: usize,
    pub message_cache_min: usize,
    pub message_cache_max: usize,
    pub max_concurrent: usize,
    pub dynamic_scaling: bool,
}

impl Default for DnsPerf {
    fn default() -> Self {
        Self {
            answer_cache_min: DEFAULT_CACHE_CAPACITY,
            answer_cache_max: DEFAULT_CACHE_CAPACITY,
            message_cache_min: DEFAULT_MSG_CACHE_CAPACITY,
            message_cache_max: DEFAULT_MSG_CACHE_CAPACITY,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            dynamic_scaling: false,
        }
    }
}

fn initial_cache_cap(min_entries: usize, max_entries: usize, dynamic_scaling: bool) -> usize {
    if max_entries == 0 {
        0
    } else if dynamic_scaling {
        min_entries.min(max_entries).max(1)
    } else {
        max_entries
    }
}

fn is_miss_flood(hits: u64, misses: u64) -> bool {
    misses >= 64 && hits.saturating_mul(10) < misses
}

fn should_grow(hits: u64, misses: u64) -> bool {
    if is_miss_flood(hits, misses) {
        return false;
    }
    misses < 32 || (hits > 0 && hits.saturating_mul(5) >= misses)
}

impl Resolver {
    pub async fn query(&self, name: &str, kind: &str) -> Result<Value> {
        let request = build_query_packet(name, kind)?;
        let response = self.exchange(request).await?;
        parse_response_json(&response)
    }
}

fn parse_query_name(raw: &str) -> Result<Name> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("dns query name must not be empty");
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        bail!("invalid dns query name: {raw:?}");
    }
    if trimmed != "." && (trimmed.starts_with('.') || trimmed.contains("..")) {
        bail!("invalid dns query name: {raw:?}");
    }

    let mut name =
        Name::from_utf8(trimmed).with_context(|| format!("invalid dns query name: {raw:?}"))?;
    name.set_fqdn(true);
    Ok(name)
}

fn parse_record_type(raw: &str) -> Result<RecordType> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(RecordType::A);
    }

    let upper = trimmed.to_ascii_uppercase();
    let record_type = if upper.chars().all(|c| c.is_ascii_digit()) {
        let code: u16 = upper
            .parse()
            .with_context(|| format!("invalid dns query type: {raw:?}"))?;
        RecordType::from(code)
    } else {
        RecordType::from_str(&upper)
            .with_context(|| format!("unsupported dns query type: {raw:?}"))?
    };

    if matches!(
        record_type,
        RecordType::ZERO
            | RecordType::OPT
            | RecordType::AXFR
            | RecordType::IXFR
            | RecordType::Unknown(_)
    ) {
        bail!("unsupported dns query type: {raw:?}");
    }

    Ok(record_type)
}

fn build_query_packet(name: &str, kind: &str) -> Result<Vec<u8>> {
    let fqdn = parse_query_name(name)?;
    let record_type = parse_record_type(kind)?;

    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(fqdn, record_type));

    message
        .to_bytes()
        .context("failed to encode dns query packet")
}

fn parse_response_json(raw: &[u8]) -> Result<Value> {
    let message = Message::from_bytes(raw).context("failed to decode dns response packet")?;
    Ok(message_to_json(&message))
}

fn message_to_json(message: &Message) -> Value {
    let mut obj = Map::new();
    obj.insert("Status".into(), json!(u16::from(message.response_code())));
    obj.insert("TC".into(), json!(message.truncated()));
    obj.insert("RD".into(), json!(message.recursion_desired()));
    obj.insert("RA".into(), json!(message.recursion_available()));
    obj.insert("AD".into(), json!(message.authentic_data()));
    obj.insert("CD".into(), json!(message.checking_disabled()));

    let questions: Vec<Value> = message
        .queries()
        .iter()
        .map(|q| {
            json!({
                "name": fqdn_string(q.name()),
                "type": u16::from(q.query_type()),
            })
        })
        .collect();
    if !questions.is_empty() {
        obj.insert("Question".into(), Value::Array(questions));
    }

    let answers = records_to_json(message.answers());
    if !answers.is_empty() {
        obj.insert("Answer".into(), Value::Array(answers));
    }

    let authority = records_to_json(message.name_servers());
    if !authority.is_empty() {
        obj.insert("Authority".into(), Value::Array(authority));
    }

    let additional = records_to_json(message.additionals());
    if !additional.is_empty() {
        obj.insert("Additional".into(), Value::Array(additional));
    }

    Value::Object(obj)
}

fn records_to_json(records: &[Record]) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r.record_type() != RecordType::OPT)
        .map(|r| {
            json!({
                "name": fqdn_string(r.name()),
                "type": u16::from(r.record_type()),
                "TTL": r.ttl(),
                "data": r.data().map(format_rdata).unwrap_or_default(),
            })
        })
        .collect()
}

fn fqdn_string(name: &Name) -> String {
    let mut rendered = name.to_utf8();
    if !rendered.ends_with('.') {
        rendered.push('.');
    }
    rendered
}

fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(aaaa) => aaaa.0.to_string(),
        RData::CNAME(cname) => fqdn_string(&cname.0),
        RData::NS(ns) => fqdn_string(&ns.0),
        RData::PTR(ptr) => fqdn_string(&ptr.0),
        RData::MX(mx) => format!("{} {}", mx.preference(), fqdn_string(mx.exchange())),
        RData::TXT(txt) => txt.to_string(),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            fqdn_string(soa.mname()),
            fqdn_string(soa.rname()),
            soa.serial(),
            soa.refresh(),
            soa.retry(),
            soa.expire(),
            soa.minimum(),
        ),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            fqdn_string(srv.target()),
        ),
        RData::CAA(caa) => caa.to_string(),
        RData::HTTPS(https) => https.to_string(),
        RData::SVCB(svcb) => svcb.to_string(),
        other => other.to_string(),
    }
}

type InFlightResult = Option<std::result::Result<Vec<IpAddr>, String>>;

#[derive(Debug, Clone)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires_at: Instant,
    last_hit: Instant,
    seq: u64,
}

#[derive(Debug)]
struct CacheState {
    generation: u64,
    next_seq: u64,
    current_cap: usize,
    hits: u64,
    misses: u64,
    entries: HashMap<String, CacheEntry>,
    in_flight: HashMap<String, (u64, watch::Receiver<InFlightResult>)>,
}

impl CacheState {
    fn new(current_cap: usize) -> Self {
        Self {
            generation: 0,
            next_seq: 0,
            current_cap,
            hits: 0,
            misses: 0,
            entries: HashMap::new(),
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
        (state.entries.len(), state.current_cap, state.hits, state.misses)
    }

    #[cfg(test)]
    pub(crate) fn get(&self, name: &str) -> Option<Vec<IpAddr>> {
        if self.max_entries == 0 {
            return None;
        }
        let key = normalize_cache_key(name)?;
        let now = Instant::now();
        let mut state = self.lock_state();
        if let Some(entry) = state.entries.get_mut(&key) {
            if entry.expires_at > now {
                entry.last_hit = now;
                let addresses = entry.addresses.clone();
                state.hits = state.hits.saturating_add(1);
                return Some(addresses);
            }
            state.entries.remove(&key);
        }
        state.misses = state.misses.saturating_add(1);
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
        state.in_flight.clear();
        state.hits = 0;
        state.misses = 0;
        if self.dynamic_scaling {
            state.current_cap = initial_cache_cap(self.min_entries, self.max_entries, true);
        }
        state.generation = state.generation.wrapping_add(1);
    }

    pub(crate) fn maintain(&self, idle_timeout: Duration) -> bool {
        if self.max_entries == 0 {
            return false;
        }
        let now = Instant::now();
        let mut state = self.lock_state();
        let before_len = state.entries.len();
        let dynamic = self.dynamic_scaling;
        state.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                return false;
            }
            if dynamic && now.saturating_duration_since(entry.last_hit) >= idle_timeout {
                return false;
            }
            true
        });
        let mut evicted = state.entries.len() < before_len;
        let mut shrank = false;

        if self.dynamic_scaling {
            let floor = self.min_entries.max(1);
            let under_utilized = state.entries.len() < state.current_cap / 4;
            let flood = is_miss_flood(state.hits, state.misses);
            if (under_utilized || flood) && state.current_cap > floor {
                state.current_cap = (state.current_cap / 2).max(floor);
                shrank = true;
            }
            while state.entries.len() > state.current_cap {
                let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| (entry.expires_at, entry.seq))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                state.entries.remove(&oldest_key);
                evicted = true;
            }
        }

        if (evicted || shrank)
            && state.entries.capacity() > state.entries.len().saturating_mul(2) + 8
        {
            state.entries.shrink_to_fit();
        }
        evicted || shrank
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
            return resolve().await.map(|(addresses, _)| addresses);
        };

        let (generation, flight_id, tx) = loop {
            let wait_rx = {
                let now = Instant::now();
                let mut state = self.lock_state();
                if self.max_entries > 0 {
                    if let Some(entry) = state.entries.get_mut(&key) {
                        if entry.expires_at > now {
                            entry.last_hit = now;
                            let addresses = entry.addresses.clone();
                            state.hits = state.hits.saturating_add(1);
                            return Ok(addresses);
                        }
                        state.entries.remove(&key);
                    }
                    state.misses = state.misses.saturating_add(1);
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

        match resolve().await {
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
            while state.entries.len() >= state.current_cap {
                let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| (entry.expires_at, entry.seq))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                state.entries.remove(&oldest_key);
            }
        }

        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.entries.insert(
            key,
            CacheEntry {
                addresses,
                expires_at: now + ttl,
                last_hit: now,
                seq,
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MessageCacheKey {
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
    last_hit: Instant,
    seq: u64,
}

type MsgInFlightResult = Option<std::result::Result<(Message, Instant), String>>;

#[derive(Debug)]
struct MessageCacheState {
    generation: u64,
    next_seq: u64,
    current_cap: usize,
    hits: u64,
    misses: u64,
    entries: HashMap<MessageCacheKey, CachedMessage>,
    in_flight: HashMap<MessageCacheKey, (u64, watch::Receiver<MsgInFlightResult>)>,
}

impl MessageCacheState {
    fn new(current_cap: usize) -> Self {
        Self {
            generation: 0,
            next_seq: 0,
            current_cap,
            hits: 0,
            misses: 0,
            entries: HashMap::new(),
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

    pub(crate) fn with_perf(
        min_entries: usize,
        max_entries: usize,
        dynamic_scaling: bool,
    ) -> Self {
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
        (state.entries.len(), state.current_cap, state.hits, state.misses)
    }

    pub(crate) fn flush(&self) {
        let mut state = self.lock_state();
        state.entries.clear();
        state.entries.shrink_to_fit();
        state.in_flight.clear();
        state.hits = 0;
        state.misses = 0;
        if self.dynamic_scaling {
            state.current_cap = initial_cache_cap(self.min_entries, self.max_entries, true);
        }
        state.generation = state.generation.wrapping_add(1);
    }

    pub(crate) fn maintain(&self, idle_timeout: Duration) -> bool {
        if self.max_entries == 0 {
            return false;
        }
        let now = Instant::now();
        let mut state = self.lock_state();
        let before_len = state.entries.len();
        let dynamic = self.dynamic_scaling;
        state.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                return false;
            }
            if dynamic && now.saturating_duration_since(entry.last_hit) >= idle_timeout {
                return false;
            }
            true
        });
        let mut evicted = state.entries.len() < before_len;
        let mut shrank = false;

        if self.dynamic_scaling {
            let floor = self.min_entries.max(1);
            let under_utilized = state.entries.len() < state.current_cap / 4;
            let flood = is_miss_flood(state.hits, state.misses);
            if (under_utilized || flood) && state.current_cap > floor {
                state.current_cap = (state.current_cap / 2).max(floor);
                shrank = true;
            }
            while state.entries.len() > state.current_cap {
                let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| (entry.expires_at, entry.seq))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                state.entries.remove(&oldest_key);
                evicted = true;
            }
        }

        if (evicted || shrank)
            && state.entries.capacity() > state.entries.len().saturating_mul(2) + 8
        {
            state.entries.shrink_to_fit();
        }
        evicted || shrank
    }

    pub(crate) async fn lookup_or_exchange<F, Fut>(
        &self,
        request: &Message,
        exchange: F,
    ) -> Result<Message>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Message>>,
    {
        let Some(key) = message_cache_key(request) else {
            return exchange().await;
        };

        let (generation, flight_id, tx) = loop {
            let wait_rx = {
                let now = Instant::now();
                let mut state = self.lock_state();
                if self.max_entries > 0 {
                    if let Some(entry) = state.entries.get_mut(&key) {
                        if entry.expires_at > now {
                            entry.last_hit = now;
                            let resp = prepare_cached_response(entry, request, now);
                            state.hits = state.hits.saturating_add(1);
                            return Ok(resp);
                        }
                        state.entries.remove(&key);
                    }
                    state.misses = state.misses.saturating_add(1);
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
                            let entry = CachedMessage {
                                message: msg.clone(),
                                inserted_at: *inserted_at,
                                expires_at: *inserted_at,
                                last_hit: *inserted_at,
                                seq: 0,
                            };
                            return Ok(prepare_cached_response(&entry, request, Instant::now()));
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
        if !state.entries.contains_key(&key) && state.entries.len() >= state.current_cap {
            state.entries.retain(|_, entry| entry.expires_at > now);
            if state.entries.len() >= state.current_cap
                && self.dynamic_scaling
                && state.current_cap < self.max_entries
                && should_grow(state.hits, state.misses)
            {
                state.current_cap = state.current_cap.saturating_mul(2).min(self.max_entries);
            }
            while state.entries.len() >= state.current_cap {
                let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| (entry.expires_at, entry.seq))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                state.entries.remove(&oldest_key);
            }
        }

        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.entries.insert(
            key,
            CachedMessage {
                message,
                inserted_at: now,
                expires_at: now + ttl,
                last_hit: now,
                seq,
            },
        );
    }
}

fn message_cache_key(request: &Message) -> Option<MessageCacheKey> {
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        return None;
    }
    let query = &request.queries()[0];
    let name = normalize_cache_key(&query.name().to_ascii())?;
    Some(MessageCacheKey {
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

fn prepare_cached_response(entry: &CachedMessage, request: &Message, now: Instant) -> Message {
    let elapsed = now
        .saturating_duration_since(entry.inserted_at)
        .as_secs()
        .min(u64::from(u32::MAX)) as u32;
    let mut msg = entry.message.clone();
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};

    use super::*;

    #[test]
    fn query_name_validation_and_trailing_dot() {
        assert_eq!(
            parse_query_name("example.com").unwrap().to_utf8(),
            "example.com."
        );
        assert_eq!(
            parse_query_name("  Example.COM.  ").unwrap().to_utf8(),
            "example.com."
        );
        assert_eq!(parse_query_name(".").unwrap().to_utf8(), ".");

        assert!(parse_query_name("").is_err());
        assert!(parse_query_name("   ").is_err());
        assert!(parse_query_name("a..b.com").is_err());
        assert!(parse_query_name(".example.com").is_err());
        assert!(parse_query_name("bad host.com").is_err());
    }

    #[test]
    fn record_type_parsing_and_validation() {
        assert_eq!(parse_record_type("").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("  ").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("a").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("AAAA").unwrap(), RecordType::AAAA);
        assert_eq!(parse_record_type("cname").unwrap(), RecordType::CNAME);
        assert_eq!(parse_record_type("txt").unwrap(), RecordType::TXT);
        assert_eq!(parse_record_type("https").unwrap(), RecordType::HTTPS);
        assert_eq!(parse_record_type("1").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("28").unwrap(), RecordType::AAAA);

        assert!(parse_record_type("0").is_err());
        assert!(parse_record_type("OPT").is_err());
        assert!(parse_record_type("41").is_err());
        assert!(parse_record_type("AXFR").is_err());
        assert!(parse_record_type("NOT_A_TYPE").is_err());
        assert!(parse_record_type("65000").is_err());
    }

    #[test]
    fn build_query_packet_roundtrip() {
        let packet = build_query_packet("example.com", "aaaa").unwrap();
        let message = Message::from_bytes(&packet).unwrap();
        assert_eq!(message.message_type(), MessageType::Query);
        assert_eq!(message.op_code(), OpCode::Query);
        assert!(message.recursion_desired());
        assert_eq!(message.queries().len(), 1);
        assert_eq!(message.queries()[0].name().to_utf8(), "example.com.");
        assert_eq!(message.queries()[0].query_type(), RecordType::AAAA);
    }

    #[test]
    fn response_json_matches_clash_google_format_and_rdata_types() {
        let mut response = Message::new();
        response
            .set_id(42)
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError)
            .add_query(Query::query(
                Name::from_ascii("example.com.").unwrap(),
                RecordType::A,
            ));

        let owner = Name::from_ascii("example.com.").unwrap();
        response.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            120,
            RData::AAAA(AAAA("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::CNAME(CNAME(Name::from_ascii("alias.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::MX(MX::new(10, Name::from_ascii("mail.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::TXT(TXT::new(vec!["v=spf1 ~all".into()])),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::NS(NS(Name::from_ascii("ns1.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::PTR(PTR(Name::from_ascii("ptr.example.com.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::SRV(SRV::new(
                10,
                20,
                443,
                Name::from_ascii("svc.example.com.").unwrap(),
            )),
        ));
        response.add_answer(Record::from_rdata(
            owner.clone(),
            300,
            RData::CAA(CAA::new_issue(
                false,
                Some(Name::from_ascii("letsencrypt.org").unwrap()),
                Vec::new(),
            )),
        ));
        response.add_name_server(Record::from_rdata(
            owner,
            600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("admin.example.com.").unwrap(),
                2026121601,
                3600,
                900,
                1209600,
                300,
            )),
        ));
        response.add_additional(Record::from_rdata(
            Name::from_ascii("ns1.example.com.").unwrap(),
            600,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 1))),
        ));

        let wire = response.to_bytes().unwrap();
        let json = parse_response_json(&wire).unwrap();

        assert_eq!(json["Status"], 0);
        assert_eq!(json["TC"], false);
        assert_eq!(json["RD"], true);
        assert_eq!(json["RA"], true);
        assert_eq!(json["AD"], false);
        assert_eq!(json["CD"], false);

        assert_eq!(json["Question"][0]["name"], "example.com.");
        assert_eq!(json["Question"][0]["type"], 1);

        let answers = json["Answer"].as_array().unwrap();
        assert_eq!(answers.len(), 9);
        assert_eq!(answers[0]["data"], "93.184.216.34");
        assert_eq!(answers[0]["TTL"], 60);
        assert_eq!(answers[1]["data"], "2606:2800:220:1:248:1893:25c8:1946");
        assert_eq!(answers[2]["data"], "alias.example.com.");
        assert_eq!(answers[3]["data"], "10 mail.example.com.");
        assert_eq!(answers[4]["data"], "v=spf1 ~all");
        assert_eq!(answers[5]["data"], "ns1.example.com.");
        assert_eq!(answers[6]["data"], "ptr.example.com.");
        assert_eq!(answers[7]["data"], "10 20 443 svc.example.com.");
        assert_eq!(answers[8]["data"], "0 issue \"letsencrypt.org\"");

        let authority = json["Authority"].as_array().unwrap();
        assert_eq!(authority.len(), 1);
        assert_eq!(
            authority[0]["data"],
            "ns1.example.com. admin.example.com. 2026121601 3600 900 1209600 300"
        );

        let additional = json["Additional"].as_array().unwrap();
        assert_eq!(additional.len(), 1);
        assert_eq!(additional[0]["name"], "ns1.example.com.");
        assert_eq!(additional[0]["data"], "198.51.100.1");
    }

    #[test]
    fn nxdomain_omits_empty_answer_sections() {
        let mut response = Message::new();
        response
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NXDomain)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("missing.example.").unwrap(),
                RecordType::A,
            ));

        let json = parse_response_json(&response.to_bytes().unwrap()).unwrap();
        assert_eq!(json["Status"], 3);
        assert!(json.get("Answer").is_none());
        assert!(json.get("Authority").is_none());
        assert!(json.get("Additional").is_none());
    }

    #[test]
    fn answer_cache_normalizes_keys_and_ignores_empty_answers() {
        let cache = AnswerCache::default();
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];

        cache.insert("empty.example", Vec::new());
        assert!(cache.get("empty.example").is_none());

        cache.insert("Example.COM.", ips.clone());
        assert_eq!(cache.get("example.com"), Some(ips.clone()));
        assert_eq!(cache.get("  EXAMPLE.com. "), Some(ips));

        cache.flush();
        assert!(cache.get("example.com").is_none());
    }

    #[test]
    fn answer_cache_enforces_ttl_and_capacity() {
        let cache = AnswerCache::with_config(Duration::from_millis(30), 2);
        let ip1 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        let ip2 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
        let ip3 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))];

        cache.insert("a.example", ip1);
        cache.insert("b.example", ip2.clone());
        cache.insert("c.example", ip3.clone());

        assert!(cache.get("a.example").is_none());
        assert_eq!(cache.get("b.example"), Some(ip2));
        assert_eq!(cache.get("c.example"), Some(ip3));

        std::thread::sleep(Duration::from_millis(45));
        assert!(cache.get("b.example").is_none());
        assert!(cache.get("c.example").is_none());
    }

    #[test]
    fn answer_cache_flush_blocks_stale_in_flight_insert() {
        let cache = AnswerCache::default();
        let gen_before_flush = cache.generation();
        cache.flush();

        let wrote = cache.insert_for_generation(
            "stale.example",
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            gen_before_flush,
        );
        assert!(!wrote);
        assert!(cache.get("stale.example").is_none());

        let gen_after_flush = cache.generation();
        let fresh = vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))];
        assert!(cache.insert_for_generation("fresh.example", fresh.clone(), gen_after_flush));
        assert_eq!(cache.get("fresh.example"), Some(fresh));
    }

    #[tokio::test]
    async fn answer_cache_lookup_or_resolve_handles_flush_without_holding_lock() {
        let cache = Arc::new(AnswerCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let cache_bg = Arc::clone(&cache);
        let calls_bg = Arc::clone(&calls);
        let started_bg = Arc::clone(&started);
        let release_bg = Arc::clone(&release);

        let handle = tokio::spawn(async move {
            cache_bg
                .lookup_or_resolve::<_, _, anyhow::Error>("race.example.", || async move {
                    calls_bg.fetch_add(1, Ordering::SeqCst);
                    started_bg.notify_one();
                    release_bg.notified().await;
                    Ok((
                        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                        Duration::from_secs(5),
                    ))
                })
                .await
        });

        started.notified().await;
        // Flush must not deadlock while the resolver future is in flight, and
        // must prevent the stale in-flight answer from populating the cache.
        cache.flush();
        release.notify_one();

        let resolved = handle.await.unwrap().unwrap();
        assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
        assert!(cache.get("race.example").is_none());

        // Errors and empty responses must not be cached.
        let err_res = cache
            .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                bail!("upstream failed")
            })
            .await;
        assert!(err_res.is_err());
        assert!(cache.get("race.example").is_none());

        let empty_res = cache
            .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((Vec::new(), Duration::from_secs(5)))
            })
            .await
            .unwrap();
        assert!(empty_res.is_empty());
        assert!(cache.get("race.example").is_none());

        // Subsequent positive resolution populates cache and hits without re-resolving.
        let fresh = cache
            .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))],
                    Duration::from_secs(5),
                ))
            })
            .await
            .unwrap();
        assert_eq!(fresh, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        let cached = cache
            .lookup_or_resolve::<_, _, anyhow::Error>("RACE.EXAMPLE.", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))],
                    Duration::from_secs(5),
                ))
            })
            .await
            .unwrap();
        assert_eq!(cached, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn answer_cache_singleflight_deduplicates_concurrent_misses() {
        let cache = Arc::new(AnswerCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for i in 0..16 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                cache
                    .lookup_or_resolve::<_, _, anyhow::Error>("SingleFlight.Example.", || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        release.notified().await;
                        Ok((
                            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))],
                            Duration::from_secs(30),
                        ))
                    })
                    .await
                    .unwrap_or_else(|e| panic!("task {i} failed: {e}"))
            }));
        }

        started.notified().await;
        // Give follower tasks a moment to attach to the in-flight entry.
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();

        for h in handles {
            let ips = h.await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn message_cache_caches_responses_rewrites_id_and_skips_errors() {
        let cache = MessageCache::default();
        let calls = Arc::new(AtomicUsize::new(0));

        let make_req = |id: u16, name: &str| {
            let mut m = Message::new();
            m.set_id(id)
                .set_message_type(MessageType::Query)
                .set_op_code(OpCode::Query)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            m
        };

        let req1 = make_req(1001, "cached.example.");
        let calls_ref = Arc::clone(&calls);
        let resp1 = cache
            .lookup_or_exchange(&req1, || async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                let mut r = Message::new();
                r.set_id(1001)
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::NoError)
                    .add_query(Query::query(
                        Name::from_ascii("cached.example.").unwrap(),
                        RecordType::A,
                    ))
                    .add_answer(Record::from_rdata(
                        Name::from_ascii("cached.example.").unwrap(),
                        60,
                        RData::A(A(Ipv4Addr::new(198, 51, 100, 7))),
                    ));
                Ok(r)
            })
            .await
            .unwrap();
        assert_eq!(resp1.id(), 1001);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Second request with a different transaction ID hits cache and rewrites ID.
        let req2 = make_req(2002, "CACHED.EXAMPLE.");
        let calls_ref = Arc::clone(&calls);
        let resp2 = cache
            .lookup_or_exchange(&req2, || async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                bail!("should not hit upstream")
            })
            .await
            .unwrap();
        assert_eq!(resp2.id(), 2002);
        assert_eq!(resp2.answers().len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Flush invalidates cached entries.
        cache.flush();
        let req3 = make_req(3003, "cached.example.");
        let calls_ref = Arc::clone(&calls);
        let resp3 = cache
            .lookup_or_exchange(&req3, || async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                let mut r = Message::new();
                r.set_id(3003)
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::ServFail)
                    .add_query(Query::query(
                        Name::from_ascii("cached.example.").unwrap(),
                        RecordType::A,
                    ));
                Ok(r)
            })
            .await
            .unwrap();
        assert_eq!(resp3.response_code(), ResponseCode::ServFail);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // ServFail must not be cached.
        let req4 = make_req(4004, "cached.example.");
        let calls_ref = Arc::clone(&calls);
        let resp4 = cache
            .lookup_or_exchange(&req4, || async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                let mut r = Message::new();
                r.set_id(4004)
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::NoError)
                    .add_query(Query::query(
                        Name::from_ascii("cached.example.").unwrap(),
                        RecordType::A,
                    ));
                Ok(r)
            })
            .await
            .unwrap();
        assert_eq!(resp4.id(), 4004);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn answer_cache_dynamic_grow_shrink_and_zero_cap() {
        // Zero capacity skips caching while preserving singleflight deduplication.
        let zero = Arc::new(AnswerCache::with_perf(Duration::from_secs(30), 0, 0, true));
        assert_eq!(zero.stats(), (0, 0, 0, 0));
        zero.insert("zero.example", vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        assert!(zero.get("zero.example").is_none());
        assert!(!zero.maintain(Duration::from_secs(1)));

        let seq_calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let calls = Arc::clone(&seq_calls);
            zero.lookup_or_resolve::<_, _, anyhow::Error>("zero.example", || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                    Duration::from_secs(30),
                ))
            })
            .await
            .unwrap();
        }
        assert_eq!(seq_calls.load(Ordering::SeqCst), 2);
        assert_eq!(zero.stats().0, 0);

        let sf_calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&zero);
            let calls = Arc::clone(&sf_calls);
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                cache
                    .lookup_or_resolve::<_, _, anyhow::Error>("zero-sf.example", || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        release.notified().await;
                        Ok((
                            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
                            Duration::from_secs(30),
                        ))
                    })
                    .await
                    .unwrap()
            }));
        }
        started.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();
        for h in handles {
            assert_eq!(h.await.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))]);
        }
        assert_eq!(sf_calls.load(Ordering::SeqCst), 1);

        // Dynamic scaling grows on healthy reuse and shrinks on idle/flood/flush.
        let dyn_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 8, true);
        assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));
        for i in 0..2u8 {
            let name = format!("hot-{i}.example");
            dyn_cache
                .lookup_or_resolve::<_, _, anyhow::Error>(&name, || async move {
                    Ok((
                        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1))],
                        Duration::from_secs(30),
                    ))
                })
                .await
                .unwrap();
        }
        assert_eq!(dyn_cache.stats().0, 2);
        assert_eq!(dyn_cache.stats().1, 2);
        // Generate healthy hits before pushing past current_cap.
        assert!(dyn_cache.get("hot-0.example").is_some());
        assert!(dyn_cache.get("hot-1.example").is_some());
        dyn_cache
            .lookup_or_resolve::<_, _, anyhow::Error>("hot-2.example", || async {
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))],
                    Duration::from_secs(30),
                ))
            })
            .await
            .unwrap();
        let (len, cap, hits, _) = dyn_cache.stats();
        assert_eq!(len, 3);
        assert_eq!(cap, 4);
        assert_eq!(hits, 2);

        // Flush resets capacity back to min_entries.
        dyn_cache.flush();
        assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));

        // Random one-shot miss flood must not grow to max and maintain shrinks back to floor.
        let flood_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 64, true);
        for i in 0..70u32 {
            let name = format!("miss-{i}.example");
            flood_cache
                .lookup_or_resolve::<_, _, anyhow::Error>(&name, || async move {
                    Ok((
                        vec![IpAddr::V4(Ipv4Addr::new(10, 1, (i / 256) as u8, (i % 256) as u8))],
                        Duration::from_secs(30),
                    ))
                })
                .await
                .unwrap();
        }
        let (_, cap_before_maintain, hits, misses) = flood_cache.stats();
        assert_eq!(hits, 0);
        assert_eq!(misses, 70);
        assert!(cap_before_maintain < 64, "cap must not grow to max under miss flood: {cap_before_maintain}");
        assert!(flood_cache.maintain(Duration::from_secs(60)));
        let (len_after, cap_after, _, _) = flood_cache.stats();
        assert!(cap_after < cap_before_maintain);
        assert!(len_after <= cap_after);

        // Idle timeout evicts entries and halves capacity down toward min_entries.
        let idle_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 8, true);
        for i in 0..4u8 {
            idle_cache.insert(
                &format!("idle-{i}.example"),
                vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, i + 1))],
            );
        }
        assert_eq!(idle_cache.stats().1, 4);
        std::thread::sleep(Duration::from_millis(25));
        assert!(idle_cache.maintain(Duration::from_millis(10)));
        assert_eq!(idle_cache.stats().0, 0);
        assert_eq!(idle_cache.stats().1, 2);
    }

    #[tokio::test]
    async fn message_cache_dynamic_grow_shrink_and_zero_cap() {
        let make_req = |id: u16, name: &str| {
            let mut m = Message::new();
            m.set_id(id)
                .set_message_type(MessageType::Query)
                .set_op_code(OpCode::Query)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            m
        };
        let make_resp = |id: u16, name: &str, ip: Ipv4Addr| {
            let mut r = Message::new();
            r.set_id(id)
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError)
                .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A))
                .add_answer(Record::from_rdata(
                    Name::from_ascii(name).unwrap(),
                    60,
                    RData::A(A(ip)),
                ));
            r
        };

        // Zero capacity skips caching while preserving singleflight deduplication.
        let zero = Arc::new(MessageCache::with_perf(0, 0, true));
        assert_eq!(zero.stats(), (0, 0, 0, 0));
        assert!(!zero.maintain(Duration::from_secs(1)));
        let seq_calls = Arc::new(AtomicUsize::new(0));
        for id in [1u16, 2u16] {
            let req = make_req(id, "zero.example.");
            let calls = Arc::clone(&seq_calls);
            let resp = zero
                .lookup_or_exchange(&req, || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(make_resp(id, "zero.example.", Ipv4Addr::new(1, 1, 1, 1)))
                })
                .await
                .unwrap();
            assert_eq!(resp.id(), id);
        }
        assert_eq!(seq_calls.load(Ordering::SeqCst), 2);
        assert_eq!(zero.stats().0, 0);

        let sf_calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut handles = Vec::new();
        for id in 10u16..18u16 {
            let cache = Arc::clone(&zero);
            let calls = Arc::clone(&sf_calls);
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            let req = make_req(id, "zero-sf.example.");
            handles.push(tokio::spawn(async move {
                cache
                    .lookup_or_exchange(&req, || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        release.notified().await;
                        Ok(make_resp(id, "zero-sf.example.", Ipv4Addr::new(1, 0, 0, 1)))
                    })
                    .await
                    .unwrap()
            }));
        }
        started.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();
        for h in handles {
            assert_eq!(h.await.unwrap().answers().len(), 1);
        }
        assert_eq!(sf_calls.load(Ordering::SeqCst), 1);

        // Dynamic scaling grows on healthy reuse and shrinks on idle/flood/flush.
        let dyn_cache = MessageCache::with_perf(2, 8, true);
        assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));
        for i in 0..2u8 {
            let name = format!("hot-{i}.example.");
            let req = make_req(u16::from(i) + 1, &name);
            let name_owned = name.clone();
            dyn_cache
                .lookup_or_exchange(&req, || async move {
                    Ok(make_resp(
                        u16::from(i) + 1,
                        &name_owned,
                        Ipv4Addr::new(198, 51, 100, i + 1),
                    ))
                })
                .await
                .unwrap();
        }
        for i in 0..2u8 {
            let name = format!("hot-{i}.example.");
            let req = make_req(u16::from(i) + 100, &name);
            let resp = dyn_cache
                .lookup_or_exchange(&req, || async { bail!("expected cache hit") })
                .await
                .unwrap();
            assert_eq!(resp.id(), u16::from(i) + 100);
        }
        let req3 = make_req(3, "hot-2.example.");
        dyn_cache
            .lookup_or_exchange(&req3, || async {
                Ok(make_resp(3, "hot-2.example.", Ipv4Addr::new(198, 51, 100, 3)))
            })
            .await
            .unwrap();
        let (len, cap, hits, _) = dyn_cache.stats();
        assert_eq!(len, 3);
        assert_eq!(cap, 4);
        assert_eq!(hits, 2);

        // Idle timeout evicts entries and halves capacity back to min_entries.
        std::thread::sleep(Duration::from_millis(25));
        assert!(dyn_cache.maintain(Duration::from_millis(10)));
        assert_eq!(dyn_cache.stats().0, 0);
        assert_eq!(dyn_cache.stats().1, 2);

        // Random one-shot miss flood must not grow to max and maintain shrinks back to floor.
        let flood_cache = MessageCache::with_perf(2, 64, true);
        for i in 0..70u32 {
            let name = format!("miss-{i}.example.");
            let req = make_req((i + 1) as u16, &name);
            let name_owned = name.clone();
            flood_cache
                .lookup_or_exchange(&req, || async move {
                    Ok(make_resp(
                        (i + 1) as u16,
                        &name_owned,
                        Ipv4Addr::new(203, 0, (i / 256) as u8, (i % 256) as u8),
                    ))
                })
                .await
                .unwrap();
        }
        let (_, cap_before_maintain, hits, misses) = flood_cache.stats();
        assert_eq!(hits, 0);
        assert_eq!(misses, 70);
        assert!(
            cap_before_maintain < 64,
            "cap must not grow to max under miss flood: {cap_before_maintain}"
        );
        assert!(flood_cache.maintain(Duration::from_secs(60)));
        let (len_after, cap_after, _, _) = flood_cache.stats();
        assert!(cap_after < cap_before_maintain);
        assert!(len_after <= cap_after);

        // Flush clears entries and resets capacity to min_entries.
        flood_cache.flush();
        assert_eq!(flood_cache.stats(), (0, 2, 0, 0));
    }
}
