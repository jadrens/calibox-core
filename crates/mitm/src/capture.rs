mod connection;
mod db;
#[cfg(test)]
mod tests;

pub(crate) use connection::current;
pub use connection::{
    CapturedConnection, ClientEnd, ConnectionGuard, End, PacketCapture, Side, Watched,
    in_connection,
};
pub use db::CapturePersistStats;

use crate::config::{CaptureConfig, MAX_CAPTURE_BODY_SIZE, MAX_CAPTURE_ENTRIES};
use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use db::{Database, Op, Place};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

const BROADCAST_CAPACITY: usize = 512;
/// Subscribers get at most this much of a payload. The rest is in the frame list.
const MAX_BROADCAST_PAYLOAD: usize = 16 * 1024;
const MAX_FRAMES_PER_PAGE: usize = 2048;
/// Frames of one record whose content is kept.
const MAX_FRAMES: u64 = 16 * 1024;
/// All content, if it cannot be saved to a file.
const MAX_MEMORY: u64 = 16 * 1024 * 1024;
/// How often subscribers hear of the growing size of a connection.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

/// The methods of records that are not HTTP. Their sizes grow with each frame.
pub const STREAM: &str = "STREAM";
pub const DATAGRAM: &str = "DATAGRAM";

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteDiff {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_request_headers: Option<Vec<(String, String)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_request_headers: Option<Vec<(String, String)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_response_headers: Option<Vec<(String, String)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_response_headers: Option<Vec<(String, String)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_response_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_response_body: Option<String>,
}

impl RewriteDiff {
    pub fn is_empty(&self) -> bool {
        self.original_url.is_none()
            && self.rewritten_url.is_none()
            && self.original_request_headers.is_none()
            && self.rewritten_request_headers.is_none()
            && self.original_request_body.is_none()
            && self.rewritten_request_body.is_none()
            && self.original_response_headers.is_none()
            && self.rewritten_response_headers.is_none()
            && self.original_response_body.is_none()
            && self.rewritten_response_body.is_none()
    }
}

/// A frame to record.
#[derive(Clone, Debug, Default)]
pub struct NewFrame<'a> {
    pub direction: &'static str,
    pub protocol_tag: String,
    pub opcode: Option<String>,
    pub fin: Option<bool>,
    pub summary: String,
    /// The original length. `payload` can be shorter.
    pub length: usize,
    pub payload: &'a [u8],
    pub text_preview: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub exchange_id: u64,
    pub seq: u64,
    pub direction: String,
    pub timestamp_ms: i64,
    pub protocol_tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opcode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fin: Option<bool>,
    pub summary: String,
    pub length: usize,
    /// Empty in the database, which has the bytes themselves.
    #[serde(default)]
    pub payload_base64: String,
    pub text_preview: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureFramesPage {
    pub exchange_id: u64,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub frames: Vec<CapturedFrame>,
}

/// What the memory keeps of each record.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub id: u64,
    pub timestamp: String,
    pub protocol: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub url: String,
    pub status: u16,
    pub duration_ms: u64,
    pub mitm: bool,
    pub rewritten: bool,
    pub matched_rules: Vec<String>,
    pub request_size: usize,
    pub response_size: usize,
    /// All frames, also those without saved content.
    pub frame_count: usize,
    /// Bytes of content that were saved.
    pub captured_size: u64,
    /// Whether content is missing because of `max-connection-size`.
    pub limited: bool,
    pub connection: Option<CapturedConnection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CapturedDetail {
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: CapturedBody,
    pub response_body: CapturedBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite_diff: Option<RewriteDiff>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedBody {
    pub data: Option<String>,
    /// `utf8`, `base64` or `none`.
    pub encoding: String,
    pub truncated: bool,
}

impl Default for CapturedBody {
    fn default() -> Self {
        Self {
            data: None,
            encoding: "none".to_owned(),
            truncated: false,
        }
    }
}

impl CapturedBody {
    fn len(&self) -> u64 {
        self.data.as_ref().map_or(0, String::len) as u64
    }

    fn omit(&mut self) {
        if self.data.is_some() {
            *self = Self {
                truncated: true,
                ..Self::default()
            };
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CapturedExchange {
    pub summary: CaptureSummary,
    pub detail: CapturedDetail,
}

impl Serialize for CapturedExchange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Flat<'a> {
            #[serde(flatten)]
            summary: &'a CaptureSummary,
            request_headers: &'a [(String, String)],
            request_body: Option<&'a str>,
            request_body_encoding: &'a str,
            request_body_truncated: bool,
            response_headers: &'a [(String, String)],
            response_body: Option<&'a str>,
            response_body_encoding: &'a str,
            response_body_truncated: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            rewrite_diff: Option<&'a RewriteDiff>,
        }
        let detail = &self.detail;
        Flat {
            summary: &self.summary,
            request_headers: &detail.request_headers,
            request_body: detail.request_body.data.as_deref(),
            request_body_encoding: &detail.request_body.encoding,
            request_body_truncated: detail.request_body.truncated,
            response_headers: &detail.response_headers,
            response_body: detail.response_body.data.as_deref(),
            response_body_encoding: &detail.response_body.encoding,
            response_body_truncated: detail.response_body.truncated,
            rewrite_diff: detail.rewrite_diff.as_ref(),
        }
        .serialize(serializer)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptureQuery {
    pub q: Option<String>,
    pub search: Option<String>,
    /// One or more, separated by commas.
    pub protocol: Option<String>,
    pub network: Option<String>,
    /// Part of the name or the path.
    pub process: Option<String>,
    pub connection_id: Option<u64>,
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub mitm: Option<bool>,
    pub rewritten: Option<bool>,
    pub before_id: Option<u64>,
    pub limit: Option<usize>,
}

/// New values of a record. The others stay as they are.
#[derive(Clone, Debug, Default)]
pub struct Update {
    pub duration_ms: Option<u64>,
    /// Of the request and the response.
    pub sizes: Option<(usize, usize)>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    /// Added to what is there.
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureLimits {
    pub entries: usize,
    /// Of each HTTP body and each WebSocket message.
    pub body: usize,
    /// All content of a connection. 0 keeps none.
    pub connection: u64,
    /// All content.
    pub total: u64,
}

impl From<&CaptureConfig> for CaptureLimits {
    fn from(config: &CaptureConfig) -> Self {
        Self {
            entries: config.max_entries.clamp(1, MAX_CAPTURE_ENTRIES),
            body: config.max_body_size.min(MAX_CAPTURE_BODY_SIZE),
            connection: config.max_connection_size,
            total: config.max_size,
        }
    }
}

struct Entry {
    summary: CaptureSummary,
    /// Frames with saved content.
    stored: u64,
    reported: Instant,
}

#[derive(Default)]
struct State {
    /// Sorted by ID.
    entries: VecDeque<Entry>,
    /// The content of all entries.
    size: u64,
    /// The content of the open connections that have records.
    connections: HashMap<u64, u64>,
}

impl State {
    fn position(&self, id: u64) -> Option<usize> {
        self.entries
            .binary_search_by_key(&id, |entry| entry.summary.id)
            .ok()
    }

    /// Reserves space for the content of a connection.
    fn reserve(&mut self, connection: Option<u64>, want: u64, limit: u64) -> u64 {
        let used = connection.and_then(|id| self.connections.get_mut(&id));
        let allowed = want.min(limit.saturating_sub(used.as_deref().copied().unwrap_or(0)));
        if let Some(used) = used {
            *used += allowed;
        }
        self.size += allowed;
        allowed
    }

    /// Removes the oldest records above the limits. Returns the first ID that is left.
    fn evict(&mut self, limits: CaptureLimits) -> Option<u64> {
        let mut evicted = false;
        while self.entries.len() > limits.entries
            || self.size > limits.total && self.entries.len() > 1
        {
            let entry = self.entries.pop_front()?;
            self.size = self.size.saturating_sub(entry.summary.captured_size);
            evicted = true;
        }
        evicted.then(|| self.entries.front().map(|entry| entry.summary.id))?
    }
}

/// The records. A reload keeps them.
struct Records {
    next_id: AtomicU64,
    next_connection: AtomicU64,
    state: RwLock<State>,
    events: broadcast::Sender<String>,
    database: Database,
}

impl Records {
    fn open(place: Place, limits: CaptureLimits) -> Result<Self> {
        let (database, stored) = Database::open(place, limits.entries)?;
        let mut state = State::default();
        for (summary, frames) in stored {
            let Ok(mut summary) = serde_json::from_str::<CaptureSummary>(&summary) else {
                continue;
            };
            if let Some(connection) = &mut summary.connection {
                connection.ended_ms.get_or_insert_with(now_epoch_ms);
            }
            state.size += summary.captured_size;
            state.entries.push_back(Entry {
                summary,
                stored: frames,
                reported: Instant::now(),
            });
        }
        state.evict(limits);
        let last = state.entries.back().map_or(0, |entry| entry.summary.id);
        let connections = state
            .entries
            .iter()
            .filter_map(|e| e.summary.connection.as_ref());
        let last_connection = connections.map(|connection| connection.id).max();
        if let Some(first) = state.entries.front() {
            database.evict_before(first.summary.id);
            database.wake();
        }
        Ok(Self {
            next_id: AtomicU64::new(last + 1),
            next_connection: AtomicU64::new(last_connection.unwrap_or(0) + 1),
            state: RwLock::new(state),
            events: broadcast::channel(BROADCAST_CAPACITY).0,
            database,
        })
    }
}

pub struct CaptureStore {
    enabled: AtomicBool,
    limits: CaptureLimits,
    max_connection: AtomicU64,
    records: Arc<Records>,
}

impl CaptureStore {
    /// `previous` is the store before a reload, which goes on with the same records.
    pub fn open(config: &CaptureConfig, dir: &Path, previous: Option<&Self>) -> Result<Self> {
        let place = if config.persist {
            Place::File(dir.join("capture.db"))
        } else {
            Place::Temporary(dir.join("capture.tmp.db"))
        };
        let limits = CaptureLimits::from(config);
        let records = match previous.filter(|store| store.records.database.place == place) {
            Some(store) => store.records.clone(),
            None => Arc::new(Records::open(place, limits)?),
        };
        Ok(Self::with_records(config.enable, limits, records))
    }

    /// Keeps little, because everything is in the memory.
    pub fn in_memory(enabled: bool, mut limits: CaptureLimits) -> Result<Self> {
        limits.total = limits.total.min(MAX_MEMORY);
        let records = Arc::new(Records::open(Place::Memory, limits)?);
        Ok(Self::with_records(enabled, limits, records))
    }

    fn with_records(enabled: bool, limits: CaptureLimits, records: Arc<Records>) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            limits,
            max_connection: AtomicU64::new(limits.connection),
            records,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_enabled_relaxed(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn limits(&self) -> CaptureLimits {
        CaptureLimits {
            connection: self.max_connection.load(Ordering::Relaxed),
            ..self.limits
        }
    }

    /// Also applies to open connections.
    pub fn set_max_connection_size(&self, size: u64) {
        self.max_connection.store(size, Ordering::Relaxed);
    }

    pub fn max_capture_body(&self) -> usize {
        self.limits.body
    }

    pub fn len(&self) -> usize {
        self.records.state.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes of content.
    pub fn size(&self) -> u64 {
        self.records.state.read().size
    }

    pub fn persist_stats(&self) -> CapturePersistStats {
        self.records.database.stats()
    }

    pub fn subscribe_json(&self) -> broadcast::Receiver<String> {
        self.records.events.subscribe()
    }

    pub fn encode_body(&self, bytes: &[u8]) -> CapturedBody {
        let (data, encoding, truncated) = encode_body_capped(bytes, self.limits.body);
        CapturedBody {
            data,
            encoding,
            truncated,
        }
    }

    pub(crate) fn next_connection(&self) -> u64 {
        self.records.next_connection.fetch_add(1, Ordering::Relaxed)
    }

    fn publish(&self, message: impl FnOnce() -> Value) {
        if self.records.events.receiver_count() > 0 {
            let _ = self.records.events.send(message().to_string());
        }
    }

    fn publish_summary(&self, summary: &CaptureSummary) {
        self.publish(|| json!({"type": "exchange", "data": summary}));
    }

    /// Returns the ID.
    pub fn record(&self, exchange: CapturedExchange) -> u64 {
        let CapturedExchange {
            mut summary,
            mut detail,
        } = exchange;
        let limits = self.limits();
        let database = &self.records.database;
        let generation = {
            let mut state = self.records.state.write();
            summary.id = self.records.next_id.fetch_add(1, Ordering::Relaxed);
            let connection = summary.connection.as_ref().map(|connection| connection.id);
            if let Some(id) = connection {
                state.connections.entry(id).or_insert(0);
            }
            for body in [&mut detail.request_body, &mut detail.response_body] {
                let size = body.len();
                let used = connection.and_then(|id| state.connections.get(&id).copied());
                if used.unwrap_or(0).saturating_add(size) > limits.connection {
                    body.omit();
                    summary.limited |= size > 0;
                } else {
                    summary.captured_size += state.reserve(connection, size, limits.connection);
                }
            }
            state.entries.push_back(Entry {
                summary: summary.clone(),
                stored: 0,
                reported: Instant::now(),
            });
            if let Some(first) = state.evict(limits) {
                database.evict_before(first);
            }
            // Together with the state, so that it fits to `clear`.
            database.generation()
        };
        database.write(
            generation,
            Op::Insert {
                id: summary.id,
                summary: to_json(&summary),
                detail: to_json(&detail),
            },
        );
        self.publish_summary(&summary);
        summary.id
    }

    pub fn update(&self, id: u64, update: Update) {
        let database = &self.records.database;
        let (summary, generation) = {
            let mut state = self.records.state.write();
            let Some(index) = state.position(id) else {
                return;
            };
            let summary = &mut state.entries[index].summary;
            if let Some(duration) = update.duration_ms {
                summary.duration_ms = duration;
            }
            if let Some((request, response)) = update.sizes {
                (summary.request_size, summary.response_size) = (request, response);
            }
            let renamed = update.protocol.is_some() || update.host.is_some();
            if let Some(protocol) = update.protocol {
                (summary.scheme, summary.protocol) = (protocol.clone(), protocol);
            }
            if let Some(host) = update.host {
                summary.host = host;
            }
            if renamed && let Some((_, port)) = summary.url.rsplit_once(':') {
                summary.url = format!("{}://{}", summary.scheme, authority(&summary.host, port));
            }
            if let Some(added) = update.metadata {
                match &mut summary.metadata {
                    Some(Value::Object(metadata)) => metadata.extend(added),
                    metadata => *metadata = Some(Value::Object(added)),
                }
            }
            (summary.clone(), database.generation())
        };
        self.save_summary(generation, &summary);
    }

    fn save_summary(&self, generation: u64, summary: &CaptureSummary) {
        let op = Op::Summary {
            id: summary.id,
            summary: to_json(summary),
        };
        self.records.database.write(generation, op);
        self.publish_summary(summary);
    }

    pub(crate) fn close_connection(&self, id: u64, close: &str, side: Option<&str>) {
        let (summaries, generation) = {
            let mut state = self.records.state.write();
            if state.connections.remove(&id).is_none() {
                return;
            }
            let mut summaries = Vec::new();
            for entry in &mut state.entries {
                let Some(connection) = &mut entry.summary.connection else {
                    continue;
                };
                if connection.id == id {
                    connection.ended_ms = Some(now_epoch_ms());
                    connection.close = Some(close.to_owned());
                    connection.closed_by = side.map(str::to_owned);
                    summaries.push(entry.summary.clone());
                }
            }
            (summaries, self.records.database.generation())
        };
        for summary in &summaries {
            self.save_summary(generation, summary);
        }
    }

    /// Returns the position of the frame, or 0 if the record was evicted or cleared.
    pub fn record_frame(&self, exchange_id: u64, frame: NewFrame<'_>) -> u64 {
        if !self.is_enabled() {
            return 0;
        }
        let limits = self.limits();
        let database = &self.records.database;
        let (seq, saved, summary, generation) = {
            let mut state = self.records.state.write();
            let Some(index) = state.position(exchange_id) else {
                return 0;
            };
            let entry = &mut state.entries[index];
            entry.summary.frame_count += 1;
            let seq = entry.summary.frame_count as u64;
            let connection = entry.summary.connection.as_ref().map(|c| c.id);
            let room = entry.stored < MAX_FRAMES;
            let want = if room { frame.payload.len() as u64 } else { 0 };
            let allowed = state.reserve(connection, want, limits.connection);
            let entry = &mut state.entries[index];
            let summary = &mut entry.summary;
            summary.captured_size += allowed;
            let saved = room && (allowed > 0 || frame.length == 0);
            entry.stored += u64::from(saved);
            summary.limited |= allowed < frame.length as u64;
            let mut progress = None;
            if matches!(summary.method.as_str(), STREAM | DATAGRAM) {
                if frame.direction == "c2s" {
                    summary.request_size += frame.length;
                } else {
                    summary.response_size += frame.length;
                }
                if entry.reported.elapsed() >= PROGRESS_INTERVAL {
                    entry.reported = Instant::now();
                    if let Some(connection) = &summary.connection {
                        let open = now_epoch_ms() - connection.started_ms;
                        summary.duration_ms = open.max(0) as u64;
                    }
                    progress = Some(summary.clone());
                }
            }
            if let Some(first) = state.evict(limits) {
                database.evict_before(first);
            }
            let saved = saved.then_some(&frame.payload[..allowed as usize]);
            (seq, saved, progress, database.generation())
        };
        if let Some(payload) = saved {
            let mut captured = CapturedFrame {
                exchange_id,
                seq,
                direction: frame.direction.to_owned(),
                timestamp_ms: now_epoch_ms(),
                protocol_tag: frame.protocol_tag,
                opcode: frame.opcode,
                fin: frame.fin,
                summary: frame.summary,
                length: frame.length,
                payload_base64: String::new(),
                text_preview: frame
                    .text_preview
                    .or_else(|| extract_text_preview(payload, 256)),
            };
            let op = Op::Frame(Box::new(captured.clone()), payload.to_vec());
            database.write(generation, op);
            self.publish(|| {
                let shown = payload.len().min(MAX_BROADCAST_PAYLOAD);
                captured.payload_base64 = BASE64.encode(&payload[..shown]);
                json!({"type": "frame", "exchange_id": exchange_id, "data": captured})
            });
        }
        if let Some(summary) = summary {
            self.publish_summary(&summary);
        }
        seq
    }

    /// Newest first.
    pub fn list(&self, query: &CaptureQuery) -> Vec<CaptureSummary> {
        let lower = |text: &Option<String>| {
            let text = text.as_deref()?.trim();
            (!text.is_empty()).then(|| text.to_ascii_lowercase())
        };
        let search = lower(&query.search).or_else(|| lower(&query.q));
        let host = lower(&query.host);
        let process = lower(&query.process);
        let protocols = lower(&query.protocol);
        let network = lower(&query.network);
        let method = lower(&query.method);
        let limit = query.limit.unwrap_or(usize::MAX).min(self.limits.entries);
        let matches = |e: &CaptureSummary| {
            let text = |key: &str| {
                let value = e.metadata.as_ref().and_then(|m| m.get(key));
                value.and_then(Value::as_str).unwrap_or_default()
            };
            let has = |text: &str, part: &str| text.to_ascii_lowercase().contains(part);
            let connection = e.connection.as_ref();
            query.before_id.is_none_or(|id| e.id < id)
                && query.status.is_none_or(|status| e.status == status)
                && query.mitm.is_none_or(|mitm| e.mitm == mitm)
                && query
                    .rewritten
                    .is_none_or(|rewritten| e.rewritten == rewritten)
                && query
                    .connection_id
                    .is_none_or(|id| connection.is_some_and(|c| c.id == id))
                && network
                    .as_ref()
                    .is_none_or(|network| connection.is_some_and(|c| c.network == *network))
                && protocols.as_ref().is_none_or(|protocols| {
                    let mut protocols = protocols.split(',');
                    protocols.any(|protocol| e.protocol.eq_ignore_ascii_case(protocol.trim()))
                })
                && method
                    .as_ref()
                    .is_none_or(|m| e.method.eq_ignore_ascii_case(m))
                && host.as_ref().is_none_or(|host| has(&e.host, host))
                && process
                    .as_ref()
                    .is_none_or(|p| has(text("process"), p) || has(text("process_path"), p))
                && search.as_ref().is_none_or(|q| {
                    has(&e.url, q)
                        || has(&e.host, q)
                        || has(&e.method, q)
                        || has(&e.protocol, q)
                        || e.status > 0 && e.status.to_string().contains(q.as_str())
                        || e.matched_rules.iter().any(|rule| has(rule, q))
                        || connection.is_some_and(|c| has(&c.source, q) || has(&c.destination, q))
                        || SEARCHED.iter().any(|key| has(text(key), q))
                        || e.metadata
                            .as_ref()
                            .and_then(|m| m.get("uid")?.as_u64())
                            .is_some_and(|uid| uid.to_string() == *q)
                })
        };
        let state = self.records.state.read();
        let entries = state.entries.iter().rev().map(|entry| &entry.summary);
        entries
            .filter(|e| matches(e))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Reads the database.
    pub fn get(&self, id: u64) -> Option<CapturedExchange> {
        let summary = {
            let state = self.records.state.read();
            state.entries[state.position(id)?].summary.clone()
        };
        let detail = self.records.database.read(move |conn| {
            let query = "SELECT detail FROM capture_exchanges WHERE id = ?1";
            conn.query_row(query, [id as i64], |row| row.get::<_, String>(0))
        });
        Some(CapturedExchange {
            summary,
            detail: detail
                .and_then(|detail| serde_json::from_str(&detail).ok())
                .unwrap_or_default(),
        })
    }

    /// Reads the database.
    pub fn list_frames(&self, id: u64, offset: usize, limit: usize) -> Option<CaptureFramesPage> {
        let total = {
            let state = self.records.state.read();
            state.entries[state.position(id)?].stored as usize
        };
        let limit = limit.min(MAX_FRAMES_PER_PAGE);
        let frames = self.records.database.read(move |conn| {
            let mut query = conn.prepare_cached(
                "SELECT frame, payload FROM capture_frames WHERE exchange_id = ?1
                 ORDER BY seq LIMIT ?2 OFFSET ?3",
            )?;
            let rows = query.query_map([id as i64, limit as i64, offset as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        });
        let frames = frames.unwrap_or_default().into_iter();
        Some(CaptureFramesPage {
            exchange_id: id,
            total,
            offset,
            limit,
            frames: frames
                .filter_map(|(frame, payload)| {
                    let mut frame: CapturedFrame = serde_json::from_str(&frame).ok()?;
                    frame.payload_base64 = BASE64.encode(payload);
                    Some(frame)
                })
                .collect(),
        })
    }

    pub fn clear(&self) {
        let mut state = self.records.state.write();
        *state = State::default();
        // Together with the state: everything queued so far is discarded.
        self.records.database.clear();
        self.records.database.wake();
    }

    /// Waits for the queued writes.
    pub fn flush(&self) {
        self.records.database.read(|_| Ok(()));
    }
}

pub(crate) fn authority(host: &str, port: impl std::fmt::Display) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The fields of the metadata that a search looks at.
const SEARCHED: [&str; 11] = [
    "process",
    "process_path",
    "inbound",
    "outbound",
    "rule",
    "user",
    "sni",
    "protocol",
    "query",
    "destination_ip",
    "as_name",
];

fn to_json(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

pub fn encode_body_capped(bytes: &[u8], max_capture_body: usize) -> (Option<String>, String, bool) {
    if bytes.is_empty() {
        return (None, "none".to_owned(), false);
    }
    let truncated = bytes.len() > max_capture_body;
    let cap = bytes.len().min(max_capture_body);
    let slice = &bytes[..cap];

    if max_capture_body == 0 {
        return (None, "none".to_owned(), true);
    }

    // Handle UTF-8 boundary cleanly when truncated.
    let utf8_candidate = match std::str::from_utf8(slice) {
        Ok(s) => Some(s),
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&slice[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    if let Some(text) = utf8_candidate {
        let is_text = !text
            .bytes()
            .any(|b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')));
        if is_text {
            return (Some(text.to_owned()), "utf8".to_owned(), truncated);
        }
    }

    let encoded = BASE64.encode(slice);
    (Some(encoded), "base64".to_owned(), truncated)
}

pub fn extract_text_preview(bytes: &[u8], max_chars: usize) -> Option<String> {
    if bytes.is_empty() || max_chars == 0 {
        return None;
    }
    let slice = &bytes[..bytes.len().min(max_chars * 4)];
    let utf8 = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&slice[..e.valid_up_to()]).ok()?,
        Err(_) => return None,
    };
    let printable = utf8
        .bytes()
        .all(|b| b == b'\t' || b == b'\n' || b == b'\r' || b >= 0x20);
    if !printable {
        return None;
    }
    let mut out: String = utf8.chars().take(max_chars).collect();
    if utf8.chars().count() > max_chars || bytes.len() > slice.len() {
        out.push_str("...");
    }
    Some(out)
}
