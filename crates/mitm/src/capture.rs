use crate::config::{MAX_CAPTURE_BODY_SIZE, MAX_CAPTURE_ENTRIES};
use anyhow::{Context, Result};
use base64::Engine as _;
use parking_lot::RwLock;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

const BROADCAST_CAPACITY: usize = 512;
const WRITER_QUEUE_CAPACITY: usize = 4096;
const MAX_INMEM_FRAMES_PER_EXCHANGE: usize = 2048;
/// Frames persisted per exchange. Only this many are loaded back on startup,
/// so storing more would just grow capture.db without bound.
const MAX_PERSISTED_FRAMES_PER_EXCHANGE: u64 = MAX_INMEM_FRAMES_PER_EXCHANGE as u64;
/// Queued writes committed in one SQLite transaction.
const WRITER_BATCH: usize = 256;
const PERSIST_WARN_INTERVAL: Duration = Duration::from_secs(30);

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

#[derive(Clone, Debug, Serialize, Deserialize)]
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

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    pub frame_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapturedExchange {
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
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub request_body_encoding: String,
    pub request_body_truncated: bool,
    pub response_body: Option<String>,
    pub response_body_encoding: String,
    pub response_body_truncated: bool,
    pub request_size: usize,
    pub response_size: usize,
    pub frame_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite_diff: Option<RewriteDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub error: Option<String>,
}

impl CapturedExchange {
    pub fn summary(&self) -> CaptureSummary {
        CaptureSummary {
            id: self.id,
            timestamp: self.timestamp.clone(),
            protocol: self.protocol.clone(),
            method: self.method.clone(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            url: self.url.clone(),
            status: self.status,
            duration_ms: self.duration_ms,
            mitm: self.mitm,
            rewritten: self.rewritten,
            matched_rules: self.matched_rules.clone(),
            request_size: self.request_size,
            response_size: self.response_size,
            frame_count: self.frame_count,
            metadata: self.metadata.clone(),
            error: self.error.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptureQuery {
    pub q: Option<String>,
    pub search: Option<String>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub mitm: Option<bool>,
    pub rewritten: Option<bool>,
    pub before_id: Option<u64>,
    pub limit: Option<usize>,
}

enum WriteOp {
    InsertExchange {
        started_at: i64,
        exchange: Box<CapturedExchange>,
    },
    UpdateExchange {
        id: u64,
        duration_ms: u64,
        request_size: usize,
        response_size: usize,
        protocol: Option<String>,
        metadata: Option<Value>,
        error: Option<String>,
    },
    InsertFrame(CapturedFrame),
    /// A frame beyond the persisted cap: only the counter is updated.
    CountFrame(u64),
    /// Wakes the writer so it notices a bumped clear generation.
    Clear,
    Flush(mpsc::SyncSender<()>),
}

struct QueuedOp {
    /// Clear generation the op belongs to; older generations are discarded.
    generation: u64,
    op: WriteOp,
}

/// State shared between the store and its SQLite writer thread.
#[derive(Default)]
struct WriterShared {
    /// Bumped by `clear()`. The writer wipes the database when it sees a new
    /// value, so a clear is never lost even when the queue is full.
    generation: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
    last_drop_warn_ms: AtomicU64,
}

/// Counters for captures that reached memory but not capture.db.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CapturePersistStats {
    /// Writes dropped because the writer queue was full or the writer is gone.
    pub dropped_writes: u64,
    /// SQLite statements that failed.
    pub failed_writes: u64,
}

struct InMemoryState {
    entries: VecDeque<CapturedExchange>,
    frames: HashMap<u64, Vec<CapturedFrame>>,
    frame_seq: HashMap<u64, u64>,
}

pub struct CaptureStore {
    enabled: AtomicBool,
    max_entries: usize,
    max_capture_body: usize,
    next_id: AtomicU64,
    state: RwLock<InMemoryState>,
    tx: broadcast::Sender<CaptureSummary>,
    json_tx: broadcast::Sender<String>,
    writer: Option<mpsc::SyncSender<QueuedOp>>,
    shared: Arc<WriterShared>,
}

impl CaptureStore {
    pub fn new(enabled: bool, max_entries: usize, max_capture_body: usize) -> Self {
        let max_entries = max_entries.clamp(1, MAX_CAPTURE_ENTRIES);
        let max_capture_body = max_capture_body.min(MAX_CAPTURE_BODY_SIZE);
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (json_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            enabled: AtomicBool::new(enabled),
            max_entries,
            max_capture_body,
            next_id: AtomicU64::new(1),
            state: RwLock::new(InMemoryState {
                entries: VecDeque::with_capacity(max_entries.min(1024)),
                frames: HashMap::new(),
                frame_seq: HashMap::new(),
            }),
            tx,
            json_tx,
            writer: None,
            shared: Arc::default(),
        }
    }

    /// Takes over the records of `previous`, so that a reload keeps them without capture.db.
    pub(crate) fn adopt(&self, previous: &Self) {
        let mut next = {
            let state = previous.state.read();
            InMemoryState {
                entries: state.entries.clone(),
                frames: state.frames.clone(),
                frame_seq: state.frame_seq.clone(),
            }
        };
        while next.entries.len() > self.max_entries {
            if let Some(evicted) = next.entries.pop_front() {
                next.frames.remove(&evicted.id);
                next.frame_seq.remove(&evicted.id);
            }
        }
        self.next_id
            .store(previous.next_id.load(Ordering::Relaxed), Ordering::Relaxed);
        *self.state.write() = next;
    }

    pub(crate) fn is_in_memory(&self) -> bool {
        self.writer.is_none()
    }

    pub fn open(
        enabled: bool,
        max_entries: usize,
        max_capture_body: usize,
        db_path: &Path,
    ) -> Result<Self> {
        let max_entries = max_entries.clamp(1, MAX_CAPTURE_ENTRIES);
        let max_capture_body = max_capture_body.min(MAX_CAPTURE_BODY_SIZE);
        let conn = open_capture_db(db_path)?;

        let (entries, frames, frame_seq, max_id) = load_initial_from_db(&conn, max_entries)?;

        let (op_tx, op_rx) = mpsc::sync_channel::<QueuedOp>(WRITER_QUEUE_CAPACITY);
        let retention = max_entries;
        let shared = Arc::new(WriterShared::default());
        let writer_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("calibox-capture-db".into())
            .spawn(move || run_db_writer(conn, op_rx, retention, writer_shared))
            .context("failed to spawn capture.db writer thread")?;

        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (json_tx, _) = broadcast::channel(BROADCAST_CAPACITY);

        Ok(Self {
            enabled: AtomicBool::new(enabled),
            max_entries,
            max_capture_body,
            next_id: AtomicU64::new(max_id.saturating_add(1)),
            state: RwLock::new(InMemoryState {
                entries,
                frames,
                frame_seq,
            }),
            tx,
            json_tx,
            writer: Some(op_tx),
            shared,
        })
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

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn max_capture_body(&self) -> usize {
        self.max_capture_body
    }

    pub fn len(&self) -> usize {
        self.state.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.read().entries.is_empty()
    }

    /// Writes that did not make it into capture.db since startup.
    pub fn persist_stats(&self) -> CapturePersistStats {
        CapturePersistStats {
            dropped_writes: self.shared.dropped.load(Ordering::Relaxed),
            failed_writes: self.shared.failed.load(Ordering::Relaxed),
        }
    }

    /// Queues a write without blocking the proxy path. Drops are counted and
    /// reported at most once per `PERSIST_WARN_INTERVAL`.
    fn enqueue(&self, generation: u64, op: WriteOp) {
        let Some(writer) = &self.writer else {
            return;
        };
        if writer.try_send(QueuedOp { generation, op }).is_ok() {
            return;
        }
        let dropped = self.shared.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let now = now_epoch_ms().max(0) as u64;
        let last = self.shared.last_drop_warn_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= PERSIST_WARN_INTERVAL.as_millis() as u64
            && self
                .shared
                .last_drop_warn_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                dropped,
                "capture.db writer cannot keep up; persisted captures are incomplete"
            );
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CaptureSummary> {
        self.tx.subscribe()
    }

    pub fn subscribe_json(&self) -> broadcast::Receiver<String> {
        self.json_tx.subscribe()
    }

    pub fn encode_body(&self, bytes: &[u8]) -> (Option<String>, String, bool) {
        encode_body_capped(bytes, self.max_capture_body)
    }

    pub fn encode_frame_payload(&self, bytes: &[u8]) -> (String, Option<String>) {
        let cap = bytes.len().min(self.max_capture_body.max(1));
        let slice = &bytes[..cap];
        let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
        let text_preview = extract_text_preview(slice, 256);
        (b64, text_preview)
    }

    pub fn record(&self, mut exchange: CapturedExchange) -> u64 {
        let started_at = now_epoch_ms();
        let mut summary = exchange.summary();
        let (id, persisted_exchange, generation) = {
            let mut state = self.state.write();
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            exchange.id = id;
            summary.id = id;
            while state.entries.len() >= self.max_entries {
                if let Some(evicted) = state.entries.pop_front() {
                    state.frames.remove(&evicted.id);
                    state.frame_seq.remove(&evicted.id);
                }
            }
            let cloned = self.writer.is_some().then(|| Box::new(exchange.clone()));
            state.entries.push_back(exchange);
            // Read under the state lock so it is consistent with `clear()`.
            (id, cloned, self.shared.generation.load(Ordering::Acquire))
        };
        if let Some(ex) = persisted_exchange {
            self.enqueue(
                generation,
                WriteOp::InsertExchange {
                    started_at,
                    exchange: ex,
                },
            );
        }
        if self.json_tx.receiver_count() > 0 {
            let envelope = json!({
                "type": "exchange",
                "data": &summary,
            });
            if let Ok(serialized) = serde_json::to_string(&envelope) {
                let _ = self.json_tx.send(serialized);
            }
        }
        let _ = self.tx.send(summary);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_exchange(
        &self,
        id: u64,
        duration_ms: u64,
        request_size: usize,
        response_size: usize,
        protocol: Option<String>,
        metadata: Option<Value>,
        error: Option<String>,
    ) {
        let (updated_summary, generation) = {
            let mut state = self.state.write();
            let generation = self.shared.generation.load(Ordering::Acquire);
            let summary = if let Ok(idx) = state.entries.binary_search_by_key(&id, |e| e.id) {
                let entry = &mut state.entries[idx];
                entry.duration_ms = duration_ms;
                entry.request_size = request_size;
                entry.response_size = response_size;
                if let Some(proto) = &protocol {
                    entry.protocol = proto.clone();
                    entry.scheme = proto.clone();
                }
                if let Some(meta) = &metadata {
                    entry.metadata = Some(meta.clone());
                }
                if let Some(err) = &error {
                    entry.error = Some(err.clone());
                }
                Some(entry.summary())
            } else {
                None
            };
            (summary, generation)
        };
        if updated_summary.is_some() {
            self.enqueue(
                generation,
                WriteOp::UpdateExchange {
                    id,
                    duration_ms,
                    request_size,
                    response_size,
                    protocol,
                    metadata,
                    error,
                },
            );
        }
        if let Some(summary) = updated_summary {
            if self.json_tx.receiver_count() > 0 {
                let envelope = json!({
                    "type": "exchange",
                    "data": &summary,
                });
                if let Ok(serialized) = serde_json::to_string(&envelope) {
                    let _ = self.json_tx.send(serialized);
                }
            }
            let _ = self.tx.send(summary);
        }
    }

    /// Records a frame for a live exchange and returns its sequence number.
    /// Returns 0 without recording anything once the exchange has been
    /// evicted or cleared, so long-lived connections cannot leave orphans.
    pub fn record_frame(&self, exchange_id: u64, mut frame: CapturedFrame) -> u64 {
        let (seq, generation) = {
            let mut state = self.state.write();
            let Ok(idx) = state.entries.binary_search_by_key(&exchange_id, |e| e.id) else {
                return 0;
            };
            state.entries[idx].frame_count = state.entries[idx].frame_count.saturating_add(1);
            let seq_entry = state.frame_seq.entry(exchange_id).or_insert(0);
            *seq_entry = seq_entry.saturating_add(1);
            let seq = *seq_entry;
            frame.exchange_id = exchange_id;
            frame.seq = seq;
            let vec = state.frames.entry(exchange_id).or_default();
            if vec.len() < MAX_INMEM_FRAMES_PER_EXCHANGE {
                vec.push(frame.clone());
            }
            (seq, self.shared.generation.load(Ordering::Acquire))
        };
        if self.writer.is_some() {
            let op = if seq <= MAX_PERSISTED_FRAMES_PER_EXCHANGE {
                WriteOp::InsertFrame(frame.clone())
            } else {
                WriteOp::CountFrame(exchange_id)
            };
            self.enqueue(generation, op);
        }
        if self.json_tx.receiver_count() > 0 {
            let envelope = json!({
                "type": "frame",
                "exchange_id": exchange_id,
                "data": &frame,
            });
            if let Ok(serialized) = serde_json::to_string(&envelope) {
                let _ = self.json_tx.send(serialized);
            }
        }
        seq
    }

    pub fn list(&self, query: &CaptureQuery) -> Vec<CaptureSummary> {
        let search_raw = query.search.as_deref().or(query.q.as_deref());
        let q_lower = search_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let host_lower = query
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let protocol_lower = query
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let method_lower = query
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let limit = query
            .limit
            .unwrap_or(self.max_entries)
            .min(self.max_entries);

        let state = self.state.read();
        state
            .entries
            .iter()
            .rev()
            .filter(|e| {
                if let Some(before_id) = query.before_id
                    && e.id >= before_id
                {
                    return false;
                }
                if let Some(proto) = &protocol_lower
                    && !e.protocol.eq_ignore_ascii_case(proto)
                {
                    return false;
                }
                if let Some(method) = &method_lower
                    && !e.method.eq_ignore_ascii_case(method)
                {
                    return false;
                }
                if let Some(status) = query.status
                    && e.status != status
                {
                    return false;
                }
                if let Some(mitm) = query.mitm
                    && e.mitm != mitm
                {
                    return false;
                }
                if let Some(rewritten) = query.rewritten
                    && e.rewritten != rewritten
                {
                    return false;
                }
                if let Some(h) = &host_lower
                    && !e.host.to_ascii_lowercase().contains(h.as_str())
                {
                    return false;
                }
                if let Some(q) = &q_lower {
                    let meta_hit =
                        e.metadata
                            .as_ref()
                            .and_then(Value::as_object)
                            .is_some_and(|m| {
                                ["process", "outbound", "inbound", "rule"].iter().any(|k| {
                                    m.get(*k).and_then(Value::as_str).is_some_and(|v| {
                                        v.to_ascii_lowercase().contains(q.as_str())
                                    })
                                }) || m
                                    .get("uid")
                                    .and_then(Value::as_u64)
                                    .is_some_and(|u| u.to_string().contains(q.as_str()))
                            });
                    let hit = e.url.to_ascii_lowercase().contains(q.as_str())
                        || e.host.to_ascii_lowercase().contains(q.as_str())
                        || e.method.to_ascii_lowercase().contains(q.as_str())
                        || e.protocol.to_ascii_lowercase().contains(q.as_str())
                        || (e.status > 0 && e.status.to_string().contains(q.as_str()))
                        || meta_hit
                        || e.matched_rules
                            .iter()
                            .any(|r| r.to_ascii_lowercase().contains(q.as_str()));
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .map(CapturedExchange::summary)
            .collect()
    }

    pub fn get(&self, id: u64) -> Option<CapturedExchange> {
        let state = self.state.read();
        state
            .entries
            .binary_search_by_key(&id, |e| e.id)
            .ok()
            .map(|idx| state.entries[idx].clone())
    }

    pub fn list_frames(
        &self,
        exchange_id: u64,
        offset: usize,
        limit: usize,
    ) -> Option<CaptureFramesPage> {
        let state = self.state.read();
        if state
            .entries
            .binary_search_by_key(&exchange_id, |e| e.id)
            .is_err()
        {
            return None;
        }
        let all = state
            .frames
            .get(&exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let total = all.len();
        let capped_limit = limit.min(MAX_INMEM_FRAMES_PER_EXCHANGE);
        let frames = if offset >= total || capped_limit == 0 {
            Vec::new()
        } else {
            let end = offset.saturating_add(capped_limit).min(total);
            all[offset..end].to_vec()
        };
        Some(CaptureFramesPage {
            exchange_id,
            total,
            offset,
            limit: capped_limit,
            frames,
        })
    }

    pub fn clear(&self) {
        {
            let mut state = self.state.write();
            state.entries.clear();
            state.frames.clear();
            state.frame_seq.clear();
            // Under the state lock: everything queued so far belongs to the
            // old generation and is discarded by the writer.
            self.shared.generation.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(writer) = &self.writer {
            // Best-effort wake-up only: the generation bump above is what
            // guarantees the wipe, even when the queue is full.
            let _ = writer.try_send(QueuedOp {
                generation: self.shared.generation.load(Ordering::Acquire),
                op: WriteOp::Clear,
            });
        }
    }

    /// Blocks until all queued SQLite writes have been committed.
    pub fn flush(&self) {
        if let Some(writer) = &self.writer {
            let (tx, rx) = mpsc::sync_channel(1);
            let queued = QueuedOp {
                generation: self.shared.generation.load(Ordering::Acquire),
                op: WriteOp::Flush(tx),
            };
            if writer.send(queued).is_ok() {
                let _ = rx.recv();
            }
        }
    }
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

    let encoded = base64::engine::general_purpose::STANDARD.encode(slice);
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

fn open_capture_db(db_path: &Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create capture.db dir {}", parent.display()))?;
    }
    calibox_transport::protect_database(db_path);
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS capture_exchanges (
             id INTEGER PRIMARY KEY,
             started_at INTEGER NOT NULL,
             timestamp TEXT NOT NULL,
             protocol TEXT NOT NULL,
             method TEXT NOT NULL,
             scheme TEXT NOT NULL,
             host TEXT NOT NULL,
             url TEXT NOT NULL,
             status INTEGER NOT NULL,
             duration_ms INTEGER NOT NULL,
             mitm INTEGER NOT NULL,
             rewritten INTEGER NOT NULL,
             matched_rules_json TEXT NOT NULL,
             request_headers_json TEXT NOT NULL,
             response_headers_json TEXT NOT NULL,
             request_body TEXT,
             request_body_encoding TEXT NOT NULL,
             request_body_truncated INTEGER NOT NULL,
             response_body TEXT,
             response_body_encoding TEXT NOT NULL,
             response_body_truncated INTEGER NOT NULL,
             request_size INTEGER NOT NULL,
             response_size INTEGER NOT NULL,
             error TEXT,
             rewrite_diff_json TEXT,
             metadata_json TEXT,
             frame_count INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_capture_exchanges_started_at ON capture_exchanges(started_at DESC);
         CREATE INDEX IF NOT EXISTS idx_capture_exchanges_protocol ON capture_exchanges(protocol);
         CREATE INDEX IF NOT EXISTS idx_capture_exchanges_host ON capture_exchanges(host);
         CREATE INDEX IF NOT EXISTS idx_capture_exchanges_status ON capture_exchanges(status);
         CREATE TABLE IF NOT EXISTS capture_frames (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             exchange_id INTEGER NOT NULL,
             seq INTEGER NOT NULL,
             direction TEXT NOT NULL,
             timestamp_ms INTEGER NOT NULL,
             protocol_tag TEXT NOT NULL,
             opcode TEXT,
             fin INTEGER,
             summary TEXT NOT NULL,
             length INTEGER NOT NULL,
             payload_base64 TEXT NOT NULL,
             text_preview TEXT,
             FOREIGN KEY (exchange_id) REFERENCES capture_exchanges(id) ON DELETE CASCADE
         );
         CREATE INDEX IF NOT EXISTS idx_capture_frames_exchange_seq ON capture_frames(exchange_id, seq);",
    )
    .with_context(|| format!("failed to initialize {}", db_path.display()))?;
    Ok(conn)
}

#[allow(clippy::type_complexity)]
fn load_initial_from_db(
    conn: &Connection,
    max_entries: usize,
) -> Result<(
    VecDeque<CapturedExchange>,
    HashMap<u64, Vec<CapturedFrame>>,
    HashMap<u64, u64>,
    u64,
)> {
    let max_id: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(id), 0) FROM capture_exchanges",
            [],
            |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
        )
        .unwrap_or(0);

    let mut stmt = conn.prepare(
        "SELECT id, timestamp, protocol, method, scheme, host, url, status, duration_ms,
                mitm, rewritten, matched_rules_json, request_headers_json, response_headers_json,
                request_body, request_body_encoding, request_body_truncated,
                response_body, response_body_encoding, response_body_truncated,
                request_size, response_size, error, rewrite_diff_json, metadata_json, frame_count
         FROM capture_exchanges
         ORDER BY id DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![max_entries as i64], |row| {
        let matched_json: String = row.get(11)?;
        let req_hdr_json: String = row.get(12)?;
        let resp_hdr_json: String = row.get(13)?;
        let diff_json: Option<String> = row.get(23)?;
        let meta_json: Option<String> = row.get(24)?;
        Ok(CapturedExchange {
            id: row.get::<_, i64>(0)?.max(0) as u64,
            timestamp: row.get(1)?,
            protocol: row.get(2)?,
            method: row.get(3)?,
            scheme: row.get(4)?,
            host: row.get(5)?,
            url: row.get(6)?,
            status: row.get::<_, i64>(7)?.clamp(0, u16::MAX as i64) as u16,
            duration_ms: row.get::<_, i64>(8)?.max(0) as u64,
            mitm: row.get::<_, i64>(9)? != 0,
            rewritten: row.get::<_, i64>(10)? != 0,
            matched_rules: serde_json::from_str(&matched_json).unwrap_or_default(),
            request_headers: serde_json::from_str(&req_hdr_json).unwrap_or_default(),
            response_headers: serde_json::from_str(&resp_hdr_json).unwrap_or_default(),
            request_body: row.get(14)?,
            request_body_encoding: row.get(15)?,
            request_body_truncated: row.get::<_, i64>(16)? != 0,
            response_body: row.get(17)?,
            response_body_encoding: row.get(18)?,
            response_body_truncated: row.get::<_, i64>(19)? != 0,
            request_size: row.get::<_, i64>(20)?.max(0) as usize,
            response_size: row.get::<_, i64>(21)?.max(0) as usize,
            error: row.get(22)?,
            rewrite_diff: diff_json.and_then(|s| serde_json::from_str(&s).ok()),
            metadata: meta_json.and_then(|s| serde_json::from_str(&s).ok()),
            frame_count: row.get::<_, i64>(25)?.max(0) as usize,
        })
    })?;

    let mut desc = Vec::new();
    for r in rows {
        desc.push(r?);
    }
    desc.reverse();
    let entries: VecDeque<CapturedExchange> = desc.into();

    let mut frames: HashMap<u64, Vec<CapturedFrame>> = HashMap::new();
    let mut frame_seq: HashMap<u64, u64> = HashMap::new();
    if let (Some(first), Some(last)) = (entries.front(), entries.back()) {
        let mut fstmt = conn.prepare(
            "SELECT exchange_id, seq, direction, timestamp_ms, protocol_tag, opcode, fin,
                    summary, length, payload_base64, text_preview
             FROM capture_frames
             WHERE exchange_id >= ?1 AND exchange_id <= ?2
             ORDER BY exchange_id ASC, seq ASC",
        )?;
        let frows = fstmt.query_map(params![first.id as i64, last.id as i64], |row| {
            let fin_opt: Option<i64> = row.get(6)?;
            Ok(CapturedFrame {
                exchange_id: row.get::<_, i64>(0)?.max(0) as u64,
                seq: row.get::<_, i64>(1)?.max(0) as u64,
                direction: row.get(2)?,
                timestamp_ms: row.get(3)?,
                protocol_tag: row.get(4)?,
                opcode: row.get(5)?,
                fin: fin_opt.map(|v| v != 0),
                summary: row.get(7)?,
                length: row.get::<_, i64>(8)?.max(0) as usize,
                payload_base64: row.get(9)?,
                text_preview: row.get(10)?,
            })
        })?;
        for fr in frows {
            let f = fr?;
            let entry_seq = frame_seq.entry(f.exchange_id).or_insert(0);
            if f.seq > *entry_seq {
                *entry_seq = f.seq;
            }
            let list = frames.entry(f.exchange_id).or_default();
            if list.len() < MAX_INMEM_FRAMES_PER_EXCHANGE {
                list.push(f);
            }
        }
    }

    Ok((entries, frames, frame_seq, max_id))
}

/// Counts failed SQLite statements and reports them at a bounded rate.
struct WriteFailures {
    shared: Arc<WriterShared>,
    last_warn: Option<Instant>,
}

impl WriteFailures {
    fn check<T>(&mut self, result: rusqlite::Result<T>) -> bool {
        let Err(error) = result else {
            return true;
        };
        let failed = self.shared.failed.fetch_add(1, Ordering::Relaxed) + 1;
        if self
            .last_warn
            .is_none_or(|at| at.elapsed() >= PERSIST_WARN_INTERVAL)
        {
            self.last_warn = Some(Instant::now());
            tracing::warn!(%error, failed, "capture.db write failed; persisted captures are incomplete");
        }
        false
    }
}

fn run_db_writer(
    conn: Connection,
    rx: mpsc::Receiver<QueuedOp>,
    max_entries: usize,
    shared: Arc<WriterShared>,
) {
    let mut failures = WriteFailures {
        shared: Arc::clone(&shared),
        last_warn: None,
    };
    let mut seen_generation = 0u64;
    while let Ok(first) = rx.recv() {
        // One transaction per batch instead of one implicit transaction per op.
        let in_tx = failures.check(conn.execute_batch("BEGIN"));
        let generation_before_batch = seen_generation;
        let mut acks = Vec::new();
        let mut next = Some(first);
        let mut handled = 0usize;
        while let Some(queued) = next {
            let generation = shared.generation.load(Ordering::Acquire);
            if generation != seen_generation {
                let frames = failures.check(conn.execute("DELETE FROM capture_frames", []));
                let exchanges = failures.check(conn.execute("DELETE FROM capture_exchanges", []));
                // Retry on the next op if the wipe did not go through.
                if frames && exchanges {
                    seen_generation = generation;
                }
            }
            match queued.op {
                WriteOp::Flush(ack) => acks.push(ack),
                WriteOp::Clear => {}
                // Queued before a clear: must not reappear in the database.
                _ if queued.generation != generation => {}
                op => apply_write(&conn, op, max_entries, &mut failures),
            }
            handled += 1;
            next = if handled < WRITER_BATCH {
                rx.try_recv().ok()
            } else {
                None
            };
        }
        if in_tx && !failures.check(conn.execute_batch("COMMIT")) {
            let _ = conn.execute_batch("ROLLBACK");
            // A wipe in the rolled-back batch has to be redone.
            seen_generation = generation_before_batch;
        }
        for ack in acks {
            let _ = ack.send(());
        }
    }
}

fn apply_write(conn: &Connection, op: WriteOp, max_entries: usize, failures: &mut WriteFailures) {
    match op {
        WriteOp::InsertExchange {
            started_at,
            exchange,
        } => {
            let matched_json =
                serde_json::to_string(&exchange.matched_rules).unwrap_or_else(|_| "[]".into());
            let req_hdr_json =
                serde_json::to_string(&exchange.request_headers).unwrap_or_else(|_| "[]".into());
            let resp_hdr_json =
                serde_json::to_string(&exchange.response_headers).unwrap_or_else(|_| "[]".into());
            let diff_json = exchange
                .rewrite_diff
                .as_ref()
                .and_then(|d| serde_json::to_string(d).ok());
            let meta_json = exchange
                .metadata
                .as_ref()
                .and_then(|m| serde_json::to_string(m).ok());
            failures.check(conn.execute(
                "INSERT OR REPLACE INTO capture_exchanges (
                    id, started_at, timestamp, protocol, method, scheme, host, url,
                    status, duration_ms, mitm, rewritten, matched_rules_json,
                    request_headers_json, response_headers_json,
                    request_body, request_body_encoding, request_body_truncated,
                    response_body, response_body_encoding, response_body_truncated,
                    request_size, response_size, error, rewrite_diff_json, metadata_json,
                    frame_count
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15,
                    ?16, ?17, ?18,
                    ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25, ?26, ?27
                )",
                params![
                    exchange.id as i64,
                    started_at,
                    exchange.timestamp,
                    exchange.protocol,
                    exchange.method,
                    exchange.scheme,
                    exchange.host,
                    exchange.url,
                    i64::from(exchange.status),
                    exchange.duration_ms as i64,
                    i64::from(exchange.mitm),
                    i64::from(exchange.rewritten),
                    matched_json,
                    req_hdr_json,
                    resp_hdr_json,
                    exchange.request_body,
                    exchange.request_body_encoding,
                    i64::from(exchange.request_body_truncated),
                    exchange.response_body,
                    exchange.response_body_encoding,
                    i64::from(exchange.response_body_truncated),
                    exchange.request_size as i64,
                    exchange.response_size as i64,
                    exchange.error,
                    diff_json,
                    meta_json,
                    exchange.frame_count as i64,
                ],
            ));
            // Enforce bounded retention (cascades to capture_frames).
            failures.check(conn.execute(
                "DELETE FROM capture_exchanges
                 WHERE id NOT IN (
                     SELECT id FROM capture_exchanges ORDER BY id DESC LIMIT ?1
                 )",
                params![max_entries as i64],
            ));
        }
        WriteOp::UpdateExchange {
            id,
            duration_ms,
            request_size,
            response_size,
            protocol,
            metadata,
            error,
        } => {
            let meta_json = metadata
                .as_ref()
                .and_then(|m| serde_json::to_string(m).ok());
            failures.check(conn.execute(
                "UPDATE capture_exchanges
                 SET duration_ms = ?1,
                     request_size = ?2,
                     response_size = ?3,
                     protocol = COALESCE(?4, protocol),
                     scheme = COALESCE(?4, scheme),
                     metadata_json = COALESCE(?5, metadata_json),
                     error = COALESCE(?6, error)
                 WHERE id = ?7",
                params![
                    duration_ms as i64,
                    request_size as i64,
                    response_size as i64,
                    protocol,
                    meta_json,
                    error,
                    id as i64,
                ],
            ));
        }
        WriteOp::InsertFrame(frame) => {
            failures.check(conn.execute(
                "INSERT INTO capture_frames (
                    exchange_id, seq, direction, timestamp_ms, protocol_tag,
                    opcode, fin, summary, length, payload_base64, text_preview
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    frame.exchange_id as i64,
                    frame.seq as i64,
                    frame.direction,
                    frame.timestamp_ms,
                    frame.protocol_tag,
                    frame.opcode,
                    frame.fin.map(i64::from),
                    frame.summary,
                    frame.length as i64,
                    frame.payload_base64,
                    frame.text_preview,
                ],
            ));
            failures.check(conn.execute(
                "UPDATE capture_exchanges SET frame_count = frame_count + 1 WHERE id = ?1",
                params![frame.exchange_id as i64],
            ));
        }
        WriteOp::CountFrame(exchange_id) => {
            failures.check(conn.execute(
                "UPDATE capture_exchanges SET frame_count = frame_count + 1 WHERE id = ?1",
                params![exchange_id as i64],
            ));
        }
        WriteOp::Clear | WriteOp::Flush(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_exchange(host: &str, url: &str, mitm: bool, rewritten: bool) -> CapturedExchange {
        CapturedExchange {
            id: 0,
            timestamp: now_rfc3339(),
            protocol: if mitm { "https" } else { "http" }.into(),
            method: "GET".into(),
            scheme: if mitm { "https" } else { "http" }.into(),
            host: host.into(),
            url: url.into(),
            status: 200,
            duration_ms: 12,
            mitm,
            rewritten,
            matched_rules: if rewritten {
                vec!["rule-1".into()]
            } else {
                vec![]
            },
            request_headers: vec![],
            response_headers: vec![],
            request_body: None,
            request_body_encoding: "none".into(),
            request_body_truncated: false,
            response_body: None,
            response_body_encoding: "none".into(),
            response_body_truncated: false,
            request_size: 0,
            response_size: 0,
            frame_count: 0,
            rewrite_diff: None,
            metadata: None,
            error: None,
        }
    }

    #[test]
    fn adopts_the_newest_records_of_a_memory_store() {
        let old = CaptureStore::new(true, 5, 16);
        let ids: Vec<u64> = (0..4)
            .map(|_| old.record(sample_exchange("a.test", "http://a.test/", false, false)))
            .collect();
        let new = CaptureStore::new(true, 2, 16);
        new.adopt(&old);
        assert_eq!(new.len(), 2);
        assert!(new.get(ids[0]).is_none() && new.get(ids[3]).is_some());
        let next = new.record(sample_exchange("a.test", "http://a.test/", false, false));
        assert!(next > ids[3]);
    }

    #[test]
    fn ring_buffer_eviction_and_filtering() {
        let store = CaptureStore::new(true, 3, 16);
        let id1 = store.record(sample_exchange("a.test", "http://a.test/1", false, false));
        let id2 = store.record(sample_exchange("b.test", "https://b.test/2", true, true));
        let id3 = store.record(sample_exchange("a.test", "https://a.test/3", true, false));
        let id4 = store.record(sample_exchange("c.test", "https://c.test/4", true, true));

        assert_eq!(store.len(), 3);
        assert!(store.get(id1).is_none());
        assert!(store.get(id2).is_some());
        assert!(store.get(id4).is_some());

        let all = store.list(&CaptureQuery::default());
        assert_eq!(
            all.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![id4, id3, id2]
        );

        let before = store.list(&CaptureQuery {
            before_id: Some(id4),
            limit: Some(10),
            ..Default::default()
        });
        assert_eq!(
            before.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![id3, id2]
        );

        let filtered = store.list(&CaptureQuery {
            host: Some("a.test".into()),
            mitm: Some(true),
            protocol: Some("https".into()),
            method: Some("GET".into()),
            status: Some(200),
            ..Default::default()
        });
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, id3);

        let rewritten = store.list(&CaptureQuery {
            rewritten: Some(true),
            limit: Some(1),
            ..Default::default()
        });
        assert_eq!(rewritten.len(), 1);
        assert_eq!(rewritten[0].id, id4);

        store.clear();
        assert!(store.is_empty());
    }

    #[test]
    fn sqlite_persistence_frames_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("capture.db");
        {
            let store = CaptureStore::open(true, 10, 1024, &db_path).unwrap();
            let mut ex = sample_exchange("ws.test", "wss://ws.test/chat", true, true);
            ex.protocol = "wss".into();
            ex.rewrite_diff = Some(RewriteDiff {
                original_response_body: Some("old".into()),
                rewritten_response_body: Some("new".into()),
                ..Default::default()
            });
            let id = store.record(ex);
            let (b64, txt) = store.encode_frame_payload(b"hello ws");
            store.record_frame(
                id,
                CapturedFrame {
                    exchange_id: id,
                    seq: 0,
                    direction: "c2s".into(),
                    timestamp_ms: now_epoch_ms(),
                    protocol_tag: "ws.text".into(),
                    opcode: Some("text".into()),
                    fin: Some(true),
                    summary: "WS TEXT (8 B): hello ws".into(),
                    length: 8,
                    payload_base64: b64,
                    text_preview: txt,
                },
            );
            store.flush();
        }

        // Reopen from disk and verify exchange, diff, frames, and monotonic next_id.
        let store2 = CaptureStore::open(true, 10, 1024, &db_path).unwrap();
        assert_eq!(store2.len(), 1);
        let item = store2.get(1).unwrap();
        assert_eq!(item.protocol, "wss");
        assert_eq!(item.frame_count, 1);
        assert_eq!(
            item.rewrite_diff
                .as_ref()
                .unwrap()
                .rewritten_response_body
                .as_deref(),
            Some("new")
        );
        let page = store2.list_frames(1, 0, 10).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.frames[0].protocol_tag, "ws.text");
        assert_eq!(page.frames[0].text_preview.as_deref(), Some("hello ws"));

        let next_id = store2.record(sample_exchange(
            "next.test",
            "http://next.test/",
            false,
            false,
        ));
        assert_eq!(next_id, 2);
        store2.flush();
    }

    fn sample_frame(store: &CaptureStore) -> CapturedFrame {
        let (b64, txt) = store.encode_frame_payload(b"x");
        CapturedFrame {
            exchange_id: 0,
            seq: 0,
            direction: "c2s".into(),
            timestamp_ms: now_epoch_ms(),
            protocol_tag: "ws.text".into(),
            opcode: Some("text".into()),
            fin: Some(true),
            summary: "WS TEXT (1 B): x".into(),
            length: 1,
            payload_base64: b64,
            text_preview: txt,
        }
    }

    #[test]
    fn frames_for_evicted_exchanges_are_not_kept() {
        let store = CaptureStore::new(true, 1, 64);
        let old = store.record(sample_exchange("a.test", "wss://a.test/", true, false));
        assert_eq!(store.record_frame(old, sample_frame(&store)), 1);
        let new = store.record(sample_exchange("b.test", "wss://b.test/", true, false));

        // The first connection is still alive and keeps producing frames.
        for _ in 0..10 {
            assert_eq!(store.record_frame(old, sample_frame(&store)), 0);
        }
        assert_eq!(store.record_frame(new, sample_frame(&store)), 1);
        let state = store.state.read();
        assert_eq!(state.frames.keys().copied().collect::<Vec<_>>(), [new]);
        assert_eq!(state.frame_seq.keys().copied().collect::<Vec<_>>(), [new]);
    }

    #[test]
    fn persisted_frames_per_exchange_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("capture.db");
        let store = CaptureStore::open(true, 10, 64, &db_path).unwrap();
        let id = store.record(sample_exchange("ws.test", "wss://ws.test/", true, false));
        let extra = 25;
        for _ in 0..MAX_INMEM_FRAMES_PER_EXCHANGE + extra {
            store.record_frame(id, sample_frame(&store));
            // Stay below the queue capacity so nothing is dropped.
            if store.state.read().frame_seq[&id].is_multiple_of(1024) {
                store.flush();
            }
        }
        store.flush();
        assert_eq!(store.persist_stats(), CapturePersistStats::default());

        let conn = Connection::open(&db_path).unwrap();
        let (rows, max_seq): (i64, i64) = conn
            .query_row("SELECT COUNT(*), MAX(seq) FROM capture_frames", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(rows as u64, MAX_PERSISTED_FRAMES_PER_EXCHANGE);
        assert_eq!(max_seq as u64, MAX_PERSISTED_FRAMES_PER_EXCHANGE);
        let frame_count: i64 = conn
            .query_row(
                "SELECT frame_count FROM capture_exchanges WHERE id = ?1",
                params![id as i64],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(frame_count as usize, MAX_INMEM_FRAMES_PER_EXCHANGE + extra);
    }

    #[test]
    fn clear_survives_a_full_writer_queue_and_drops_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("capture.db");
        {
            let store = CaptureStore::open(true, 50, 64, &db_path).unwrap();
            store.record(sample_exchange(
                "secret.test",
                "https://secret.test/token",
                true,
                false,
            ));
            store.flush();

            // Stall the writer thread behind an exclusive lock, then overflow its queue.
            let blocker = Connection::open(&db_path).unwrap();
            blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
            for i in 0..WRITER_QUEUE_CAPACITY + WRITER_BATCH + 64 {
                store.record(sample_exchange(
                    "busy.test",
                    &format!("https://busy.test/{i}"),
                    true,
                    false,
                ));
            }
            assert!(store.persist_stats().dropped_writes > 0);

            // The queue is still full here, so the wake-up op itself is dropped.
            store.clear();
            blocker.execute_batch("COMMIT").unwrap();
            drop(blocker);
            store.flush();
            let kept = store.record(sample_exchange(
                "after.test",
                "https://after.test/",
                true,
                false,
            ));
            store.flush();
            assert_eq!(store.list(&CaptureQuery::default()).len(), 1);
            assert_eq!(store.get(kept).unwrap().host, "after.test");
        }

        // Cleared captures must not come back after a restart.
        let reopened = CaptureStore::open(true, 50, 64, &db_path).unwrap();
        let hosts: Vec<_> = reopened
            .list(&CaptureQuery::default())
            .into_iter()
            .map(|s| s.host)
            .collect();
        assert_eq!(hosts, ["after.test"]);
    }

    #[test]
    fn failed_database_writes_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("capture.db");
        let store = CaptureStore::open(true, 10, 64, &db_path).unwrap();
        let id = store.record(sample_exchange("ws.test", "wss://ws.test/", true, false));
        store.flush();
        assert_eq!(store.persist_stats().failed_writes, 0);

        Connection::open(&db_path)
            .unwrap()
            .execute_batch("DROP TABLE capture_frames")
            .unwrap();
        store.record_frame(id, sample_frame(&store));
        store.flush();
        assert!(store.persist_stats().failed_writes > 0);
    }

    #[test]
    fn body_encoding_utf8_truncation_and_binary() {
        let store = CaptureStore::new(true, 10, 7);
        let (body, enc, trunc) = store.encode_body("你好世界".as_bytes());
        assert_eq!(enc, "utf8");
        assert!(trunc);
        assert_eq!(body.as_deref(), Some("你好"));

        let (bin, enc, trunc) = store.encode_body(&[0x00, 0x01, 0xff, 0xfe]);
        assert_eq!(enc, "base64");
        assert!(!trunc);
        assert_eq!(bin.as_deref(), Some("AAH//g=="));
    }

    #[test]
    fn store_bounds_query_limits_and_utf8_edge_truncation() {
        let clamped_low = CaptureStore::new(true, 0, 0);
        assert_eq!(clamped_low.max_entries(), 1);
        assert_eq!(clamped_low.max_capture_body(), 0);
        assert_eq!(
            clamped_low.encode_body(b"hello"),
            (None, "none".to_owned(), true)
        );

        let clamped_high = CaptureStore::new(true, usize::MAX, usize::MAX);
        assert_eq!(clamped_high.max_entries(), MAX_CAPTURE_ENTRIES);
        assert_eq!(clamped_high.max_capture_body(), MAX_CAPTURE_BODY_SIZE);

        let emoji = "🚀你好世界";
        for cap in 0..=emoji.len() {
            let store = CaptureStore::new(true, 4, cap);
            let (body, enc, trunc) = store.encode_body(emoji.as_bytes());
            assert_eq!(trunc, cap < emoji.len());
            if cap == 0 {
                assert_eq!(enc, "none");
                assert!(body.is_none());
            } else {
                assert_eq!(enc, "utf8");
                assert!(body.unwrap().len() <= cap);
            }
        }

        let store = CaptureStore::new(true, 3, 16);
        store.record(sample_exchange("a.test", "https://a.test/1", true, false));
        store.record(sample_exchange("b.test", "https://b.test/2", true, false));
        assert!(
            store
                .list(&CaptureQuery {
                    limit: Some(0),
                    ..Default::default()
                })
                .is_empty()
        );
        assert_eq!(
            store
                .list(&CaptureQuery {
                    limit: Some(usize::MAX),
                    ..Default::default()
                })
                .len(),
            2
        );
    }

    #[test]
    fn concurrent_record_preserves_strict_id_order_and_eviction() {
        use std::sync::Arc;
        let store = Arc::new(CaptureStore::new(true, 20, 64));
        let mut handles = Vec::new();
        for t in 0..4 {
            let s = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for i in 0..50 {
                    s.record(sample_exchange(
                        &format!("t{t}.test"),
                        &format!("https://t{t}.test/{i}"),
                        true,
                        false,
                    ));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(store.len(), 20);
        let list = store.list(&CaptureQuery::default());
        assert_eq!(list.len(), 20);
        let ids: Vec<u64> = list.iter().map(|s| s.id).collect();
        let expected: Vec<u64> = (181..=200).rev().collect();
        assert_eq!(ids, expected);
        for id in 181..=200 {
            assert_eq!(store.get(id).map(|e| e.id), Some(id));
        }
        assert!(store.get(180).is_none());
    }
}
