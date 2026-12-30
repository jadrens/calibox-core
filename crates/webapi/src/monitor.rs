use std::convert::Infallible;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::time::{MissedTickBehavior, timeout};
use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::dynamic_filter_fn;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

const LOG_CHANNEL_CAPACITY: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1024;
const MAX_FIELD_BYTES: usize = 256;
const MEMORY_INTERVAL: Duration = Duration::from_secs(1);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const WS_MAX_MESSAGE_BYTES: usize = 64 * 1024;

const ALLOWED_FIELDS: &[&str] = &[
    "addr",
    "bytes",
    "code",
    "conn_id",
    "delay_ms",
    "dns",
    "domain",
    "down",
    "dst",
    "duration_ms",
    "group",
    "host",
    "id",
    "iface",
    "inbound",
    "ip",
    "kind",
    "latency_ms",
    "local",
    "method",
    "mode",
    "net",
    "network",
    "outbound",
    "peer",
    "port",
    "proto",
    "protocol",
    "proxy",
    "reason",
    "remote",
    "route",
    "rule",
    "src",
    "stage",
    "status",
    "target",
    "tun",
    "up",
];

const SENSITIVE_KEYS: &[&str] = &[
    "access-token",
    "access_token",
    "api-key",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "carry-password",
    "cookie",
    "mldsa65-seed",
    "obfs-password",
    "obfs_password",
    "passwd",
    "password",
    "preshared-key",
    "preshared_key",
    "private-key",
    "private_key",
    "psk",
    "psks",
    "secret",
    "short-password",
    "sudoku-credential",
    "sudoku-key",
    "sudoku_credential",
    "sudoku_key",
    "token",
    "via-password",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LogLevel {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    Silent = 4,
}

impl LogLevel {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Debug,
            1 => Self::Info,
            2 => Self::Warning,
            3 => Self::Error,
            4 => Self::Silent,
            _ => Self::Info,
        }
    }

    fn parse_with_default(raw: Option<&str>, default: Self) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => default,
            Some(s) if s.eq_ignore_ascii_case("debug") => Self::Debug,
            Some(s) if s.eq_ignore_ascii_case("info") => Self::Info,
            Some(s) if s.eq_ignore_ascii_case("warning") || s.eq_ignore_ascii_case("warn") => {
                Self::Warning
            }
            Some(s) if s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("err") => {
                Self::Error
            }
            Some(s)
                if s.eq_ignore_ascii_case("silent")
                    || s.eq_ignore_ascii_case("off")
                    || s.eq_ignore_ascii_case("none") =>
            {
                Self::Silent
            }
            Some(_) => default,
        }
    }

    #[cfg(test)]
    fn parse(raw: Option<&str>) -> Self {
        Self::parse_with_default(raw, Self::Info)
    }

    fn from_tracing(level: &Level) -> Option<Self> {
        match *level {
            Level::ERROR => Some(Self::Error),
            Level::WARN => Some(Self::Warning),
            Level::INFO => Some(Self::Info),
            Level::DEBUG => Some(Self::Debug),
            Level::TRACE => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

#[derive(Debug, Clone)]
struct LogEntry {
    level: LogLevel,
    payload: String,
}

#[derive(Serialize)]
struct LogWireMessage<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    payload: &'a str,
}

impl LogEntry {
    fn to_json(&self) -> String {
        serde_json::to_string(&LogWireMessage {
            kind: self.level.as_str(),
            payload: &self.payload,
        })
        .unwrap_or_else(|_| r#"{"type":"error","payload":"log serialization failed"}"#.to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct MemorySnapshot {
    inuse: u64,
    oslimit: u64,
}

impl MemorySnapshot {
    fn to_json(self) -> String {
        serde_json::to_string(&self).unwrap_or_else(|_| r#"{"inuse":0,"oslimit":0}"#.to_owned())
    }
}

struct LogHub {
    tx: broadcast::Sender<LogEntry>,
    redact_logs: Arc<AtomicBool>,
    /// The number of readers of each level.
    readers: Arc<[AtomicUsize; 4]>,
}

/// A client of `/logs`.
struct LogReader {
    rx: broadcast::Receiver<LogEntry>,
    level: LogLevel,
    readers: Arc<[AtomicUsize; 4]>,
}

impl Drop for LogReader {
    fn drop(&mut self) {
        self.readers[self.level as usize].fetch_sub(1, Ordering::Relaxed);
    }
}

impl LogHub {
    fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self {
            tx,
            redact_logs: Arc::new(AtomicBool::new(true)),
            readers: Default::default(),
        }
    }

    fn set_redact_logs(&self, enabled: bool) {
        self.redact_logs.store(enabled, Ordering::Relaxed);
    }

    fn redact_logs(&self) -> bool {
        self.redact_logs.load(Ordering::Relaxed)
    }

    /// `level` is the lowest level to receive, and not `Silent`.
    fn subscribe(&self, level: LogLevel) -> LogReader {
        self.readers[level as usize].fetch_add(1, Ordering::Relaxed);
        LogReader {
            rx: self.tx.subscribe(),
            level,
            readers: self.readers.clone(),
        }
    }

    fn layer<S>(&self) -> impl Layer<S> + use<S>
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        let readers = self.readers.clone();
        LogLayer {
            tx: self.tx.clone(),
            redact_logs: self.redact_logs.clone(),
        }
        .with_filter(
            dynamic_filter_fn(move |meta, _| {
                is_calibox_target(meta.target())
                    && LogLevel::from_tracing(meta.level()).is_some_and(|level| {
                        readers[..=level as usize]
                            .iter()
                            .any(|n| n.load(Ordering::Relaxed) > 0)
                    })
            })
            // Tracing caches `never`, so the events of other crates are never created.
            .with_callsite_filter(|meta| {
                if is_calibox_target(meta.target()) && *meta.level() != Level::TRACE {
                    Interest::sometimes()
                } else {
                    Interest::never()
                }
            }),
        )
    }

    #[cfg(test)]
    fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

static GLOBAL_LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

/// Configure whether `/logs` redacts sensitive tokens and credentials.
pub fn set_redact_logs(enabled: bool) {
    global_log_hub().set_redact_logs(enabled);
}

/// Set the global runtime log level (used as default for `/logs` and dynamic tracing filtering).
pub fn set_log_level(level: &str) {
    let parsed = LogLevel::parse_with_default(Some(level), LogLevel::Info);
    if GLOBAL_LOG_LEVEL.swap(parsed as u8, Ordering::Relaxed) != parsed as u8 {
        // Tracing caches the result of `allows_tracing_level` for each callsite.
        tracing::callsite::rebuild_interest_cache();
    }
}

/// Return the current global runtime log level name (`debug`, `info`, `warning`, `error`, `silent`).
pub fn log_level() -> &'static str {
    LogLevel::from_u8(GLOBAL_LOG_LEVEL.load(Ordering::Relaxed)).as_str()
}

/// Return whether a `tracing::Level` passes the current global runtime log level.
pub fn allows_tracing_level(level: &Level) -> bool {
    let min = LogLevel::from_u8(GLOBAL_LOG_LEVEL.load(Ordering::Relaxed));
    if min == LogLevel::Silent {
        return false;
    }
    LogLevel::from_tracing(level).is_some_and(|lvl| lvl >= min)
}

/// Emit an info-level routing decision even when the embedding host owns tracing.
pub fn route(network: &str, inbound: &str, outbound: &str) {
    let Some(hub) = GLOBAL_LOG_HUB.get() else {
        return;
    };
    if hub.tx.receiver_count() == 0 {
        return;
    }
    let payload = format!("{network} inbound={inbound} outbound={outbound}");
    let _ = hub.tx.send(LogEntry {
        level: LogLevel::Info,
        payload: sanitize_text_with_redaction(&payload, MAX_PAYLOAD_BYTES, hub.redact_logs()),
    });
}

static GLOBAL_LOG_HUB: OnceLock<LogHub> = OnceLock::new();

fn global_log_hub() -> &'static LogHub {
    GLOBAL_LOG_HUB.get_or_init(|| LogHub::new(LOG_CHANNEL_CAPACITY))
}

/// The layer that sends events to the clients of `/logs`.
pub fn log_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    global_log_hub().layer()
}

struct LogLayer {
    tx: broadcast::Sender<LogEntry>,
    redact_logs: Arc<AtomicBool>,
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let Some(level) = LogLevel::from_tracing(event.metadata().level()) else {
            return;
        };

        let mut visitor = SafeFieldVisitor::new(self.redact_logs.load(Ordering::Relaxed));
        event.record(&mut visitor);

        let Some(payload) = visitor.finish() else {
            return;
        };

        let _ = self.tx.send(LogEntry { level, payload });
    }
}

fn is_calibox_target(target: &str) -> bool {
    target == "calibox" || target.starts_with("calibox::") || target.starts_with("calibox_")
}

fn is_allowed_field(name: &str) -> bool {
    ALLOWED_FIELDS.binary_search(&name).is_ok()
}

struct SafeFieldVisitor {
    redact: bool,
    message: Option<String>,
    fields: Vec<(&'static str, String)>,
}

impl SafeFieldVisitor {
    fn new(redact: bool) -> Self {
        Self {
            redact,
            message: None,
            fields: Vec::new(),
        }
    }

    fn record_value(&mut self, field: &Field, raw: String) {
        let name = field.name();
        if name == "message" {
            self.message = Some(sanitize_text_with_redaction(
                &raw,
                MAX_PAYLOAD_BYTES,
                self.redact,
            ));
            return;
        }
        if is_allowed_field(name) {
            let clean = sanitize_text_with_redaction(&raw, MAX_FIELD_BYTES, self.redact);
            if !clean.is_empty() {
                self.fields.push((name, clean));
            }
        }
    }

    fn finish(self) -> Option<String> {
        let mut out = String::new();
        if let Some(msg) = self.message
            && !msg.is_empty()
        {
            out.push_str(&msg);
        }
        for (name, val) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{name}={val}");
            if out.len() >= MAX_PAYLOAD_BYTES {
                break;
            }
        }
        if out.is_empty() {
            return None;
        }
        Some(truncate_utf8(&out, MAX_PAYLOAD_BYTES))
    }
}

impl Visit for SafeFieldVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_value(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_value(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_value(field, value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_value(field, value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_value(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let name = field.name();
        if name != "message" && !is_allowed_field(name) {
            return;
        }
        self.record_value(field, format!("{value:?}"));
    }
}

#[cfg(test)]
fn sanitize_text(input: &str, max_bytes: usize) -> String {
    sanitize_text_with_redaction(input, max_bytes, true)
}

fn sanitize_text_with_redaction(input: &str, max_bytes: usize, redact: bool) -> String {
    let mut normalized = String::with_capacity(input.len().min(max_bytes));
    let mut prev_space = false;
    for ch in input.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if !prev_space && !normalized.is_empty() {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(mapped);
            prev_space = false;
        }
    }
    while normalized.ends_with(' ') {
        normalized.pop();
    }
    if redact {
        let redacted = redact_sensitive(&normalized);
        truncate_utf8(&redacted, max_bytes)
    } else {
        truncate_utf8(&normalized, max_bytes)
    }
}

pub fn redact_sensitive(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        if let Some((prefix_len, value_end)) = match_auth_scheme(&lower, i) {
            out.push_str(&input[i..i + prefix_len]);
            out.push_str("[REDACTED]");
            i = value_end;
            continue;
        }
        if let Some((prefix_len, value_end)) = match_sensitive_kv(&lower, bytes, i) {
            out.push_str(&input[i..i + prefix_len]);
            out.push_str("[REDACTED]");
            i = value_end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    matches!(
        bytes[idx - 1],
        b' ' | b'?' | b'&' | b';' | b',' | b'(' | b'[' | b'{' | b'"' | b'\'' | b'-'
    )
}

fn find_value_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() {
        if matches!(
            bytes[end],
            b' ' | b'&' | b';' | b',' | b')' | b']' | b'}' | b'"' | b'\''
        ) {
            break;
        }
        end += 1;
    }
    end
}

fn find_value_span(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos >= bytes.len() {
        return None;
    }
    if matches!(bytes[pos], b'"' | b'\'') {
        let quote = bytes[pos];
        let val_start = pos + 1;
        let mut val_end = val_start;
        while val_end < bytes.len() {
            if bytes[val_end] == b'\\'
                && val_end + 1 < bytes.len()
                && (bytes[val_end + 1] == quote || bytes[val_end + 1] == b'\\')
            {
                val_end += 2;
                continue;
            }
            if bytes[val_end] == quote {
                break;
            }
            val_end += 1;
        }
        return (val_end > val_start).then_some((val_start, val_end));
    }
    let val_end = find_value_end(bytes, pos);
    (val_end > pos).then_some((pos, val_end))
}

fn match_auth_scheme_at(lower: &str, bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    for scheme in ["bearer ", "basic "] {
        if lower[pos..].starts_with(scheme) {
            let mut val_start = pos + scheme.len();
            while val_start < bytes.len() && bytes[val_start] == b' ' {
                val_start += 1;
            }
            if let Some((span_start, span_end)) = find_value_span(bytes, val_start) {
                return Some((span_start, span_end));
            }
        }
    }
    None
}

fn match_auth_scheme(lower: &str, idx: usize) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    if !is_boundary_before(bytes, idx) {
        return None;
    }
    match_auth_scheme_at(lower, bytes, idx)
        .map(|(span_start, span_end)| (span_start - idx, span_end))
}

fn match_sensitive_kv(lower: &str, bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    if !is_boundary_before(bytes, idx) {
        return None;
    }
    let leading_quote = (idx > 0 && matches!(bytes[idx - 1], b'"' | b'\'')).then(|| bytes[idx - 1]);
    for key in SENSITIVE_KEYS {
        if !lower[idx..].starts_with(key) {
            continue;
        }
        let mut pos = idx + key.len();
        if let Some(quote) = leading_quote
            && pos < bytes.len()
            && bytes[pos] == quote
        {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos >= bytes.len() {
            continue;
        }
        let sep = bytes[pos];
        if sep != b'=' && sep != b':' {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if let Some((val_start, val_end)) = match_auth_scheme_at(lower, bytes, pos) {
            return Some((val_start - idx, val_end));
        }
        if let Some((val_start, val_end)) = find_value_span(bytes, pos) {
            return Some((val_start - idx, val_end));
        }
    }
    None
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes <= 3 {
        return ".".repeat(max_bytes);
    }
    let mut end = max_bytes - 3;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&input[..end]);
    out.push_str("...");
    out
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct LogsQuery {
    level: Option<String>,
    token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct MemoryQuery {
    token: Option<String>,
}

trait Authorizer {
    fn lifetime(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        None
    }
    fn authorize(&self, headers: &HeaderMap, ws_token: Option<&str>) -> Result<(), Response>;
}

async fn expired(lifetime: Option<tokio::sync::watch::Receiver<()>>) {
    if let Some(mut rx) = lifetime {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

impl Authorizer for super::App {
    fn lifetime(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        Some(self.lifetime.clone())
    }
    fn authorize(&self, headers: &HeaderMap, ws_token: Option<&str>) -> Result<(), Response> {
        super::App::authorize(self, headers, ws_token)
    }
}

pub(super) async fn logs(
    State(app): State<super::App>,
    headers: HeaderMap,
    Query(query): Query<LogsQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    handle_logs(&app, &headers, query, ws, global_log_hub())
}

pub(super) async fn memory(
    State(app): State<super::App>,
    headers: HeaderMap,
    Query(query): Query<MemoryQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    handle_memory(&app, &headers, query, ws, MEMORY_INTERVAL)
}

pub(super) fn is_ws_upgrade_attempt(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::UPGRADE)
        || headers.contains_key(header::SEC_WEBSOCKET_KEY)
        || headers.contains_key(header::SEC_WEBSOCKET_VERSION)
    {
        return true;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

fn handle_logs(
    app: &impl Authorizer,
    headers: &HeaderMap,
    query: LogsQuery,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    hub: &'static LogHub,
) -> Response {
    let default_level = LogLevel::from_u8(GLOBAL_LOG_LEVEL.load(Ordering::Relaxed));
    let min_level = LogLevel::parse_with_default(query.level.as_deref(), default_level);
    match ws {
        Ok(upgrade) => {
            let ws_token = query.token.as_deref().filter(|t| !t.is_empty());
            if let Err(resp) = app.authorize(headers, ws_token) {
                return resp;
            }
            let stop = expired(app.lifetime());
            upgrade
                .max_message_size(WS_MAX_MESSAGE_BYTES)
                .max_frame_size(WS_MAX_MESSAGE_BYTES)
                .on_upgrade(move |socket| async move {
                tokio::select! { _ = stop => (), _ = serve_logs_ws(socket, hub, min_level) => () }
            })
        }
        Err(rejection) => {
            if let Err(resp) = app.authorize(headers, None) {
                return resp;
            }
            if is_ws_upgrade_attempt(headers) {
                return rejection.into_response();
            }
            serve_logs_http(hub, min_level, expired(app.lifetime()))
        }
    }
}

fn handle_memory(
    app: &impl Authorizer,
    headers: &HeaderMap,
    query: MemoryQuery,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    interval: Duration,
) -> Response {
    match ws {
        Ok(upgrade) => {
            let ws_token = query.token.as_deref().filter(|t| !t.is_empty());
            if let Err(resp) = app.authorize(headers, ws_token) {
                return resp;
            }
            let stop = expired(app.lifetime());
            upgrade
                .max_message_size(WS_MAX_MESSAGE_BYTES)
                .max_frame_size(WS_MAX_MESSAGE_BYTES)
                .on_upgrade(move |socket| async move {
                    tokio::select! { _ = stop => (), _ = serve_memory_ws(socket, interval) => () }
                })
        }
        Err(rejection) => {
            if let Err(resp) = app.authorize(headers, None) {
                return resp;
            }
            if is_ws_upgrade_attempt(headers) {
                return rejection.into_response();
            }
            serve_memory_http(interval, expired(app.lifetime()))
        }
    }
}

fn ndjson_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn ws_send_text(socket: &mut WebSocket, text: String) -> bool {
    matches!(
        timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}

async fn serve_logs_ws(mut socket: WebSocket, hub: &'static LogHub, min_level: LogLevel) {
    if min_level == LogLevel::Silent {
        while let Some(Ok(msg)) = socket.recv().await {
            if matches!(msg, Message::Close(_)) {
                break;
            }
        }
        return;
    }

    let mut reader = hub.subscribe(min_level);
    loop {
        tokio::select! {
            recv = reader.rx.recv() => {
                match recv {
                    Ok(entry) => {
                        if entry.level < min_level {
                            continue;
                        }
                        if !ws_send_text(&mut socket, entry.to_json()).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        if LogLevel::Warning >= min_level {
                            let notice = LogEntry {
                                level: LogLevel::Warning,
                                payload: format!("skipped {skipped} log entries (slow consumer)"),
                            };
                            if !ws_send_text(&mut socket, notice.to_json()).await {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

fn serve_logs_http(
    hub: &'static LogHub,
    min_level: LogLevel,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Response {
    if min_level == LogLevel::Silent {
        let pending = stream::pending::<Result<String, Infallible>>();
        return ndjson_response(Body::from_stream(futures_util::StreamExt::take_until(
            pending, stop,
        )));
    }

    let reader = hub.subscribe(min_level);
    let line_stream = stream::unfold(reader, move |mut reader| async move {
        loop {
            match reader.rx.recv().await {
                Ok(entry) => {
                    if entry.level < min_level {
                        continue;
                    }
                    let mut line = entry.to_json();
                    line.push('\n');
                    return Some((Ok::<String, Infallible>(line), reader));
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    if LogLevel::Warning >= min_level {
                        let notice = LogEntry {
                            level: LogLevel::Warning,
                            payload: format!("skipped {skipped} log entries (slow consumer)"),
                        };
                        let mut line = notice.to_json();
                        line.push('\n');
                        return Some((Ok::<String, Infallible>(line), reader));
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    ndjson_response(Body::from_stream(futures_util::StreamExt::take_until(
        line_stream,
        stop,
    )))
}

async fn serve_memory_ws(mut socket: WebSocket, interval_duration: Duration) {
    let mut ticker = tokio::time::interval(interval_duration);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let payload = read_memory_snapshot_async().await.to_json();
                if !ws_send_text(&mut socket, payload).await {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

fn serve_memory_http(
    interval_duration: Duration,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Response {
    let mut ticker = tokio::time::interval(interval_duration);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let line_stream = stream::unfold(ticker, |mut ticker| async move {
        ticker.tick().await;
        let mut line = read_memory_snapshot_async().await.to_json();
        line.push('\n');
        Some((Ok::<String, Infallible>(line), ticker))
    });

    ndjson_response(Body::from_stream(futures_util::StreamExt::take_until(
        line_stream,
        stop,
    )))
}

async fn read_memory_snapshot_async() -> MemorySnapshot {
    tokio::task::spawn_blocking(read_memory_snapshot)
        .await
        .unwrap_or(MemorySnapshot {
            inuse: 0,
            oslimit: 0,
        })
}

fn read_memory_snapshot() -> MemorySnapshot {
    MemorySnapshot {
        inuse: read_process_rss_bytes(),
        oslimit: read_os_memory_limit_bytes(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_process_rss_bytes() -> u64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
        && let Some(bytes) = parse_statm_rss_bytes(&statm, page_size_bytes())
    {
        return bytes;
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(bytes) = parse_status_vm_rss_bytes(&status)
    {
        return bytes;
    }
    getrusage_rss_bytes().unwrap_or(0)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn read_process_rss_bytes() -> u64 {
    getrusage_rss_bytes().unwrap_or(0)
}

#[cfg(windows)]
fn read_process_rss_bytes() -> u64 {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = std::mem::MaybeUninit::<PROCESS_MEMORY_COUNTERS>::zeroed();
    let cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and `counters` is writable.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), counters.as_mut_ptr(), cb) };
    if ok == 0 {
        return 0;
    }
    // SAFETY: initialized on non-zero return.
    let counters = unsafe { counters.assume_init() };
    counters.WorkingSetSize as u64
}

#[cfg(not(any(unix, windows)))]
fn read_process_rss_bytes() -> u64 {
    0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn page_size_bytes() -> u64 {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and has no pointer preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(size).ok().filter(|&v| v > 0).unwrap_or(4096)
}

#[cfg(unix)]
fn getrusage_rss_bytes() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` is a valid writable `libc::rusage` buffer.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `getrusage` succeeded and initialized `usage`.
    let usage = unsafe { usage.assume_init() };
    let rss = u64::try_from(usage.ru_maxrss).ok()?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        Some(rss)
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        Some(rss.saturating_mul(1024))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_os_memory_limit_bytes() -> u64 {
    let (v2_rel, v1_rel) = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .map(|raw| parse_proc_cgroup_paths(&raw))
        .unwrap_or((None, None));
    if let Some(limit) = read_cgroup_hierarchy_limit(
        std::path::Path::new("/sys/fs/cgroup"),
        v2_rel.as_deref().unwrap_or(""),
        "memory.max",
    ) {
        return limit;
    }
    if let Some(limit) = read_cgroup_hierarchy_limit(
        std::path::Path::new("/sys/fs/cgroup/memory"),
        v1_rel.as_deref().unwrap_or(""),
        "memory.limit_in_bytes",
    ) {
        return limit;
    }
    read_rlimit_as_bytes().unwrap_or(0)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_proc_cgroup_paths(proc_cgroup: &str) -> (Option<String>, Option<String>) {
    let mut v2 = None;
    let mut v1_memory = None;
    for line in proc_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let path = path.trim();
        if id == "0" && controllers.is_empty() {
            v2 = Some(path.to_owned());
        } else if controllers.split(',').any(|c| c == "memory") {
            v1_memory = Some(path.to_owned());
        }
    }
    (v2, v1_memory)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn read_cgroup_hierarchy_limit(base: &std::path::Path, rel: &str, file_name: &str) -> Option<u64> {
    let mut cur = base.to_path_buf();
    for comp in std::path::Path::new(rel.trim_start_matches('/')).components() {
        if let std::path::Component::Normal(part) = comp {
            cur.push(part);
        }
    }
    let mut min_limit: Option<u64> = None;
    loop {
        if let Ok(raw) = std::fs::read_to_string(cur.join(file_name))
            && let Some(limit) = parse_cgroup_memory_limit(&raw)
        {
            min_limit = Some(min_limit.map_or(limit, |prev| prev.min(limit)));
        }
        if cur == base || !cur.pop() {
            break;
        }
    }
    min_limit
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn read_os_memory_limit_bytes() -> u64 {
    read_rlimit_as_bytes().unwrap_or(0)
}

#[cfg(windows)]
fn read_os_memory_limit_bytes() -> u64 {
    use windows_sys::Win32::System::{
        JobObjects::{
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            QueryInformationJobObject,
        },
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
    };
    let mut job_info = std::mem::MaybeUninit::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>::zeroed();
    let mut ret_len: u32 = 0;
    // SAFETY: null hJob queries the current process's job object if assigned.
    if unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            job_info.as_mut_ptr().cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            &mut ret_len,
        )
    } != 0
    {
        // SAFETY: initialized on non-zero return.
        let info = unsafe { job_info.assume_init() };
        let flags = info.BasicLimitInformation.LimitFlags;
        let mut limit = 0u64;
        if (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY) != 0 && info.ProcessMemoryLimit > 0 {
            limit = info.ProcessMemoryLimit as u64;
        }
        if (flags & JOB_OBJECT_LIMIT_JOB_MEMORY) != 0 && info.JobMemoryLimit > 0 {
            let jl = info.JobMemoryLimit as u64;
            limit = if limit == 0 { jl } else { limit.min(jl) };
        }
        if limit > 0 {
            return limit;
        }
    }
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };
    // SAFETY: dwLength is initialized and `status` is valid writable memory.
    if unsafe { GlobalMemoryStatusEx(&mut status) } != 0 {
        status.ullTotalPhys
    } else {
        0
    }
}

#[cfg(not(any(unix, windows)))]
fn read_os_memory_limit_bytes() -> u64 {
    0
}

#[cfg(all(test, windows))]
#[test]
fn windows_memory_snapshot_is_nonzero() {
    let snap = read_memory_snapshot();
    assert!(snap.inuse > 0, "expected WorkingSetSize > 0");
    assert!(snap.oslimit > 0, "expected os memory limit > 0");
}

#[cfg(unix)]
fn read_rlimit_as_bytes() -> Option<u64> {
    let mut rlim = std::mem::MaybeUninit::<libc::rlimit>::zeroed();
    // SAFETY: `rlim` is a valid writable `libc::rlimit` buffer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_AS, rlim.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `getrlimit` succeeded and initialized `rlim`.
    let rlim = unsafe { rlim.assume_init() };
    if rlim.rlim_cur == libc::RLIM_INFINITY || rlim.rlim_cur == 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some(rlim.rlim_cur as u64)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_statm_rss_bytes(statm: &str, page_size: u64) -> Option<u64> {
    let mut parts = statm.split_whitespace();
    let _total_pages = parts.next()?;
    let resident_pages = parts.next()?.parse::<u64>().ok()?;
    Some(resident_pages.saturating_mul(page_size))
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        return Some(kb.saturating_mul(1024));
    }
    None
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_cgroup_memory_limit(raw: &str) -> Option<u64> {
    const UNLIMITED_THRESHOLD: u64 = 1u64 << 60;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    if bytes == 0 || bytes >= UNLIMITED_THRESHOLD {
        return None;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone)]
    struct TestApp {
        secret: Option<String>,
    }

    impl Authorizer for TestApp {
        fn authorize(&self, headers: &HeaderMap, ws_token: Option<&str>) -> Result<(), Response> {
            let Some(expected) = self.secret.as_deref() else {
                return Ok(());
            };
            if let Some(auth) = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                && auth == format!("Bearer {expected}")
            {
                return Ok(());
            }
            if ws_token == Some(expected) {
                return Ok(());
            }
            Err((StatusCode::UNAUTHORIZED, "unauthorized").into_response())
        }
    }

    async fn spawn_test_server(
        app: TestApp,
        hub: &'static LogHub,
        mem_interval: Duration,
    ) -> std::net::SocketAddr {
        let router = Router::new()
            .route(
                "/logs",
                get(
                    move |State(app): State<TestApp>,
                          headers: HeaderMap,
                          Query(query): Query<LogsQuery>,
                          ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                        handle_logs(&app, &headers, query, ws, hub)
                    },
                ),
            )
            .route(
                "/memory",
                get(
                    move |State(app): State<TestApp>,
                          headers: HeaderMap,
                          Query(query): Query<MemoryQuery>,
                          ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                        handle_memory(&app, &headers, query, ws, mem_interval)
                    },
                ),
            )
            .with_state(app);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        addr
    }

    async fn read_http_head(reader: &mut BufReader<TcpStream>) -> (String, String) {
        let mut status = String::new();
        reader.read_line(&mut status).await.expect("status line");
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("header line");
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            headers.push_str(&line);
        }
        (status, headers)
    }

    async fn read_chunked_line(reader: &mut BufReader<TcpStream>) -> String {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .await
            .expect("chunk size line");
        let size = usize::from_str_radix(size_line.trim(), 16).expect("hex chunk size");
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf).await.expect("chunk body");
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.expect("chunk crlf");
        String::from_utf8(buf).expect("utf8 chunk")
    }

    async fn read_ws_text_frame(reader: &mut BufReader<TcpStream>) -> String {
        let mut hdr = [0u8; 2];
        reader.read_exact(&mut hdr).await.expect("ws header");
        assert_eq!(hdr[0] & 0x0f, 0x1, "expected text frame opcode");
        assert_eq!(hdr[1] & 0x80, 0, "server frames must be unmasked");
        let len = match hdr[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                reader.read_exact(&mut ext).await.expect("ws len16");
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                reader.read_exact(&mut ext).await.expect("ws len64");
                u64::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await.expect("ws payload");
        String::from_utf8(payload).expect("utf8 ws text")
    }

    async fn send_ws_close(stream: &mut TcpStream) {
        // Masked empty Close frame (FIN=1, opcode=8, MASK=1, len=0, 4-byte mask)
        let frame = [0x88u8, 0x80, 0x12, 0x34, 0x56, 0x78];
        let _ = stream.write_all(&frame).await;
    }

    #[test]
    fn allowed_fields_are_sorted_for_binary_search() {
        assert!(ALLOWED_FIELDS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn log_level_parsing_and_ordering() {
        assert_eq!(LogLevel::parse(None), LogLevel::Info);
        assert_eq!(LogLevel::parse(Some("")), LogLevel::Info);
        assert_eq!(LogLevel::parse(Some("DEBUG")), LogLevel::Debug);
        assert_eq!(LogLevel::parse(Some("info")), LogLevel::Info);
        assert_eq!(LogLevel::parse(Some("warn")), LogLevel::Warning);
        assert_eq!(LogLevel::parse(Some("Warning")), LogLevel::Warning);
        assert_eq!(LogLevel::parse(Some("error")), LogLevel::Error);
        assert_eq!(LogLevel::parse(Some("silent")), LogLevel::Silent);
        assert_eq!(LogLevel::parse(Some("unknown")), LogLevel::Info);
        assert!(LogLevel::Debug < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Warning);
        assert!(LogLevel::Warning < LogLevel::Error);
        assert_eq!(LogLevel::Warning.as_str(), "warning");
    }

    #[test]
    fn log_layer_filters_targets_fields_and_redacts_secrets() {
        let hub = LogHub::new(16);
        let subscriber = tracing_subscriber::registry().with(hub.layer());

        // No subscribers yet: events must be ignored cleanly.
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "calibox::proxy", "no subscriber");

            let mut reader = hub.subscribe(LogLevel::Debug);
            let rx = &mut reader.rx;

            // Non-calibox targets must be dropped.
            tracing::info!(target: "hyper::proto", "external crate log");
            tracing::info!(target: "caliboxer::other", "prefix mismatch");
            // TRACE must be dropped.
            tracing::trace!(target: "calibox::core", "trace noise");

            // Calibox target with mix of allowlisted and sensitive fields.
            tracing::warn!(
                target: "calibox::proxy",
                host = "example.com",
                port = 443u16,
                token = "raw-secret-token",
                authorization = "Bearer leaked-header",
                config = "proxies: [secret]",
                password = "hunter2",
                "dialing with Bearer abc123 and ?token=xyz789\nnext"
            );

            // Calibox crate underscore target.
            tracing::error!(
                target: "calibox_webapi",
                rule = "MATCH",
                proxy = "DIRECT",
                secret = "do-not-leak",
                "route failed"
            );

            let first = rx.try_recv().expect("first calibox event");
            assert_eq!(first.level, LogLevel::Warning);
            assert!(first.payload.contains("host=example.com"));
            assert!(first.payload.contains("port=443"));
            assert!(first.payload.contains("Bearer [REDACTED]"));
            assert!(first.payload.contains("token=[REDACTED]"));
            assert!(!first.payload.contains("raw-secret-token"));
            assert!(!first.payload.contains("leaked-header"));
            assert!(!first.payload.contains("proxies:"));
            assert!(!first.payload.contains("hunter2"));
            assert!(!first.payload.contains("abc123"));
            assert!(!first.payload.contains("xyz789"));
            assert!(!first.payload.contains('\n'));

            let second = rx.try_recv().expect("second calibox event");
            assert_eq!(second.level, LogLevel::Error);
            assert!(second.payload.contains("route failed"));
            assert!(second.payload.contains("rule=MATCH"));
            assert!(second.payload.contains("proxy=DIRECT"));
            assert!(!second.payload.contains("do-not-leak"));
            assert!(rx.try_recv().is_err());
        });
    }

    #[test]
    fn log_layer_passes_only_what_a_reader_wants() {
        let hub = LogHub::new(16);
        let mut all = hub.tx.subscribe();
        // The same callsites each time, because tracing caches their state.
        let mut logged = || {
            tracing::trace!(target: "calibox_hy2", "x");
            tracing::debug!(target: "calibox_hy2", "x");
            tracing::info!(target: "calibox_hy2", "x");
            tracing::error!(target: "calibox_hy2", "x");
            assert!(!tracing::enabled!(target: "quinn_proto", Level::TRACE));
            assert!(!tracing::enabled!(target: "quinn_proto", Level::ERROR));
            std::iter::from_fn(|| all.try_recv().ok())
                .map(|entry| entry.level)
                .collect::<Vec<_>>()
        };
        use LogLevel::{Debug, Error, Info};
        tracing::subscriber::with_default(tracing_subscriber::registry().with(hub.layer()), || {
            assert_eq!(logged(), []);
            let info = hub.subscribe(Info);
            assert_eq!(logged(), [Info, Error]);
            let debug = [Debug; 2].map(|level| hub.subscribe(level));
            assert_eq!(logged(), [Debug, Info, Error]);
            drop(debug);
            assert_eq!(logged(), [Info, Error]);
            drop(info);
            assert_eq!(logged(), []);
        });
    }

    #[test]
    fn memory_parsers_handle_valid_and_edge_inputs() {
        assert_eq!(
            parse_statm_rss_bytes("12345 100 50 1 0 20 0\n", 4096),
            Some(409_600)
        );
        assert_eq!(parse_statm_rss_bytes("onlyone", 4096), None);
        assert_eq!(
            parse_status_vm_rss_bytes("Name:\tcalibox\nVmRSS:\t   2048 kB\n"),
            Some(2_097_152)
        );
        assert_eq!(parse_status_vm_rss_bytes("Name:\tcalibox\n"), None);
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("0\n"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit("536870912\n"), Some(536_870_912));

        let snap = read_memory_snapshot();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(snap.inuse > 0, "expected non-zero RSS on Linux/Android");
        let parsed: serde_json::Value =
            serde_json::from_str(&snap.to_json()).expect("valid memory json");
        assert!(parsed.get("inuse").and_then(|v| v.as_u64()).is_some());
        assert!(parsed.get("oslimit").and_then(|v| v.as_u64()).is_some());
    }

    #[tokio::test]
    async fn rest_rejects_query_token_and_streams_ndjson_with_header() {
        let hub: &'static LogHub = Box::leak(Box::new(LogHub::new(16)));
        let addr = spawn_test_server(
            TestApp {
                secret: Some("s3cr3t".to_owned()),
            },
            hub,
            Duration::from_millis(50),
        )
        .await;

        // 1. REST with query token only must be rejected.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /logs?token=s3cr3t&level=info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("401"), "unexpected status: {status}");

        // 2. Partial/invalid WS upgrade with query token must also be rejected.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /logs?token=s3cr3t HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("401"), "unexpected status: {status}");

        // 3. REST with Authorization header streams filtered NDJSON.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /logs?level=warning HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, headers) = read_http_head(&mut r).await;
        assert!(status.contains("200"), "unexpected status: {status}");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );

        // Wait briefly for subscription to register.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hub.receiver_count(), 1);

        let _ = hub.tx.send(LogEntry {
            level: LogLevel::Info,
            payload: "filtered out".to_owned(),
        });
        let _ = hub.tx.send(LogEntry {
            level: LogLevel::Warning,
            payload: "warn visible".to_owned(),
        });

        let chunk = timeout(Duration::from_secs(2), read_chunked_line(&mut r))
            .await
            .expect("chunk timeout");
        let val: serde_json::Value = serde_json::from_str(chunk.trim()).expect("ndjson");
        assert_eq!(val["type"], "warning");
        assert_eq!(val["payload"], "warn visible");

        // Dropping client connection must clean up subscriber.
        drop(r);
        let mut cleaned = false;
        for _ in 0..30 {
            let _ = hub.tx.send(LogEntry {
                level: LogLevel::Error,
                payload: "probe".to_owned(),
            });
            if hub.receiver_count() == 0 {
                cleaned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cleaned, "expected subscriber to drop after HTTP disconnect");
    }

    #[tokio::test]
    async fn ws_logs_accepts_query_token_handles_slow_consumer_and_disconnects() {
        let hub: &'static LogHub = Box::leak(Box::new(LogHub::new(2)));
        let addr = spawn_test_server(
            TestApp {
                secret: Some("ws-pass".to_owned()),
            },
            hub,
            Duration::from_millis(50),
        )
        .await;

        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /logs?token=ws-pass&level=info HTTP/1.1\r\n\
              Host: localhost\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .expect("write");

        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("101"), "unexpected status: {status}");

        for _ in 0..20 {
            if hub.receiver_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(hub.receiver_count(), 1);

        // Overflow bounded channel (capacity 2) to trigger Lagged handling.
        for i in 0..6 {
            let _ = hub.tx.send(LogEntry {
                level: LogLevel::Info,
                payload: format!("msg-{i}"),
            });
        }

        let mut saw_lag_or_msg = false;
        let mut saw_latest = false;
        for _ in 0..4 {
            let frame = timeout(Duration::from_secs(2), read_ws_text_frame(&mut r))
                .await
                .expect("ws frame timeout");
            let val: serde_json::Value = serde_json::from_str(&frame).expect("ws json");
            let payload = val["payload"].as_str().unwrap_or("");
            if payload.contains("skipped") || payload.starts_with("msg-") {
                saw_lag_or_msg = true;
            }
            if payload == "msg-5" {
                saw_latest = true;
                break;
            }
        }
        assert!(saw_lag_or_msg);
        assert!(saw_latest, "expected latest message after lag recovery");

        let mut stream = r.into_inner();
        send_ws_close(&mut stream).await;
        drop(stream);

        for _ in 0..30 {
            if hub.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(hub.receiver_count(), 0);
    }

    #[test]
    fn sanitize_truncates_utf8_safely() {
        let long = "日志消息".repeat(400);
        let out = sanitize_text(&long, 32);
        assert!(out.len() <= 32);
        assert!(out.ends_with("..."));
    }

    #[test]
    fn redacts_authorization_schemes_and_quoted_or_json_secrets() {
        let bearer = sanitize_text("Authorization: Bearer secret123", MAX_PAYLOAD_BYTES);
        assert_eq!(bearer, "Authorization: Bearer [REDACTED]");
        assert!(!bearer.contains("secret123"));

        let basic = sanitize_text("Authorization: Basic dXNlcjpwYXNz", MAX_PAYLOAD_BYTES);
        assert_eq!(basic, "Authorization: Basic [REDACTED]");
        assert!(!basic.contains("dXNlcjpwYXNz"));

        let trailing = sanitize_text(
            "Authorization: Bearer secret123 host=example.com",
            MAX_PAYLOAD_BYTES,
        );
        assert_eq!(
            trailing,
            "Authorization: Bearer [REDACTED] host=example.com"
        );

        let quoted_auth = sanitize_text(r#"Authorization: "Bearer secret123""#, MAX_PAYLOAD_BYTES);
        assert_eq!(quoted_auth, r#"Authorization: "[REDACTED]""#);
        assert!(!quoted_auth.contains("secret123"));

        let json_auth = sanitize_text(
            r#"{"authorization": "Bearer secret123"}"#,
            MAX_PAYLOAD_BYTES,
        );
        assert_eq!(json_auth, r#"{"authorization": "[REDACTED]"}"#);
        assert!(!json_auth.contains("secret123"));

        let quoted_pw = sanitize_text(r#"password="xxx""#, MAX_PAYLOAD_BYTES);
        assert_eq!(quoted_pw, r#"password="[REDACTED]""#);
        assert!(!quoted_pw.contains("xxx"));

        let json_secret = sanitize_text(r#"{"secret":"xxx"}"#, MAX_PAYLOAD_BYTES);
        assert_eq!(json_secret, r#"{"secret":"[REDACTED]"}"#);
        assert!(!json_secret.contains("xxx"));

        let standalone = sanitize_text("Bearer standalone_tok", MAX_PAYLOAD_BYTES);
        assert_eq!(standalone, "Bearer [REDACTED]");
        assert!(!standalone.contains("standalone_tok"));
    }

    #[test]
    fn redact_logs_toggle_controls_secret_redaction() {
        let hub = LogHub::new(16);
        let subscriber = tracing_subscriber::registry().with(hub.layer());

        tracing::subscriber::with_default(subscriber, || {
            let mut reader = hub.subscribe(LogLevel::Debug);
            let rx = &mut reader.rx;

            // Default (redact_logs = true) redacts secrets.
            tracing::info!(
                target: "calibox::proxy",
                "Authorization: Bearer secret123 password=\"xxx\"\nnext"
            );
            let redacted = rx.try_recv().expect("redacted event");
            assert!(
                redacted
                    .payload
                    .contains("Authorization: Bearer [REDACTED]")
            );
            assert!(redacted.payload.contains("password=\"[REDACTED]\""));
            assert!(!redacted.payload.contains("secret123"));
            assert!(!redacted.payload.contains("xxx"));
            assert!(!redacted.payload.contains('\n'));

            // Disabling redaction preserves values while keeping control-char sanitization.
            hub.set_redact_logs(false);
            tracing::info!(
                target: "calibox::proxy",
                "Authorization: Bearer secret123 password=\"xxx\"\nnext"
            );
            let raw = rx.try_recv().expect("unredacted event");
            assert_eq!(
                raw.payload,
                "Authorization: Bearer secret123 password=\"xxx\" next"
            );

            // Re-enabling redaction takes effect immediately.
            hub.set_redact_logs(true);
            tracing::info!(
                target: "calibox::proxy",
                "Authorization: Basic dXNlcjpwYXNz"
            );
            let re_redacted = rx.try_recv().expect("re-redacted event");
            assert_eq!(re_redacted.payload, "Authorization: Basic [REDACTED]");
        });
    }

    #[test]
    fn redact_sensitive_handles_kebab_case_keys_and_hyphen_boundaries() {
        let input = "access-token=tok1 api-key: k2 x-api-key=k3 private-key=\"pk4\" short-password=sp5 secret=ss6 --password=pw7";
        let redacted = redact_sensitive(input);
        for secret in ["tok1", "k2", "k3", "pk4", "sp5", "ss6", "pw7"] {
            assert!(
                !redacted.contains(secret),
                "expected {secret} to be redacted in: {redacted}"
            );
        }
        assert!(redacted.contains("access-token=[REDACTED]"));
        assert!(redacted.contains("api-key: [REDACTED]"));
        assert!(redacted.contains("x-api-key=[REDACTED]"));
        assert!(redacted.contains("private-key=\"[REDACTED]\""));
        assert!(redacted.contains("short-password=[REDACTED]"));
        assert!(redacted.contains(" secret=[REDACTED]"));
        assert!(redacted.contains("--password=[REDACTED]"));
    }

    #[tokio::test]
    async fn silent_level_does_not_subscribe_to_log_hub() {
        let hub: &'static LogHub = Box::leak(Box::new(LogHub::new(4)));
        let addr =
            spawn_test_server(TestApp { secret: None }, hub, Duration::from_millis(50)).await;

        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"GET /logs?level=silent HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("200"), "unexpected status: {status}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hub.receiver_count(), 0);
    }

    #[tokio::test]
    async fn malformed_ws_upgrade_on_logs_and_memory_does_not_downgrade_to_http_stream() {
        let hub: &'static LogHub = Box::leak(Box::new(LogHub::new(4)));
        let addr =
            spawn_test_server(TestApp { secret: None }, hub, Duration::from_millis(50)).await;

        for req in [
            "GET /logs HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            "GET /logs HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\r\n",
        ] {
            let mut s = TcpStream::connect(addr).await.expect("connect");
            s.write_all(req.as_bytes()).await.expect("write");
            let mut r = BufReader::new(s);
            let (status, _) = read_http_head(&mut r).await;
            assert!(
                status.contains("400") || status.contains("426"),
                "expected 400/426 for malformed WS upgrade, got: {status}"
            );
        }
    }

    #[tokio::test]
    async fn memory_endpoint_supports_http_stream_and_ws_with_auth_rules() {
        let hub: &'static LogHub = Box::leak(Box::new(LogHub::new(4)));
        let addr = spawn_test_server(
            TestApp {
                secret: Some("mem-secret".to_owned()),
            },
            hub,
            Duration::from_millis(30),
        )
        .await;

        // REST with query token only must fail.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /memory?token=mem-secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("401"), "unexpected status: {status}");

        // REST with Bearer header streams periodic memory NDJSON.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /memory HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mem-secret\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("200"), "unexpected status: {status}");
        let line1 = timeout(Duration::from_secs(2), read_chunked_line(&mut r))
            .await
            .expect("mem chunk 1");
        let line2 = timeout(Duration::from_secs(2), read_chunked_line(&mut r))
            .await
            .expect("mem chunk 2");
        for line in [line1, line2] {
            let val: serde_json::Value = serde_json::from_str(line.trim()).expect("mem json");
            assert!(val["inuse"].as_u64().is_some());
            assert!(val["oslimit"].as_u64().is_some());
        }
        drop(r);

        // Valid WS upgrade with query token streams JSON frames.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(
            b"GET /memory?token=mem-secret HTTP/1.1\r\n\
              Host: localhost\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r = BufReader::new(s);
        let (status, _) = read_http_head(&mut r).await;
        assert!(status.contains("101"), "unexpected status: {status}");
        let frame = timeout(Duration::from_secs(2), read_ws_text_frame(&mut r))
            .await
            .expect("ws mem frame");
        let val: serde_json::Value = serde_json::from_str(&frame).expect("ws mem json");
        assert!(val["inuse"].as_u64().is_some());
        assert!(val["oslimit"].as_u64().is_some());
        let mut stream = r.into_inner();
        send_ws_close(&mut stream).await;
    }
}
