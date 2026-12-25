use std::{
    collections::BTreeMap,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker, ready},
};

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use calibox_transport::Stream;
use futures_util::{Sink, Stream as FuturesStream};
use http::{
    Request, Response, StatusCode,
    header::{HeaderName, HeaderValue},
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, client_async,
    tungstenite::{
        Error as WsError, Message,
        client::IntoClientRequest,
        error::ProtocolError,
        handshake::{
            derive_accept_key,
            server::{ErrorResponse, Request as WsServerRequest, Response as WsServerResponse},
        },
        protocol::Role,
    },
};

const DEFAULT_EARLY_DATA_HEADER: &str = "Sec-WebSocket-Protocol";
const MAX_EARLY_DATA_LIMIT: usize = 65536;

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WsConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub max_early_data: Option<usize>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

#[derive(Clone)]
pub struct WsOptions {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
}

/// WebSocket cannot close only one direction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    /// Tells the peer that we are done. It may then stop sending.
    Close,
    /// Keeps the connection open, so that the rest of a response still arrives.
    Flush,
}

impl WsConfig {
    pub fn validate(&self) -> Result<WsOptions> {
        let Self {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        } = self;

        let path = path.as_deref().unwrap_or("/").to_owned();
        ensure!(path.starts_with('/'), "ws path must start with '/'");
        ensure!(
            !path.chars().any(|c| c.is_whitespace() || c.is_control()),
            "ws path contains invalid whitespace or control characters"
        );
        path.parse::<http::uri::PathAndQuery>()
            .context("invalid ws path")?;

        for (name, value) in headers {
            HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid ws header name: {name}"))?;
            HeaderValue::from_str(value)
                .with_context(|| format!("invalid ws header value for {name}"))?;
        }

        let max_early_data = match max_early_data {
            Some(n) => {
                ensure!(
                    (1..=MAX_EARLY_DATA_LIMIT).contains(n),
                    "ws max-early-data must be between 1 and {MAX_EARLY_DATA_LIMIT}"
                );
                *n
            }
            None => 0,
        };

        let early_data_header_name = early_data_header_name
            .as_deref()
            .unwrap_or(DEFAULT_EARLY_DATA_HEADER)
            .to_owned();
        ensure!(
            !early_data_header_name.is_empty(),
            "ws early-data-header-name cannot be empty"
        );
        HeaderName::from_bytes(early_data_header_name.as_bytes())
            .context("invalid ws early-data-header-name")?;

        if max_early_data > 0 {
            ensure!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case(&early_data_header_name)),
                "ws headers cannot also specify early-data-header-name when max-early-data is set"
            );
        }

        Ok(WsOptions {
            path,
            headers: headers.clone(),
            max_early_data,
            early_data_header_name,
        })
    }
}

fn format_authority(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_owned()
    }
}

/// The host and port of a request. The usual port is left out.
pub fn authority(server: &str, port: u16, is_tls: bool) -> String {
    let default_port = if is_tls { 443 } else { 80 };
    if port == default_port {
        format_authority(server)
    } else {
        format!("{}:{port}", format_authority(server))
    }
}

pub fn build_request(
    authority: &str,
    opts: &WsOptions,
    early_data: Option<&[u8]>,
) -> Result<Request<()>> {
    let uri = format!("ws://{}{}", authority, opts.path);
    let mut req = uri.into_client_request()?;
    let headers = req.headers_mut();
    for (k, v) in &opts.headers {
        let name = HeaderName::from_bytes(k.as_bytes())?;
        let val = HeaderValue::from_str(v)?;
        headers.insert(name, val);
    }
    if let Some(data) = early_data
        && !data.is_empty()
    {
        let encoded = URL_SAFE_NO_PAD.encode(data);
        let name = HeaderName::from_bytes(opts.early_data_header_name.as_bytes())?;
        let val = HeaderValue::from_str(&encoded)?;
        headers.insert(name, val);
    }
    Ok(req)
}

fn reject_response(status: StatusCode, msg: &str) -> ErrorResponse {
    let mut resp = Response::new(Some(msg.to_owned()));
    *resp.status_mut() = status;
    resp
}

async fn client_ws_handshake<S>(
    req: Request<()>,
    mut stream: S,
    allow_missing_subprotocol: bool,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if !allow_missing_subprotocol {
        let (ws, _) = client_async(req, stream).await?;
        return Ok(ws);
    }
    let sec_ws_key = req
        .headers()
        .get(http::header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .context("missing Sec-WebSocket-Key")?;
    let expected_accept = derive_accept_key(sec_ws_key.as_bytes());
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let mut raw_req = format!("GET {path} HTTP/1.1\r\n").into_bytes();
    for (name, value) in req.headers() {
        raw_req.extend_from_slice(name.as_str().as_bytes());
        raw_req.extend_from_slice(b": ");
        raw_req.extend_from_slice(value.as_bytes());
        raw_req.extend_from_slice(b"\r\n");
    }
    raw_req.extend_from_slice(b"\r\n");
    stream.write_all(&raw_req).await?;
    stream.flush().await?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        ensure!(
            resp_buf.len() < 16384,
            "WebSocket handshake response too large"
        );
        let n = stream.read(&mut tmp).await?;
        ensure!(n > 0, "unexpected EOF during WebSocket handshake");
        resp_buf.extend_from_slice(&tmp[..n]);
    };
    let header_str = std::str::from_utf8(&resp_buf[..header_end])
        .context("invalid UTF-8 in WebSocket handshake response")?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().context("empty WebSocket handshake response")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .context("malformed WebSocket status line")?;
    ensure!(
        status_code == "101",
        "WebSocket upgrade rejected with status {status_code}"
    );
    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_ok = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("upgrade") {
                has_upgrade = value.eq_ignore_ascii_case("websocket");
            } else if name.eq_ignore_ascii_case("connection") {
                has_connection = value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept_ok = value == expected_accept;
            }
        }
    }
    ensure!(
        has_upgrade,
        "missing or invalid Upgrade header in WebSocket response"
    );
    ensure!(
        has_connection,
        "missing or invalid Connection header in WebSocket response"
    );
    ensure!(
        accept_ok,
        "invalid Sec-WebSocket-Accept in WebSocket response"
    );
    let trailing = resp_buf[header_end + 4..].to_vec();
    Ok(WebSocketStream::from_partially_read(stream, trailing, Role::Client, None).await)
}

pub async fn connect(stream: Stream, authority: String, opts: &WsOptions) -> Result<Stream> {
    if opts.max_early_data == 0 {
        let req = build_request(&authority, opts, None)?;
        connect_with(stream, req, Shutdown::Close).await
    } else {
        Ok(Box::new(WsStream::pending(stream, authority, opts.clone())))
    }
}

pub async fn connect_with(
    stream: Stream,
    request: Request<()>,
    shutdown: Shutdown,
) -> Result<Stream> {
    let (ws, _) = client_async(request, stream).await?;
    Ok(Box::new(WsStream::ready(ws, Vec::new(), shutdown)))
}

/// Accepts the requests that `check` agrees with. Early data is ignored.
pub async fn accept_with(
    stream: Stream,
    shutdown: Shutdown,
    check: impl Fn(&WsServerRequest) -> Result<(), StatusCode> + Unpin,
) -> Result<Stream> {
    let respond = |req: &WsServerRequest, resp| match check(req) {
        Ok(()) => Ok(resp),
        Err(status) => Err(reject_response(status, "not found")),
    };
    let ws = accept_hdr_async(stream, respond).await?;
    Ok(Box::new(WsStream::ready(ws, Vec::new(), shutdown)))
}

pub async fn accept(stream: Stream, opts: &WsOptions) -> Result<Stream> {
    let expected_path = opts.path.split('?').next().unwrap_or(&opts.path).to_owned();
    let expected_headers = opts.headers.clone();
    let early_header = opts.early_data_header_name.clone();
    let max_early_data = opts.max_early_data;
    let mut early_data: Option<Vec<u8>> = None;

    let ws = accept_hdr_async(
        stream,
        |req: &WsServerRequest, mut resp: WsServerResponse| {
            if req.uri().path() != expected_path {
                return Err(reject_response(StatusCode::NOT_FOUND, "not found"));
            }
            for (name, expected) in &expected_headers {
                let Some(actual) = req
                    .headers()
                    .get(name.as_str())
                    .and_then(|v| v.to_str().ok())
                else {
                    return Err(reject_response(StatusCode::BAD_REQUEST, "missing header"));
                };
                let matches = if name.eq_ignore_ascii_case("host") {
                    actual.eq_ignore_ascii_case(expected)
                } else {
                    actual == expected
                };
                if !matches {
                    return Err(reject_response(StatusCode::FORBIDDEN, "header mismatch"));
                }
            }
            if let Some(raw_val) = req.headers().get(early_header.as_str()) {
                let is_ws_protocol = early_header.eq_ignore_ascii_case("sec-websocket-protocol");
                let early_limit = if max_early_data > 0 {
                    max_early_data
                } else {
                    MAX_EARLY_DATA_LIMIT
                };
                let text_opt = raw_val.to_str().ok();
                let decoded = text_opt.map(|text| {
                    let normalized: String = text
                        .trim()
                        .chars()
                        .map(|c| match c {
                            '+' => '-',
                            '/' => '_',
                            _ => c,
                        })
                        .filter(|&c| c != '=')
                        .collect();
                    if normalized.is_empty() {
                        Ok(Vec::new())
                    } else {
                        URL_SAFE_NO_PAD.decode(&normalized)
                    }
                });
                match decoded {
                    Some(Ok(bytes)) if !bytes.is_empty() => {
                        if bytes.len() > early_limit {
                            return Err(reject_response(
                                StatusCode::BAD_REQUEST,
                                "early data exceeds limit",
                            ));
                        }
                        early_data = Some(bytes);
                        if is_ws_protocol {
                            resp.headers_mut()
                                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, raw_val.clone());
                        }
                    }
                    Some(Ok(_)) => {
                        if is_ws_protocol {
                            resp.headers_mut()
                                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, raw_val.clone());
                        }
                    }
                    Some(Err(_)) | None => {
                        if !is_ws_protocol {
                            return Err(reject_response(
                                StatusCode::BAD_REQUEST,
                                "invalid base64url early data",
                            ));
                        }
                        if let Some(first_proto) = text_opt
                            .and_then(|s| s.split(',').next())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            && let Ok(val) = HeaderValue::from_str(first_proto)
                        {
                            resp.headers_mut()
                                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, val);
                        }
                    }
                }
            } else if let Some(subproto) = req.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL)
                && let Some(first_proto) = subproto
                    .to_str()
                    .ok()
                    .and_then(|s| s.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && let Ok(val) = HeaderValue::from_str(first_proto)
            {
                resp.headers_mut()
                    .insert(http::header::SEC_WEBSOCKET_PROTOCOL, val);
            }
            Ok(resp)
        },
    )
    .await?;

    Ok(Box::new(WsStream::ready(
        ws,
        early_data.unwrap_or_default(),
        Shutdown::Close,
    )))
}

type HandshakeFuture<S> = Pin<Box<dyn Future<Output = Result<WebSocketStream<S>>> + Send>>;

#[derive(Default)]
struct HandshakeWakers {
    wakers: Mutex<(Option<Waker>, Option<Waker>)>,
}

impl HandshakeWakers {
    fn register_read(&self, waker: &Waker) {
        let mut guard = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
        match &mut guard.0 {
            Some(existing) if existing.will_wake(waker) => {}
            slot => *slot = Some(waker.clone()),
        }
    }

    fn register_write(&self, waker: &Waker) {
        let mut guard = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
        match &mut guard.1 {
            Some(existing) if existing.will_wake(waker) => {}
            slot => *slot = Some(waker.clone()),
        }
    }

    fn wake_reader(&self) {
        let waker = self
            .wakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn wake_writer(&self) {
        let waker = self
            .wakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Wake for HandshakeWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let (read, write) = {
            let mut guard = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
            (guard.0.take(), guard.1.take())
        };
        if let Some(waker) = read {
            waker.wake();
        }
        if let Some(waker) = write {
            waker.wake();
        }
    }
}

enum WsState<S> {
    Pending {
        stream: Option<S>,
        authority: String,
        opts: WsOptions,
    },
    Handshaking {
        fut: HandshakeFuture<S>,
        wakers: Arc<HandshakeWakers>,
    },
    Ready(WebSocketStream<S>),
    Closed,
    /// The deferred handshake failed; both halves report it.
    Failed(String),
}

struct WsStream<S> {
    state: WsState<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_waker: Option<Waker>,
    write_closed: bool,
    shutdown: Shutdown,
}

impl<S> WsStream<S> {
    fn ready(ws: WebSocketStream<S>, early_data: Vec<u8>, shutdown: Shutdown) -> Self {
        Self {
            state: WsState::Ready(ws),
            read_buf: early_data,
            read_pos: 0,
            read_waker: None,
            write_closed: false,
            shutdown,
        }
    }

    fn pending(stream: S, authority: String, opts: WsOptions) -> Self {
        Self {
            state: WsState::Pending {
                stream: Some(stream),
                authority,
                opts,
            },
            read_buf: Vec::new(),
            read_pos: 0,
            read_waker: None,
            write_closed: false,
            shutdown: Shutdown::Close,
        }
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    fn poll_handshaking(&mut self, is_read: bool, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let WsState::Handshaking { fut, wakers } = &mut self.state else {
            unreachable!("poll_handshaking called outside Handshaking state");
        };
        if is_read {
            wakers.register_read(cx.waker());
        } else {
            wakers.register_write(cx.waker());
        }
        let dual_waker = Waker::from(Arc::clone(wakers));
        let mut dual_cx = Context::from_waker(&dual_waker);
        match fut.as_mut().poll(&mut dual_cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(ws)) => {
                if let WsState::Handshaking { wakers, .. } =
                    std::mem::replace(&mut self.state, WsState::Ready(ws))
                {
                    if is_read {
                        wakers.wake_writer();
                    } else {
                        wakers.wake_reader();
                    }
                }
                if !is_read {
                    self.wake_reader();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                if let WsState::Handshaking { wakers, .. } =
                    std::mem::replace(&mut self.state, WsState::Failed(err.to_string()))
                {
                    if is_read {
                        wakers.wake_writer();
                    } else {
                        wakers.wake_reader();
                    }
                }
                if !is_read {
                    self.wake_reader();
                }
                Poll::Ready(Err(io::Error::other(err.to_string())))
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let ws = match &mut this.state {
                WsState::Pending { .. } => {
                    match &mut this.read_waker {
                        Some(existing) if existing.will_wake(cx.waker()) => {}
                        slot => *slot = Some(cx.waker().clone()),
                    }
                    return Poll::Pending;
                }
                WsState::Handshaking { .. } => {
                    ready!(this.poll_handshaking(true, cx))?;
                    continue;
                }
                WsState::Ready(ws) => ws,
                WsState::Closed => return Poll::Ready(Ok(())),
                WsState::Failed(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
            };
            match ready!(Pin::new(ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.read_buf = data.to_vec();
                    this.read_pos = 0;
                }
                Some(Ok(Message::Text(text))) => {
                    if text.is_empty() {
                        continue;
                    }
                    this.read_buf = text.as_bytes().to_vec();
                    this.read_pos = 0;
                }
                Some(Ok(Message::Close(_))) | None => {
                    this.state = WsState::Closed;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Err(
                    WsError::ConnectionClosed
                    | WsError::AlreadyClosed
                    | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake),
                )) => {
                    this.state = WsState::Closed;
                    return Poll::Ready(Ok(()));
                }
                Some(Err(err)) => {
                    this.state = WsState::Closed;
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        loop {
            match &mut this.state {
                WsState::Pending {
                    stream,
                    authority,
                    opts,
                } => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let early_len = buf.len().min(opts.max_early_data);
                    let req = build_request(authority, opts, Some(&buf[..early_len]))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    let s = stream
                        .take()
                        .ok_or_else(|| io::Error::other("missing WebSocket stream"))?;
                    let allow_missing_subprotocol = opts
                        .early_data_header_name
                        .eq_ignore_ascii_case(DEFAULT_EARLY_DATA_HEADER);
                    let mut fut: HandshakeFuture<S> = Box::pin(async move {
                        client_ws_handshake(req, s, allow_missing_subprotocol).await
                    });
                    let wakers = Arc::new(HandshakeWakers::default());
                    let dual_waker = Waker::from(Arc::clone(&wakers));
                    let mut dual_cx = Context::from_waker(&dual_waker);
                    // Drive the handshake once immediately; early_len bytes are already
                    // buffered inside the HTTP Upgrade request so report them as written.
                    match fut.as_mut().poll(&mut dual_cx) {
                        Poll::Pending => {
                            this.state = WsState::Handshaking { fut, wakers };
                            this.wake_reader();
                            return Poll::Ready(Ok(early_len));
                        }
                        Poll::Ready(Ok(ws)) => {
                            this.state = WsState::Ready(ws);
                            this.wake_reader();
                            return Poll::Ready(Ok(early_len));
                        }
                        Poll::Ready(Err(err)) => {
                            this.state = WsState::Failed(err.to_string());
                            this.wake_reader();
                            return Poll::Ready(Err(io::Error::other(err.to_string())));
                        }
                    }
                }
                WsState::Handshaking { .. } => {
                    ready!(this.poll_handshaking(false, cx))?;
                }
                WsState::Ready(ws) => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    ready!(Pin::new(&mut *ws).poll_ready(cx))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    Pin::new(&mut *ws)
                        .start_send(Message::Binary(Bytes::copy_from_slice(buf)))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if let Poll::Ready(Err(e)) = Pin::new(ws).poll_flush(cx) {
                        return Poll::Ready(Err(io::Error::other(e.to_string())));
                    }
                    return Poll::Ready(Ok(buf.len()));
                }
                WsState::Closed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                WsState::Failed(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.state {
                WsState::Pending { .. } | WsState::Closed => return Poll::Ready(Ok(())),
                WsState::Failed(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
                WsState::Handshaking { .. } => {
                    ready!(this.poll_handshaking(false, cx))?;
                }
                WsState::Ready(ws) => {
                    return Pin::new(ws)
                        .poll_flush(cx)
                        .map_err(|e| io::Error::other(e.to_string()));
                }
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown == Shutdown::Flush {
            return self.poll_flush(cx);
        }
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.state {
                WsState::Pending { stream, .. } => {
                    if let Some(s) = stream.as_mut() {
                        ready!(Pin::new(s).poll_shutdown(cx))?;
                    }
                    this.write_closed = true;
                    this.state = WsState::Closed;
                    this.wake_reader();
                    return Poll::Ready(Ok(()));
                }
                WsState::Handshaking { .. } => {
                    if let Err(err) = ready!(this.poll_handshaking(false, cx)) {
                        this.write_closed = true;
                        return Poll::Ready(Err(err));
                    }
                }
                WsState::Ready(ws) => {
                    match ready!(Pin::new(ws).poll_close(cx)) {
                        Ok(()) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {}
                        Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                    }
                    // Keep WsState::Ready so reverse poll_read can still drain incoming frames.
                    this.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
                WsState::Closed | WsState::Failed(_) => {
                    this.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A deferred (early-data) handshake that fails while the write half is
    /// driving it must not look like a clean EOF to the read half.
    #[tokio::test]
    async fn failed_early_data_handshake_is_an_error_for_the_reader() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let _ = server.read(&mut buf).await;
            let _ = server
                .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                .await;
        });
        let opts = WsOptions {
            max_early_data: 2048,
            ..WsConfig::default().validate().unwrap()
        };
        let stream = WsStream::pending(client, "example.com".to_owned(), opts);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let read = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            reader.read(&mut buf).await
        });
        // The early data is accepted before the handshake result is known.
        assert_eq!(writer.write(b"hello").await.unwrap(), 5);
        assert!(writer.write(b"more").await.is_err());
        assert!(read.await.unwrap().is_err());
    }
}
