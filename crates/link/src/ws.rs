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
use bytes::BytesMut;
use calibox_transport::Stream;
use http::{
    Request, Response, StatusCode,
    header::{HeaderName, HeaderValue},
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        client::IntoClientRequest,
        handshake::{
            client::generate_request,
            derive_accept_key,
            server::{ErrorResponse, Request as WsServerRequest, Response as WsServerResponse},
        },
        protocol::Role,
    },
};

const DEFAULT_EARLY_DATA_HEADER: &str = "Sec-WebSocket-Protocol";
const MAX_EARLY_DATA_LIMIT: usize = 65536;
const MAX_WRITE_FRAME_PAYLOAD: usize = 64 * 1024;
const RX_SCRATCH_LEN: usize = 32 * 1024;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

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

enum EarlyDataError {
    InvalidBase64,
    ExceedsLimit,
}

fn decode_early_data(text: &str, limit: usize) -> std::result::Result<Vec<u8>, EarlyDataError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let unpadded = trimmed.trim_end_matches('=');
    let eq_count = trimmed.len() - unpadded.len();
    if unpadded.is_empty()
        || eq_count > 2
        || (eq_count > 0 && !trimmed.len().is_multiple_of(4))
        || unpadded.len() % 4 == 1
        || !unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    {
        return Err(EarlyDataError::InvalidBase64);
    }
    let decoded_len = unpadded.len() / 4 * 3 + (unpadded.len() % 4).saturating_sub(1);
    if decoded_len > limit {
        return Err(EarlyDataError::ExceedsLimit);
    }
    let res = if unpadded.bytes().any(|b| b == b'+' || b == b'/') {
        let normalized: String = unpadded
            .chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                _ => c,
            })
            .collect();
        URL_SAFE_NO_PAD.decode(&normalized)
    } else {
        URL_SAFE_NO_PAD.decode(unpadded)
    };
    res.map_err(|_| EarlyDataError::InvalidBase64)
}

async fn client_ws_handshake<S>(
    req: Request<()>,
    mut stream: S,
    allow_missing_subprotocol: bool,
) -> Result<ReadyWs<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let requested_subprotocols = match req.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL) {
        Some(val) => {
            let text = val
                .to_str()
                .context("invalid UTF-8 in Sec-WebSocket-Protocol request header")?;
            let list: Vec<String> = text
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if list.is_empty() { None } else { Some(list) }
        }
        None => None,
    };

    let (raw_req, sec_ws_key) = generate_request(req)?;
    let expected_accept = derive_accept_key(sec_ws_key.as_bytes());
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
    let mut status_parts = status_line.split_whitespace();
    let http_ver = status_parts
        .next()
        .context("malformed WebSocket status line")?;
    ensure!(
        http_ver.eq_ignore_ascii_case("HTTP/1.1"),
        "unexpected HTTP version in WebSocket response: {http_ver}"
    );
    let status_code = status_parts
        .next()
        .context("malformed WebSocket status line")?;
    ensure!(
        status_code == "101",
        "WebSocket upgrade rejected with status {status_code}"
    );

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_count = 0usize;
    let mut accept_ok = false;
    let mut returned_subprotocol: Option<&str> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("upgrade") {
                has_upgrade |= value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("websocket"));
            } else if name.eq_ignore_ascii_case("connection") {
                has_connection |= value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept_count += 1;
                accept_ok = value == expected_accept;
            } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
                ensure!(
                    value.is_empty(),
                    "unexpected Sec-WebSocket-Extensions in WebSocket response"
                );
            } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                ensure!(
                    returned_subprotocol.is_none(),
                    "duplicate Sec-WebSocket-Protocol in WebSocket response"
                );
                returned_subprotocol = Some(value);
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
        accept_count == 1 && accept_ok,
        "invalid Sec-WebSocket-Accept in WebSocket response"
    );
    match (&requested_subprotocols, returned_subprotocol) {
        (Some(allowed), Some(actual)) => {
            ensure!(
                allowed.iter().any(|p| p == actual),
                "server returned unrequested Sec-WebSocket-Protocol: {actual}"
            );
        }
        (Some(_), None) if !allow_missing_subprotocol => {
            anyhow::bail!("missing Sec-WebSocket-Protocol in WebSocket response");
        }
        (Some(_), None) => {}
        (None, Some(actual)) => {
            anyhow::bail!("unexpected Sec-WebSocket-Protocol in WebSocket response: {actual}");
        }
        (None, None) => {}
    }

    let trailing = &resp_buf[header_end + 4..];
    Ok(ReadyWs::new(stream, Role::Client, trailing))
}

pub async fn connect(stream: Stream, authority: String, opts: &WsOptions) -> Result<Stream> {
    if opts.max_early_data == 0 {
        let req = build_request(&authority, opts, None)?;
        connect_with(stream, req).await
    } else {
        Ok(Box::new(WsStream::pending(stream, authority, opts.clone())))
    }
}

pub async fn connect_with(stream: Stream, request: Request<()>) -> Result<Stream> {
    let ws = client_ws_handshake(stream_request(request), stream, false).await?;
    Ok(Box::new(WsStream::ready(ws, Vec::new())))
}

#[inline]
fn stream_request(request: Request<()>) -> Request<()> {
    request
}

/// Accepts the requests that `check` agrees with. Early data is ignored.
pub async fn accept_with(
    stream: Stream,
    check: impl Fn(&WsServerRequest) -> Result<(), StatusCode> + Unpin,
) -> Result<Stream> {
    let respond = |req: &WsServerRequest, resp| match check(req) {
        Ok(()) => Ok(resp),
        Err(status) => Err(reject_response(status, "not found")),
    };
    let ws = accept_hdr_async(stream, respond).await?;
    Ok(Box::new(WsStream::ready(
        ReadyWs::new(ws.into_inner(), Role::Server, &[]),
        Vec::new(),
    )))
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
                let decoded = text_opt.map(|text| decode_early_data(text, early_limit));
                match decoded {
                    Some(Ok(bytes)) if !bytes.is_empty() => {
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
                    Some(Err(EarlyDataError::ExceedsLimit)) => {
                        return Err(reject_response(
                            StatusCode::BAD_REQUEST,
                            "early data exceeds limit",
                        ));
                    }
                    Some(Err(EarlyDataError::InvalidBase64)) | None => {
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
        ReadyWs::new(ws.into_inner(), Role::Server, &[]),
        early_data.unwrap_or_default(),
    )))
}

fn protocol_err(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn is_valid_wire_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn is_benign_close_io_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

fn apply_mask(mut buf: &mut [u8], mask: [u8; 4], mut offset: usize) {
    offset &= 3;
    while !buf.is_empty() && offset != 0 {
        buf[0] ^= mask[offset];
        buf = &mut buf[1..];
        offset = (offset + 1) & 3;
    }
    for chunk in buf.chunks_exact_mut(4) {
        chunk[0] ^= mask[0];
        chunk[1] ^= mask[1];
        chunk[2] ^= mask[2];
        chunk[3] ^= mask[3];
    }
    let rem = buf.chunks_exact_mut(4).into_remainder();
    for (i, b) in rem.iter_mut().enumerate() {
        *b ^= mask[i];
    }
}

fn append_frame(dst: &mut Vec<u8>, role: Role, opcode: u8, payload: &[u8]) {
    let masked = matches!(role, Role::Client);
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let len = payload.len();
    dst.reserve(14 + len);
    dst.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        dst.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        dst.push(mask_bit | 126);
        dst.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        dst.push(mask_bit | 127);
        dst.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if masked {
        let mask: [u8; 4] = rand::random();
        dst.extend_from_slice(&mask);
        let start = dst.len();
        dst.extend_from_slice(payload);
        apply_mask(&mut dst[start..], mask, 0);
    } else {
        dst.extend_from_slice(payload);
    }
}

enum HeaderParse {
    NeedMore,
    Control {
        opcode: u8,
        hdr_len: usize,
        total_hdr_len: usize,
        payload_len: usize,
        masked: bool,
    },
    Data {
        opcode: u8,
        fin: bool,
        hdr_len: usize,
        total_hdr_len: usize,
        payload_len: usize,
        masked: bool,
    },
}

/// Post-handshake RFC 6455 frame stream with independent read/write half-close states.
///
/// Receiving a `Close` frame surfaces clean EOF on `poll_read` without disabling `poll_write`,
/// allowing the local side to finish transmitting any remaining response frames before sending its
/// reply `Close` frame in `poll_shutdown`. Conversely, `poll_shutdown` sends our `Close` frame
/// without shutting down the underlying transport until the peer has also closed.
struct ReadyWs<S> {
    io: S,
    role: Role,
    rx_wire: BytesMut,
    rx_scratch: Box<[u8]>,
    rx_data_remaining: usize,
    rx_mask: Option<([u8; 4], usize)>,
    rx_in_fragment: bool,
    rx_data_fin: bool,
    peer_closed: bool,
    peer_close_code: Option<u16>,
    pending_pong: Option<Vec<u8>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    tx_needs_flush: bool,
    read_io_waker: Option<Waker>,
    writer_waiting: bool,
    close_queued: bool,
    write_closed: bool,
}

impl<S> ReadyWs<S> {
    fn new(io: S, role: Role, initial_wire: &[u8]) -> Self {
        let mut rx_wire = BytesMut::with_capacity(initial_wire.len().max(4096));
        if !initial_wire.is_empty() {
            rx_wire.extend_from_slice(initial_wire);
        }
        Self {
            io,
            role,
            rx_wire,
            rx_scratch: vec![0u8; RX_SCRATCH_LEN].into_boxed_slice(),
            rx_data_remaining: 0,
            rx_mask: None,
            rx_in_fragment: false,
            rx_data_fin: true,
            peer_closed: false,
            peer_close_code: None,
            pending_pong: None,
            tx_buf: Vec::new(),
            tx_pos: 0,
            tx_needs_flush: false,
            read_io_waker: None,
            writer_waiting: false,
            close_queued: false,
            write_closed: false,
        }
    }

    fn parse_next_header(&self) -> io::Result<HeaderParse> {
        if self.rx_wire.len() < 2 {
            return Ok(HeaderParse::NeedMore);
        }
        let b0 = self.rx_wire[0];
        let b1 = self.rx_wire[1];
        if (b0 & 0x70) != 0 {
            return Err(protocol_err("non-zero WebSocket RSV bits"));
        }
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        if matches!(self.role, Role::Server) && !masked {
            return Err(protocol_err("unmasked WebSocket frame from client"));
        }
        if matches!(self.role, Role::Client) && masked {
            return Err(protocol_err("masked WebSocket frame from server"));
        }

        let is_control = (opcode & 0x08) != 0;
        if is_control && !fin {
            return Err(protocol_err("fragmented WebSocket control frame"));
        }

        let len7 = (b1 & 0x7f) as usize;
        let (hdr_len, payload_len) = match len7 {
            0..=125 => (2usize, len7),
            126 => {
                if is_control {
                    return Err(protocol_err("WebSocket control frame exceeds 125 bytes"));
                }
                if self.rx_wire.len() < 4 {
                    return Ok(HeaderParse::NeedMore);
                }
                let len16 = u16::from_be_bytes([self.rx_wire[2], self.rx_wire[3]]) as usize;
                if len16 < 126 {
                    return Err(protocol_err("non-minimal WebSocket frame length"));
                }
                (4, len16)
            }
            127 => {
                if is_control {
                    return Err(protocol_err("WebSocket control frame exceeds 125 bytes"));
                }
                if self.rx_wire.len() < 10 {
                    return Ok(HeaderParse::NeedMore);
                }
                let raw = [
                    self.rx_wire[2],
                    self.rx_wire[3],
                    self.rx_wire[4],
                    self.rx_wire[5],
                    self.rx_wire[6],
                    self.rx_wire[7],
                    self.rx_wire[8],
                    self.rx_wire[9],
                ];
                let len64 = u64::from_be_bytes(raw);
                if (len64 >> 63) != 0 || len64 <= u16::MAX as u64 {
                    return Err(protocol_err("invalid 64-bit WebSocket frame length"));
                }
                let len = usize::try_from(len64)
                    .map_err(|_| protocol_err("WebSocket frame exceeds platform usize"))?;
                (10, len)
            }
            _ => unreachable!(),
        };

        let total_hdr_len = hdr_len + if masked { 4 } else { 0 };
        if self.rx_wire.len() < total_hdr_len {
            return Ok(HeaderParse::NeedMore);
        }

        if is_control {
            if self.rx_wire.len() < total_hdr_len + payload_len {
                return Ok(HeaderParse::NeedMore);
            }
            Ok(HeaderParse::Control {
                opcode,
                hdr_len,
                total_hdr_len,
                payload_len,
                masked,
            })
        } else {
            Ok(HeaderParse::Data {
                opcode,
                fin,
                hdr_len,
                total_hdr_len,
                payload_len,
                masked,
            })
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ReadyWs<S> {
    fn poll_drain_tx_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => {
                    self.writer_waiting = true;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => {
                    self.writer_waiting = false;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.writer_waiting = false;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte to WebSocket transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_pos += n;
                    self.tx_needs_flush = true;
                }
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        self.writer_waiting = false;
        Poll::Ready(Ok(()))
    }

    fn poll_drain_and_flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_tx_buf(cx))?;
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Pending => {
                self.tx_needs_flush = true;
                self.writer_waiting = true;
                Poll::Pending
            }
            Poll::Ready(res) => {
                self.tx_needs_flush = false;
                self.writer_waiting = false;
                Poll::Ready(res)
            }
        }
    }

    fn register_read_waker(&mut self, waker: &Waker) {
        match &mut self.read_io_waker {
            Some(existing) if existing.will_wake(waker) => {}
            slot => *slot = Some(waker.clone()),
        }
    }

    /// Opportunistically drives pending Pong or residual buffered frame bytes from `poll_read`
    /// only when no writer task is currently parked on `self.io`'s write waker.
    fn try_bg_drive_tx(&mut self, cx: &mut Context<'_>) {
        if self.writer_waiting || self.write_closed {
            return;
        }
        if !self.close_queued
            && self.tx_pos == self.tx_buf.len()
            && let Some(pong) = self.pending_pong.take()
        {
            self.tx_buf.clear();
            self.tx_pos = 0;
            append_frame(&mut self.tx_buf, self.role, OP_PONG, &pong);
        }
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.tx_pos += n;
                    self.tx_needs_flush = true;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                _ => return,
            }
        }
        if !self.tx_buf.is_empty() {
            self.tx_buf.clear();
            self.tx_pos = 0;
        }
        if self.tx_needs_flush
            && let Poll::Ready(_) = Pin::new(&mut self.io).poll_flush(cx)
        {
            self.tx_needs_flush = false;
        }
    }

    fn poll_fill_rx_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut rbuf = ReadBuf::new(&mut self.rx_scratch);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut rbuf))?;
        let filled = rbuf.filled();
        let n = filled.len();
        if n > 0 {
            self.rx_wire.extend_from_slice(filled);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let poll = self.poll_read_inner(cx, buf);
        if poll.is_pending() {
            self.register_read_waker(cx.waker());
        }
        poll
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.try_bg_drive_tx(cx);

        loop {
            if self.peer_closed {
                return Poll::Ready(Ok(()));
            }

            if self.rx_data_remaining > 0 {
                if !self.rx_wire.is_empty() {
                    let n = self
                        .rx_wire
                        .len()
                        .min(self.rx_data_remaining)
                        .min(buf.remaining());
                    let mut chunk = self.rx_wire.split_to(n);
                    if let Some((mask, offset)) = &mut self.rx_mask {
                        apply_mask(&mut chunk, *mask, *offset);
                        *offset = (*offset + n) & 3;
                    }
                    buf.put_slice(&chunk);
                    self.rx_data_remaining -= n;
                    if self.rx_data_remaining == 0 {
                        self.rx_mask = None;
                        if self.rx_data_fin {
                            self.rx_in_fragment = false;
                        }
                    }
                    return Poll::Ready(Ok(()));
                }

                let limit = self
                    .rx_data_remaining
                    .min(buf.remaining())
                    .min(self.rx_scratch.len());
                let mut rbuf = ReadBuf::new(&mut self.rx_scratch[..limit]);
                ready!(Pin::new(&mut self.io).poll_read(cx, &mut rbuf))?;
                let filled = rbuf.filled_mut();
                if filled.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF mid WebSocket frame",
                    )));
                }
                let n = filled.len();
                if let Some((mask, offset)) = &mut self.rx_mask {
                    apply_mask(filled, *mask, *offset);
                    *offset = (*offset + n) & 3;
                }
                buf.put_slice(filled);
                self.rx_data_remaining -= n;
                if self.rx_data_remaining == 0 {
                    self.rx_mask = None;
                    if self.rx_data_fin {
                        self.rx_in_fragment = false;
                    }
                }
                return Poll::Ready(Ok(()));
            }

            match self.parse_next_header()? {
                HeaderParse::NeedMore => {
                    let n = ready!(self.poll_fill_rx_wire(cx))?;
                    if n == 0 {
                        if self.rx_wire.is_empty() && !self.rx_in_fragment {
                            self.peer_closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF during WebSocket frame",
                        )));
                    }
                }
                HeaderParse::Control {
                    opcode,
                    hdr_len,
                    total_hdr_len,
                    payload_len,
                    masked,
                } => {
                    let mask = masked.then(|| {
                        [
                            self.rx_wire[hdr_len],
                            self.rx_wire[hdr_len + 1],
                            self.rx_wire[hdr_len + 2],
                            self.rx_wire[hdr_len + 3],
                        ]
                    });
                    let _ = self.rx_wire.split_to(total_hdr_len);
                    let mut payload = self.rx_wire.split_to(payload_len);
                    if let Some(m) = mask {
                        apply_mask(&mut payload, m, 0);
                    }
                    match opcode {
                        OP_CLOSE => {
                            if payload.len() == 1 {
                                return Poll::Ready(Err(protocol_err(
                                    "invalid 1-byte WebSocket close payload",
                                )));
                            }
                            let truncated = self.rx_in_fragment;
                            let echo_code = if truncated {
                                1002
                            } else if payload.len() >= 2 {
                                let code = u16::from_be_bytes([payload[0], payload[1]]);
                                if is_valid_wire_close_code(code)
                                    && std::str::from_utf8(&payload[2..]).is_ok()
                                {
                                    code
                                } else {
                                    1002
                                }
                            } else {
                                1000
                            };
                            self.peer_closed = true;
                            self.peer_close_code = Some(echo_code);
                            if self.write_closed && !self.writer_waiting {
                                let _ = Pin::new(&mut self.io).poll_shutdown(cx);
                            }
                            if truncated {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "WebSocket closed mid fragmented message",
                                )));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        OP_PING => {
                            if !self.close_queued && !self.write_closed {
                                self.pending_pong = Some(payload.to_vec());
                                self.try_bg_drive_tx(cx);
                            }
                        }
                        OP_PONG => {}
                        _ => {
                            return Poll::Ready(Err(protocol_err(
                                "unknown WebSocket control opcode",
                            )));
                        }
                    }
                }
                HeaderParse::Data {
                    opcode,
                    fin,
                    hdr_len,
                    total_hdr_len,
                    payload_len,
                    masked,
                } => {
                    match opcode {
                        OP_CONTINUATION => {
                            if !self.rx_in_fragment {
                                return Poll::Ready(Err(protocol_err(
                                    "unexpected WebSocket continuation frame",
                                )));
                            }
                        }
                        OP_TEXT | OP_BINARY => {
                            if self.rx_in_fragment {
                                return Poll::Ready(Err(protocol_err(
                                    "new WebSocket data frame while fragmented message in progress",
                                )));
                            }
                            if !fin {
                                self.rx_in_fragment = true;
                            }
                        }
                        _ => {
                            return Poll::Ready(Err(protocol_err("unknown WebSocket data opcode")));
                        }
                    }
                    let mask = masked.then(|| {
                        [
                            self.rx_wire[hdr_len],
                            self.rx_wire[hdr_len + 1],
                            self.rx_wire[hdr_len + 2],
                            self.rx_wire[hdr_len + 3],
                        ]
                    });
                    let _ = self.rx_wire.split_to(total_hdr_len);
                    if payload_len == 0 {
                        if fin {
                            self.rx_in_fragment = false;
                        }
                        continue;
                    }
                    self.rx_data_remaining = payload_len;
                    self.rx_data_fin = fin;
                    self.rx_mask = mask.map(|m| (m, 0));
                }
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.close_queued || self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain_tx_buf(cx))?;
        self.tx_buf.clear();
        self.tx_pos = 0;
        if let Some(pong) = self.pending_pong.take() {
            append_frame(&mut self.tx_buf, self.role, OP_PONG, &pong);
        }
        let n = buf.len().min(MAX_WRITE_FRAME_PAYLOAD);
        append_frame(&mut self.tx_buf, self.role, OP_BINARY, &buf[..n]);
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte to WebSocket transport",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.tx_pos += written;
                    self.tx_needs_flush = true;
                }
            }
        }
        if self.tx_pos == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_pos = 0;
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.tx_needs_flush = false,
                Poll::Ready(Err(e)) => {
                    self.tx_needs_flush = false;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => self.tx_needs_flush = true,
            }
        }
        if (self.tx_pos < self.tx_buf.len() || self.tx_needs_flush)
            && let Some(waker) = self.read_io_waker.take()
        {
            waker.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if !self.close_queued
            && self.tx_pos == self.tx_buf.len()
            && let Some(pong) = self.pending_pong.take()
        {
            self.tx_buf.clear();
            self.tx_pos = 0;
            append_frame(&mut self.tx_buf, self.role, OP_PONG, &pong);
        }
        self.poll_drain_and_flush_io(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if !self.close_queued {
            if let Err(e) = ready!(self.poll_drain_tx_buf(cx)) {
                if self.peer_closed && is_benign_close_io_err(&e) {
                    self.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(e));
            }
            self.tx_buf.clear();
            self.tx_pos = 0;
            if let Some(pong) = self.pending_pong.take() {
                append_frame(&mut self.tx_buf, self.role, OP_PONG, &pong);
            }
            let close_code = self.peer_close_code.unwrap_or(1000).to_be_bytes();
            append_frame(&mut self.tx_buf, self.role, OP_CLOSE, &close_code);
            self.close_queued = true;
        }

        if let Err(e) = ready!(self.poll_drain_and_flush_io(cx)) {
            if self.peer_closed && is_benign_close_io_err(&e) {
                self.write_closed = true;
                return Poll::Ready(Ok(()));
            }
            self.write_closed = true;
            return Poll::Ready(Err(e));
        }

        if self.peer_closed {
            match Pin::new(&mut self.io).poll_shutdown(cx) {
                Poll::Pending => {
                    self.writer_waiting = true;
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) if is_benign_close_io_err(&e) => {}
                Poll::Ready(Err(e)) => {
                    self.writer_waiting = false;
                    self.write_closed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        self.writer_waiting = false;
        self.write_closed = true;
        Poll::Ready(Ok(()))
    }
}

type HandshakeFuture<S> = Pin<Box<dyn Future<Output = Result<ReadyWs<S>>> + Send>>;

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
    Ready(Box<ReadyWs<S>>),
    /// The deferred handshake failed; both halves report it.
    Failed(String),
}

struct WsStream<S> {
    state: WsState<S>,
    early_buf: Vec<u8>,
    early_pos: usize,
    read_waker: Option<Waker>,
    write_closed: bool,
}

impl<S> WsStream<S> {
    fn ready(ws: ReadyWs<S>, early_data: Vec<u8>) -> Self {
        Self {
            state: WsState::Ready(Box::new(ws)),
            early_buf: early_data,
            early_pos: 0,
            read_waker: None,
            write_closed: false,
        }
    }

    fn pending(stream: S, authority: String, opts: WsOptions) -> Self {
        Self {
            state: WsState::Pending {
                stream: Some(stream),
                authority,
                opts,
            },
            early_buf: Vec::new(),
            early_pos: 0,
            read_waker: None,
            write_closed: false,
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
                    std::mem::replace(&mut self.state, WsState::Ready(Box::new(ws)))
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
            if this.early_pos < this.early_buf.len() {
                let avail = &this.early_buf[this.early_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.early_pos += n;
                if this.early_pos == this.early_buf.len() {
                    this.early_buf.clear();
                    this.early_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match &mut this.state {
                WsState::Pending { .. } => {
                    match &mut this.read_waker {
                        Some(existing) if existing.will_wake(cx.waker()) => {}
                        slot => *slot = Some(cx.waker().clone()),
                    }
                    return Poll::Pending;
                }
                WsState::Handshaking { .. } => {
                    ready!(this.poll_handshaking(true, cx))?;
                }
                WsState::Ready(ws) => return ws.poll_read(cx, buf),
                WsState::Failed(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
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
                            this.state = WsState::Ready(Box::new(ws));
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
                WsState::Ready(ws) => return ws.poll_write(cx, buf),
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
                WsState::Pending { .. } => return Poll::Ready(Ok(())),
                WsState::Failed(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
                WsState::Handshaking { .. } => {
                    ready!(this.poll_handshaking(false, cx))?;
                }
                WsState::Ready(ws) => return ws.poll_flush(cx),
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.state {
                WsState::Pending {
                    stream,
                    authority,
                    opts,
                } => {
                    let req = build_request(authority, opts, None)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    let s = stream
                        .take()
                        .ok_or_else(|| io::Error::other("missing WebSocket stream"))?;
                    let fut: HandshakeFuture<S> =
                        Box::pin(async move { client_ws_handshake(req, s, false).await });
                    let wakers = Arc::new(HandshakeWakers::default());
                    this.state = WsState::Handshaking { fut, wakers };
                    this.wake_reader();
                }
                WsState::Handshaking { .. } => {
                    if let Err(err) = ready!(this.poll_handshaking(false, cx)) {
                        this.write_closed = true;
                        return Poll::Ready(Err(err));
                    }
                }
                WsState::Ready(ws) => {
                    ready!(ws.poll_shutdown(cx))?;
                    this.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
                WsState::Failed(err) => {
                    let msg = err.clone();
                    this.write_closed = true;
                    return Poll::Ready(Err(io::Error::other(msg)));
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

    #[tokio::test]
    async fn client_half_close_propagates_eof_and_receives_full_response() {
        for payload_len in [3usize, 512 * 1024] {
            let opts = WsConfig::default().validate().unwrap();
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let s_opts = opts.clone();
            let server_task = tokio::spawn(async move {
                let mut ws = accept(Box::new(s_raw), &s_opts).await.unwrap();
                let mut req = Vec::new();
                ws.read_to_end(&mut req).await.unwrap();
                assert_eq!(req.len(), payload_len);
                let mut resp = b"RESP:".to_vec();
                resp.extend_from_slice(&req);
                ws.write_all(&resp).await.unwrap();
                ws.shutdown().await.unwrap();
            });

            let mut client_ws = connect(Box::new(c_raw), "example.com".to_owned(), &opts)
                .await
                .unwrap();
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            client_ws.write_all(&payload).await.unwrap();
            client_ws.shutdown().await.unwrap();

            let mut received = Vec::new();
            client_ws.read_to_end(&mut received).await.unwrap();
            assert_eq!(&received[..5], b"RESP:");
            assert_eq!(&received[5..], payload.as_slice());
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn server_half_close_allows_client_to_continue_writing() {
        let opts = WsConfig::default().validate().unwrap();
        let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
        let s_opts = opts.clone();
        let server_task = tokio::spawn(async move {
            let mut ws = accept(Box::new(s_raw), &s_opts).await.unwrap();
            ws.write_all(b"banner-first").await.unwrap();
            ws.shutdown().await.unwrap();

            let mut tail = Vec::new();
            ws.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail.len(), 128 * 1024);
            assert!(tail.iter().all(|&b| b == 0x5a));
        });

        let mut client_ws = connect(Box::new(c_raw), "example.com".to_owned(), &opts)
            .await
            .unwrap();
        let mut banner = Vec::new();
        client_ws.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"banner-first");

        let client_payload = vec![0x5au8; 128 * 1024];
        client_ws.write_all(&client_payload).await.unwrap();
        client_ws.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn pending_early_data_zero_byte_shutdown_completes_handshake() {
        let server_opts = WsConfig::default().validate().unwrap();
        let client_opts = WsOptions {
            max_early_data: 2048,
            ..server_opts.clone()
        };
        let (c_raw, s_raw) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut ws = accept(Box::new(s_raw), &server_opts).await.unwrap();
            let mut req = Vec::new();
            ws.read_to_end(&mut req).await.unwrap();
            assert!(req.is_empty());
            ws.write_all(b"eof-ack").await.unwrap();
            ws.shutdown().await.unwrap();
        });

        let mut client_ws = connect(Box::new(c_raw), "example.com".to_owned(), &client_opts)
            .await
            .unwrap();
        client_ws.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client_ws.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"eof-ack");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn fragmented_frames_interleaved_ping_and_pipelined_post_101_bytes() {
        let (c_raw, mut s_raw) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let end = loop {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                let n = s_raw.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                req_buf.extend_from_slice(&tmp[..n]);
            };
            let hdr_text = std::str::from_utf8(&req_buf[..end]).unwrap();
            let key = hdr_text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim())
                })
                .unwrap();
            let accept_val = derive_accept_key(key.as_bytes());
            let mut wire = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            )
            .into_bytes();
            // Fragment 1 (FIN=0, Binary, "hel") immediately pipelined after 101 headers
            wire.extend_from_slice(&[0x02, 3, b'h', b'e', b'l']);
            // Interleaved Ping (FIN=1, Ping, "hb")
            wire.extend_from_slice(&[0x89, 2, b'h', b'b']);
            // Continuation (FIN=1, Cont, "lo!")
            wire.extend_from_slice(&[0x80, 3, b'l', b'o', b'!']);
            // Close(1000)
            wire.extend_from_slice(&[0x88, 2, 0x03, 0xe8]);
            s_raw.write_all(&wire).await.unwrap();
            s_raw.flush().await.unwrap();

            // Read back the client's masked Pong("hb") frame (2 hdr + 4 mask + 2 payload = 8 bytes)
            let mut pong = [0u8; 8];
            s_raw.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong[0], 0x8A);
            assert_eq!(pong[1], 0x80 | 2);
            let mask = [pong[2], pong[3], pong[4], pong[5]];
            let mut body = [pong[6], pong[7]];
            apply_mask(&mut body, mask, 0);
            assert_eq!(&body, b"hb");
        });

        let opts = WsConfig::default().validate().unwrap();
        let mut client_ws = connect(Box::new(c_raw), "example.com".to_owned(), &opts)
            .await
            .unwrap();
        let mut out = Vec::new();
        client_ws.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello!");
        client_ws.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    struct GatedIo<S> {
        inner: S,
        state: Arc<Mutex<GateState>>,
    }

    struct GateState {
        allow_write: bool,
        allow_flush: bool,
        write_waker: Option<Waker>,
    }

    impl<S> GatedIo<S> {
        fn new(inner: S) -> (Self, Arc<Mutex<GateState>>) {
            let state = Arc::new(Mutex::new(GateState {
                allow_write: true,
                allow_flush: true,
                write_waker: None,
            }));
            (
                Self {
                    inner,
                    state: Arc::clone(&state),
                },
                state,
            )
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for GatedIo<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for GatedIo<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            {
                let mut g = self.state.lock().unwrap();
                if !g.allow_write {
                    g.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            {
                let mut g = self.state.lock().unwrap();
                if !g.allow_flush {
                    g.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn split_reader_drives_buffered_write_and_flush() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let opts = WsConfig::default().validate().unwrap();
        let c_opts = opts.clone();

        let client_task = tokio::spawn(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut ws = connect(Box::new(tcp), "example.com".to_owned(), &c_opts)
                .await
                .unwrap();
            let mut req = [0u8; 15];
            ws.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"request-payload");
            ws.write_all(b"reply-ok").await.unwrap();
            ws.shutdown().await.unwrap();
        });

        let (s_tcp, _) = listener.accept().await.unwrap();
        let (gated, gate) = GatedIo::new(s_tcp);
        let ws = accept(Box::new(gated), &opts).await.unwrap();
        {
            let mut g = gate.lock().unwrap();
            g.allow_write = false;
            g.allow_flush = false;
        }

        let (mut reader, mut writer) = tokio::io::split(ws);
        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let reader_task = tokio::spawn(async move {
            let mut parked_tx = Some(parked_tx);
            let mut reply = [0u8; 8];
            let mut pos = 0usize;
            std::future::poll_fn(|cx| {
                while pos < reply.len() {
                    let mut rbuf = ReadBuf::new(&mut reply[pos..]);
                    match Pin::new(&mut reader).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            assert!(n > 0, "unexpected EOF");
                            pos += n;
                        }
                        Poll::Ready(Err(e)) => panic!("read failed: {e}"),
                        Poll::Pending => {
                            if let Some(tx) = parked_tx.take() {
                                let _ = tx.send(());
                            }
                            return Poll::Pending;
                        }
                    }
                }
                Poll::Ready(())
            })
            .await;
            assert_eq!(&reply, b"reply-ok");
            let _ = done_tx.send(());
            reader
        });

        // Wait until reader is parked on poll_read before writer buffers a frame.
        parked_rx.await.unwrap();

        let writer_task = tokio::spawn(async move {
            writer.write_all(b"request-payload").await.unwrap();
            // Writer stays idle until reader receives the peer's reply.
            done_rx.await.unwrap();
            writer
        });

        tokio::task::yield_now().await;
        {
            let mut g = gate.lock().unwrap();
            g.allow_write = true;
            if let Some(w) = g.write_waker.take() {
                w.wake();
            }
        }
        tokio::task::yield_now().await;
        {
            let mut g = gate.lock().unwrap();
            g.allow_flush = true;
            if let Some(w) = g.write_waker.take() {
                w.wake();
            }
        }

        let reader = tokio::time::timeout(std::time::Duration::from_secs(2), reader_task)
            .await
            .expect("split reader did not flush buffered frame")
            .unwrap();
        let writer = writer_task.await.unwrap();
        let mut ws = reader.unsplit(writer);
        ws.shutdown().await.unwrap();
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn close_mid_fragment_is_an_error_for_the_reader() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let opts = WsConfig::default().validate().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept(Box::new(tcp), &opts).await.unwrap();
            let mut out = Vec::new();
            ws.read_to_end(&mut out).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            resp.extend_from_slice(&tmp[..n]);
        }

        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut wire = Vec::new();
        // FIN=0, OP_BINARY, masked, "part1"
        wire.push(OP_BINARY);
        wire.push(0x80 | 5);
        wire.extend_from_slice(&mask);
        let mut frag = *b"part1";
        apply_mask(&mut frag, mask, 0);
        wire.extend_from_slice(&frag);
        // FIN=1, OP_CLOSE(1000), masked — no terminating continuation frame
        wire.push(0x80 | OP_CLOSE);
        wire.push(0x80 | 2);
        wire.extend_from_slice(&mask);
        let mut close_body = 1000u16.to_be_bytes();
        apply_mask(&mut close_body, mask, 0);
        wire.extend_from_slice(&close_body);
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let err = tokio::time::timeout(std::time::Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .expect_err("truncated fragmented message before Close must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn malformed_early_data_padding_is_rejected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let opts = WsConfig {
            max_early_data: Some(64),
            early_data_header_name: Some("X-Early-Data".to_owned()),
            ..WsConfig::default()
        }
        .validate()
        .unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept(Box::new(tcp), &opts).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "X-Early-Data: AA=BB\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&tmp[..n]);
        }
        drop(client);

        assert!(
            server_task.await.unwrap().is_err(),
            "mid-string '=' in early data must be rejected"
        );
        assert!(
            resp.starts_with(b"HTTP/1.1 400"),
            "unexpected response: {}",
            String::from_utf8_lossy(&resp)
        );
    }
}
