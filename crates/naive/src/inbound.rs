//! Clean-room NaiveProxy inbound listener supporting HTTP/2, HTTP/1.1 (TLS or cleartext
//! reverse-proxy backend), and HTTP/3 (QUIC), with `sing-uot` v1/v2 UDP relay, constant-time
//! Basic Auth user attribution, and active-probing resistant decoy masquerade / TCP fallback.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use calibox_transport::net::{
    Congestion, accept_with, listen_tcp_with_interface, std_udp_listener_with_interface,
    tune_udp_socket,
};
use calibox_transport::{Flow, Handler, Host, Origin, Stream, Target};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri, header};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional_with_sizes,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::debug;

use crate::config::{FallbackTarget, Inbound, Masquerade};
use crate::h2_stream::H2Stream;
use crate::h3_wire::{
    H3_FRAME_DATA, H3BidiStream, encode_h3_response_headers, init_h3_connection,
    parse_h3_request_headers, put_varint, read_initial_headers_frame,
};
use crate::masquerade::{DecoyBudget, DecoyResponse, DecoySite, Held};
use crate::padding::{
    HEADER_PADDING, HEADER_PADDING_TYPE_REPLY, PaddedStream, PaddingMode,
    negotiate_request_padding, server_padding_header,
};
use crate::tls::{build_quic_server_config, build_tcp_server_config};
use crate::uot::{detect_uot_version, serve_uot_stream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const H1_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_EOF_DRAIN_IDLE: Duration = Duration::from_millis(150);
const MAX_H1_HEADER_BYTES: usize = 32 * 1024;
const MAX_H1_DECOY_BODY_BYTES: usize = 4 * 1024 * 1024;
const DECOY_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const DECOY_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const DECOY_SEND_TIMEOUT: Duration = Duration::from_secs(60);
const RELAY_BUF_SIZE: usize = 128 * 1024;
const UDP_SOCKET_BUF: usize = 7 * 1024 * 1024;
const TCP_HANDSHAKE_CONCURRENCY: usize = 512;
const FALLBACK_CONCURRENCY: usize = 256;
const QUIC_CONCURRENCY_PER_CONN: usize = 384;
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Constant-time SHA-256 lookup table for HTTP `Proxy-Authorization: Basic <base64>` credentials.
pub(crate) struct AuthTable {
    entries: Vec<([u8; 32], usize)>,
}

impl AuthTable {
    pub(crate) fn from_inbound(config: &Inbound) -> Self {
        let entries = config
            .users
            .iter()
            .enumerate()
            .map(|(idx, u)| {
                let raw = format!("{}:{}", u.username, u.password);
                let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
                (digest, idx)
            })
            .collect();
        Self { entries }
    }

    pub(crate) fn verify_headers(&self, headers: &HeaderMap) -> Option<usize> {
        let hv = headers.get(header::PROXY_AUTHORIZATION)?;
        let raw = hv.to_str().ok()?.trim();
        let b64 = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))?
            .trim();
        let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        let candidate: [u8; 32] = Sha256::digest(&decoded).into();

        let mut matched: Option<usize> = None;
        for (expected, idx) in &self.entries {
            if bool::from(expected.ct_eq(&candidate)) {
                matched = Some(*idx);
            }
        }
        matched
    }
}

struct SharedState {
    inbound_name: String,
    auth: AuthTable,
    decoy: DecoySite,
    decoy_budget: DecoyBudget,
    probe_resistance: bool,
    allow_tcp: bool,
    udp_over_tcp: bool,
    stream_window: u32,
    conn_window: u32,
    fallback: Option<FallbackTarget>,
    fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
    fallback_limit: Arc<Semaphore>,
    handler: Arc<dyn Handler>,
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler).await?.await
}

pub async fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    prepare_with_interface(listen, name, config, None, handler).await
}

pub async fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
    config.check()?;
    let (use_tcp, use_udp) = config.listen_networks();

    let tcp_listener = if use_tcp {
        Some(listen_tcp_with_interface(
            listen,
            config.tfo.for_listener(),
            interface,
        )?)
    } else {
        None
    };

    let quic_endpoint = if use_udp {
        let tls = config
            .tls
            .as_ref()
            .context("naive UDP HTTP/3 inbound requires tls")?;
        let server_cfg = build_quic_server_config(
            tls,
            config.quic_congestion_control,
            config.effective_stream_window(),
            config.effective_connection_window(),
        )?;
        let sock = std_udp_listener_with_interface(listen, true, interface)
            .with_context(|| format!("bind naive QUIC UDP port {}", listen.port()))?;
        tune_udp_socket(&sock, UDP_SOCKET_BUF);
        Some(quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            sock,
            Arc::new(quinn::TokioRuntime),
        )?)
    } else {
        None
    };

    prepare_with_bound(tcp_listener, quic_endpoint, name, config, handler)
}

pub fn prepare_with_listener(
    listener: TcpListener,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    config.check()?;
    prepare_with_bound(Some(listener), None, name, config, handler)
}

fn prepare_with_bound(
    tcp_listener: Option<TcpListener>,
    quic_endpoint: Option<quinn::Endpoint>,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    let decoy = match &config.masquerade {
        Some(m) => DecoySite::from_config(m)?,
        None => DecoySite::from_config(&Masquerade::NotFound)?,
    };
    let acceptor = match &config.tls {
        Some(tls) => Some(TlsAcceptor::from(build_tcp_server_config(
            tls,
            config.fallback_for_alpn.as_ref(),
        )?)),
        None => None,
    };
    let congestion = config
        .congestion
        .clone()
        .map(|c| c.with_name("inbound", &name));

    let shared = Arc::new(SharedState {
        inbound_name: name,
        auth: AuthTable::from_inbound(&config),
        decoy,
        decoy_budget: DecoyBudget::new(DECOY_BUDGET_BYTES),
        probe_resistance: config.probe_resistance,
        allow_tcp: config.allow_tcp,
        udp_over_tcp: config.allow_udp && config.udp_over_tcp,
        stream_window: config.effective_stream_window(),
        conn_window: config.effective_connection_window(),
        fallback: config.fallback.clone(),
        fallback_for_alpn: config.fallback_for_alpn.clone(),
        fallback_limit: Arc::new(Semaphore::new(FALLBACK_CONCURRENCY)),
        handler,
    });

    Ok(async move {
        match (tcp_listener, quic_endpoint) {
            (Some(tcp), Some(quic)) => {
                let s1 = Arc::clone(&shared);
                let s2 = shared;
                tokio::try_join!(
                    run_tcp_loop(tcp, acceptor, congestion, s1),
                    run_quic_loop(quic, s2),
                )?;
                Ok(())
            }
            (Some(tcp), None) => run_tcp_loop(tcp, acceptor, congestion, shared).await,
            (None, Some(quic)) => run_quic_loop(quic, shared).await,
            (None, None) => Ok(()),
        }
    })
}

// ============================================================================
// TCP Loop (TLS + Cleartext HTTP/2 & HTTP/1.1 + Raw Prefix Fallback)
// ============================================================================

async fn run_tcp_loop(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    congestion: Option<Congestion>,
    shared: Arc<SharedState>,
) -> Result<()> {
    let listener = Arc::new(listener);
    let mut accept_fn = {
        let listener = Arc::clone(&listener);
        move || {
            let listener = Arc::clone(&listener);
            async move { listener.accept().await }
        }
    };
    let hs_limit = Arc::new(Semaphore::new(TCP_HANDSHAKE_CONCURRENCY));

    loop {
        let (tcp, peer) = accept_with(&mut accept_fn).await?;
        let Ok(permit) = hs_limit.clone().try_acquire_owned() else {
            debug!("naive TCP handshake limit reached; dropping {peer}");
            drop(tcp);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        if let Some(cc) = &congestion {
            cc.apply(&tcp);
        }
        let acceptor = acceptor.clone();
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _ = handle_tcp_client(tcp, peer, acceptor, permit, shared).await;
        });
    }
}

async fn handle_tcp_client(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    acceptor: Option<TlsAcceptor>,
    permit: tokio::sync::OwnedSemaphorePermit,
    shared: Arc<SharedState>,
) -> Result<()> {
    let (stream, negotiated_alpn): (Stream, Option<String>) = if let Some(acc) = acceptor {
        let tls_stream = timeout(HANDSHAKE_TIMEOUT, acc.accept(tcp)).await??;
        let alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        (Box::new(tls_stream), alpn)
    } else {
        (Box::new(tcp), None)
    };
    drop(permit);

    // If `fallback-for-alpn` specifies an explicit route for a non-H2/non-H1.1 ALPN, dispatch immediately.
    if let Some(alpn_str) = negotiated_alpn.as_deref()
        && !matches!(alpn_str, "h2" | "http/1.1")
        && let Some(map) = &shared.fallback_for_alpn
        && let Some(fb) = map.get(alpn_str)
    {
        return relay_raw_fallback(stream, Vec::new(), peer, fb, &shared).await;
    }

    if negotiated_alpn.as_deref() == Some("h2") {
        return serve_h2_connection(stream, peer, shared).await;
    }

    // Peek leading bytes to distinguish H2 connection preface (`PRI * HTTP/2.0...`),
    // HTTP/1.1 methods, or arbitrary non-HTTP traffic eligible for raw `fallback`.
    let mut prefix = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let (mut stream, n) = match timeout(H1_HEADER_TIMEOUT, stream.take_first_read(&mut tmp)).await {
        Ok(Ok((_, 0))) | Err(_) => return Ok(()),
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return Err(e.into()),
    };
    prefix.extend_from_slice(&tmp[..n]);

    // If prefix could still match the 24-byte H2 preface, read up to 24 bytes when needed.
    while prefix.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&prefix) {
        let mut more = [0u8; 24];
        let want = H2_PREFACE.len() - prefix.len();
        match timeout(Duration::from_secs(2), stream.read(&mut more[..want])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => prefix.extend_from_slice(&more[..k]),
            Ok(Err(e)) => return Err(e.into()),
        }
    }

    if prefix.starts_with(H2_PREFACE) {
        let io = PrefixedStream::new(prefix, stream);
        return serve_h2_connection(io, peer, shared).await;
    }

    if !looks_like_http1(&prefix)
        && let Some(fb) = &shared.fallback
    {
        return relay_raw_fallback(stream, prefix, peer, fb, &shared).await;
    }

    serve_h1_connection(stream, prefix, peer, shared).await
}

trait TakeFirstRead: Sized {
    async fn take_first_read(self, buf: &mut [u8]) -> io::Result<usize_with_self<Self>>;
}

#[allow(non_camel_case_types)]
type usize_with_self<T> = (T, usize);

impl TakeFirstRead for Stream {
    async fn take_first_read(mut self, buf: &mut [u8]) -> io::Result<(Self, usize)> {
        let n = self.read(buf).await?;
        Ok((self, n))
    }
}

fn looks_like_http1(prefix: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"CONNECT ",
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
    ];
    METHODS
        .iter()
        .any(|m| prefix.starts_with(m) || m.starts_with(prefix))
}

// ============================================================================
// HTTP/2 Server
// ============================================================================

async fn serve_h2_connection<I>(io: I, peer: SocketAddr, shared: Arc<SharedState>) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(shared.stream_window)
        .initial_connection_window_size(shared.conn_window)
        .max_concurrent_streams(1024);
    let mut conn = timeout(HANDSHAKE_TIMEOUT, builder.handshake(io)).await??;
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            next = conn.accept() => {
                let Some(item) = next else { break };
                let (req, respond) = item?;
                let shared = Arc::clone(&shared);
                tasks.spawn(async move {
                    let _ = handle_h2_request(req, respond, peer, shared).await;
                });
            }
        }
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle_h2_request(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    shared: Arc<SharedState>,
) -> Result<()> {
    let (parts, mut recv_body) = req.into_parts();
    if parts.method == Method::CONNECT {
        if let Some(user_idx) = shared.auth.verify_headers(&parts.headers) {
            let target = extract_connect_target(&parts.uri, &parts.headers)?;
            let (pad_mode, send_type_reply) = negotiate_request_padding(&parts.headers);
            let mut resp_builder = Response::builder().status(StatusCode::OK);
            if pad_mode == PaddingMode::Variant1 {
                resp_builder = resp_builder.header(HEADER_PADDING, server_padding_header());
                if send_type_reply {
                    resp_builder = resp_builder
                        .header(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("1"));
                }
            } else if send_type_reply {
                resp_builder =
                    resp_builder.header(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("0"));
            }
            let resp = resp_builder.body(())?;
            let send_stream = respond.send_response(resp, false)?;
            let raw_h2 = H2Stream::new(send_stream, recv_body);
            let tunnel: Stream = match pad_mode {
                PaddingMode::Variant1 => Box::new(PaddedStream::new(raw_h2)),
                PaddingMode::None => Box::new(raw_h2),
            };
            return dispatch_authenticated_tunnel(tunnel, target, peer, user_idx, &shared).await;
        } else if !shared.probe_resistance {
            let resp = Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header(header::PROXY_AUTHENTICATE, "Basic realm=\"naive\"")
                .body(())?;
            let _ = respond.send_response(resp, true);
            return Ok(());
        }
    }

    // Active-probing resistant decoy website path for unauthenticated CONNECT or GET/POST/HEAD.
    // A CONNECT stream stays open, so its answer must not wait for the end of a body.
    let mut held = Held::default();
    let mut body_buf = BytesMut::new();
    if parts.method != Method::CONNECT {
        timeout(DECOY_BODY_TIMEOUT, async {
            while let Some(chunk) = recv_body.data().await {
                let chunk = chunk?;
                recv_body.flow_control().release_capacity(chunk.len())?;
                if body_buf.len() + chunk.len() > MAX_H1_DECOY_BODY_BYTES {
                    break;
                }
                shared.decoy_budget.reserve(&mut held, chunk.len())?;
                body_buf.extend_from_slice(&chunk);
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
    }
    let decoy_resp = shared
        .decoy
        .handle(
            &parts.method,
            &parts.uri,
            &parts.headers,
            body_buf.freeze(),
            &shared.decoy_budget,
        )
        .await;
    drop(held);
    send_h2_decoy_response(&mut respond, recv_body, decoy_resp).await
}

async fn send_h2_decoy_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    recv: h2::RecvStream,
    decoy: DecoyResponse,
) -> Result<()> {
    let mut builder = Response::builder().status(decoy.status);
    if let Some(hmap) = builder.headers_mut() {
        for (k, v) in &decoy.headers {
            hmap.append(k.clone(), v.clone());
        }
    }
    let has_body = !decoy.body.is_empty();
    let resp = builder.body(())?;
    let send = respond.send_response(resp, !has_body)?;
    if has_body {
        let mut stream = H2Stream::new(send, recv);
        timeout(DECOY_SEND_TIMEOUT, async {
            stream.write_all(&decoy.body).await?;
            stream.shutdown().await
        })
        .await??;
    }
    Ok(())
}

// ============================================================================
// HTTP/1.1 Server (`CONNECT` + Decoy Web Server + Raw Fallback)
// ============================================================================

async fn serve_h1_connection(
    mut stream: Stream,
    initial_prefix: Vec<u8>,
    peer: SocketAddr,
    shared: Arc<SharedState>,
) -> Result<()> {
    let mut buf = BytesMut::from(initial_prefix.as_slice());

    loop {
        let parsed = loop {
            if let Some(res) = try_parse_h1_head(&buf)? {
                break res;
            }
            if buf.len() >= MAX_H1_HEADER_BYTES {
                bail!("HTTP/1.1 header block exceeds limit");
            }
            let mut tmp = [0u8; 4096];
            let n = match timeout(H1_HEADER_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => return Ok(()),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
            };
            buf.extend_from_slice(&tmp[..n]);
        };

        let (head_len, method, raw_target, headers) = parsed;
        buf.advance(head_len);

        if method == Method::CONNECT {
            if let Some(user_idx) = shared.auth.verify_headers(&headers) {
                let uri: Uri = raw_target.parse().unwrap_or_else(|_| Uri::from_static("/"));
                let target = extract_connect_target(&uri, &headers)
                    .or_else(|_| parse_authority_target(&raw_target))?;
                let (pad_mode, send_type_reply) = negotiate_request_padding(&headers);
                let mut resp = Vec::with_capacity(192);
                resp.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
                if pad_mode == PaddingMode::Variant1 {
                    let pad_val = server_padding_header();
                    resp.extend_from_slice(b"Padding: ");
                    resp.extend_from_slice(pad_val.as_bytes());
                    resp.extend_from_slice(b"\r\n");
                    if send_type_reply {
                        resp.extend_from_slice(b"Padding-Type-Reply: 1\r\n");
                    }
                } else if send_type_reply {
                    resp.extend_from_slice(b"Padding-Type-Reply: 0\r\n");
                }
                resp.extend_from_slice(b"\r\n");
                stream.write_all(&resp).await?;
                stream.flush().await?;

                let base_io: Stream = if buf.is_empty() {
                    stream
                } else {
                    Box::new(PrefixedStream::new(buf.to_vec(), stream))
                };
                let tunnel: Stream = match pad_mode {
                    PaddingMode::Variant1 => Box::new(PaddedStream::new(base_io)),
                    PaddingMode::None => base_io,
                };
                return dispatch_authenticated_tunnel(tunnel, target, peer, user_idx, &shared)
                    .await;
            } else if !shared.probe_resistance {
                stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"naive\"\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await?;
                stream.flush().await?;
                return Ok(());
            }
        }

        // Read bounded content-length body if present on normal HTTP/1.1 decoy request.
        let content_len = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        ensure!(
            content_len <= MAX_H1_DECOY_BODY_BYTES,
            "oversized HTTP/1.1 decoy request body"
        );
        let mut held = Held::default();
        shared.decoy_budget.reserve(&mut held, content_len)?;
        timeout(DECOY_BODY_TIMEOUT, async {
            while buf.len() < content_len {
                if stream.read_buf(&mut buf).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Ok::<(), io::Error>(())
        })
        .await??;
        let req_body = buf.split_to(content_len).freeze();
        let uri: Uri = raw_target.parse().unwrap_or_else(|_| Uri::from_static("/"));
        let decoy = shared
            .decoy
            .handle(&method, &uri, &headers, req_body, &shared.decoy_budget)
            .await;
        drop(held);
        timeout(
            DECOY_SEND_TIMEOUT,
            write_h1_decoy_response(&mut stream, &decoy),
        )
        .await??;

        let want_close = headers
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("close"))
            || method == Method::CONNECT;
        if want_close {
            return Ok(());
        }
    }
}

fn try_parse_h1_head(buf: &[u8]) -> Result<Option<(usize, Method, String, HeaderMap)>> {
    let mut raw_headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut raw_headers);
    match req.parse(buf)? {
        httparse::Status::Partial => Ok(None),
        httparse::Status::Complete(head_len) => {
            let method = Method::from_bytes(req.method.context("missing HTTP method")?.as_bytes())?;
            let path = req.path.context("missing HTTP target")?.to_owned();
            let mut map = HeaderMap::new();
            for h in req.headers.iter() {
                let name = http::HeaderName::from_bytes(h.name.as_bytes())?;
                let val = HeaderValue::from_bytes(h.value)?;
                map.append(name, val);
            }
            Ok(Some((head_len, method, path, map)))
        }
    }
}

async fn write_h1_decoy_response(stream: &mut Stream, decoy: &DecoyResponse) -> Result<()> {
    let reason = decoy.status.canonical_reason().unwrap_or("OK");
    let inline_body = decoy.body.len() <= 32 * 1024;
    let mut head = Vec::with_capacity(256 + if inline_body { decoy.body.len() } else { 0 });
    head.extend_from_slice(format!("HTTP/1.1 {} {reason}\r\n", decoy.status.as_u16()).as_bytes());
    for (k, v) in &decoy.headers {
        head.extend_from_slice(k.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(v.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    if inline_body {
        head.extend_from_slice(&decoy.body);
        stream.write_all(&head).await?;
    } else {
        stream.write_all(&head).await?;
        stream.write_all(&decoy.body).await?;
    }
    stream.flush().await?;
    Ok(())
}

// ============================================================================
// HTTP/3 (QUIC) Server
// ============================================================================

struct EndpointDropGuard(quinn::Endpoint);

impl Drop for EndpointDropGuard {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"shutdown");
    }
}

async fn run_quic_loop(endpoint: quinn::Endpoint, shared: Arc<SharedState>) -> Result<()> {
    let guard = EndpointDropGuard(endpoint);
    let mut conns = JoinSet::new();

    loop {
        tokio::select! {
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            incoming = guard.0.accept() => {
                let Some(incoming) = incoming else { return Ok(()) };
                let shared = Arc::clone(&shared);
                conns.spawn(async move {
                    let _ = handle_quic_connection(incoming, shared).await;
                });
            }
        }
    }
}

async fn handle_quic_connection(incoming: quinn::Incoming, shared: Arc<SharedState>) -> Result<()> {
    let conn = timeout(HANDSHAKE_TIMEOUT, incoming).await??;
    let peer = conn.remote_address();
    init_h3_connection(&conn).await?;

    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            bidi = conn.accept_bi(), if streams.len() < QUIC_CONCURRENCY_PER_CONN => {
                let Ok((send, recv)) = bidi else { break };
                let shared = Arc::clone(&shared);
                streams.spawn(async move {
                    let _ = handle_h3_stream(send, recv, peer, shared).await;
                });
            }
        }
    }
    while streams.join_next().await.is_some() {}
    Ok(())
}

async fn handle_h3_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    shared: Arc<SharedState>,
) -> Result<()> {
    let hdr_block = timeout(HANDSHAKE_TIMEOUT, read_initial_headers_frame(&mut recv)).await??;
    let req = parse_h3_request_headers(&hdr_block)?;

    if req.method == Method::CONNECT && req.protocol.is_none() {
        if let Some(user_idx) = shared.auth.verify_headers(&req.headers) {
            let uri = req.to_uri()?;
            let target = extract_connect_target(&uri, &req.headers)?;
            let (pad_mode, send_type_reply) = negotiate_request_padding(&req.headers);
            let mut resp_headers = HeaderMap::new();
            if pad_mode == PaddingMode::Variant1 {
                resp_headers.insert(HEADER_PADDING, server_padding_header());
                if send_type_reply {
                    resp_headers.insert(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("1"));
                }
            } else if send_type_reply {
                resp_headers.insert(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("0"));
            }
            let frame = encode_h3_response_headers(StatusCode::OK, &resp_headers);
            send.write_all(&frame).await?;

            let h3_stream = H3BidiStream::new(send, recv);
            let tunnel: Stream = match pad_mode {
                PaddingMode::Variant1 => Box::new(PaddedStream::new(h3_stream)),
                PaddingMode::None => Box::new(h3_stream),
            };
            return dispatch_authenticated_tunnel(tunnel, target, peer, user_idx, &shared).await;
        } else if !shared.probe_resistance {
            let mut h = HeaderMap::new();
            h.insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"naive\""),
            );
            let frame = encode_h3_response_headers(StatusCode::PROXY_AUTHENTICATION_REQUIRED, &h);
            send.write_all(&frame).await?;
            let _ = send.finish();
            return Ok(());
        }
    }

    // Decoy HTTP/3 website path (reads bounded request DATA + FIN except on open CONNECT streams,
    // so `quinn::RecvStream` consumes client FIN cleanly without emitting `STOP_SENDING`).
    let uri = req.to_uri().unwrap_or_else(|_| Uri::from_static("/"));
    let mut h3_stream = H3BidiStream::new(send, recv);
    let mut held = Held::default();
    let mut req_body = BytesMut::new();
    if req.method != Method::CONNECT {
        let _ = timeout(DECOY_BODY_TIMEOUT, async {
            let mut tmp = [0u8; 8192];
            while req_body.len() < MAX_H1_DECOY_BODY_BYTES {
                match timeout(Duration::from_secs(5), h3_stream.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => {
                        if shared.decoy_budget.reserve(&mut held, n).is_err() {
                            break;
                        }
                        req_body.extend_from_slice(&tmp[..n]);
                    }
                    _ => break,
                }
            }
        })
        .await;
    }
    let decoy = shared
        .decoy
        .handle(
            &req.method,
            &uri,
            &req.headers,
            req_body.freeze(),
            &shared.decoy_budget,
        )
        .await;
    drop(held);
    let H3BidiStreamParts(mut send) = H3BidiStreamParts::into_send(h3_stream);
    timeout(DECOY_SEND_TIMEOUT, async {
        let hdr_frame = encode_h3_response_headers(decoy.status, &decoy.headers);
        send.write_all(&hdr_frame).await?;
        if !decoy.body.is_empty() {
            let mut head = BytesMut::with_capacity(16);
            put_varint(&mut head, H3_FRAME_DATA);
            put_varint(&mut head, decoy.body.len() as u64);
            send.write_all(&head).await?;
            send.write_all(&decoy.body).await?;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    let _ = send.finish();
    Ok(())
}

struct H3BidiStreamParts(quinn::SendStream);

impl H3BidiStreamParts {
    fn into_send(stream: H3BidiStream) -> Self {
        Self(stream.into_send_stream())
    }
}

// ============================================================================
// Shared Target Parsing, Tunnel Relay & Prefix Replay
// ============================================================================

pub(crate) fn extract_connect_target(uri: &Uri, headers: &HeaderMap) -> Result<Target> {
    if let Some(custom) = headers
        .get("-connect-authority")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_authority_target(custom);
    }
    if let Some(auth) = uri.authority() {
        return parse_authority_target(auth.as_str());
    }
    if let Some(host_hdr) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_authority_target(host_hdr);
    }
    bail!("CONNECT request missing target authority")
}

pub(crate) fn parse_authority_target(raw: &str) -> Result<Target> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty CONNECT authority");
    let (host_str, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .context("unclosed IPv6 bracket in CONNECT authority")?;
        let p = tail
            .strip_prefix(':')
            .context("missing port in IPv6 CONNECT authority")?;
        (h, p)
    } else {
        s.rsplit_once(':')
            .context("CONNECT authority missing ':port'")?
    };
    ensure!(!host_str.is_empty(), "empty host in CONNECT authority");
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid CONNECT port '{port_str}'"))?;
    let host = match host_str.parse::<std::net::IpAddr>() {
        Ok(ip) => Host::Ip(ip),
        Err(_) => {
            ensure!(
                !host_str
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()),
                "invalid domain in CONNECT authority"
            );
            Host::Domain(host_str.to_owned())
        }
    };
    Ok(Target::new(host, port))
}

async fn dispatch_authenticated_tunnel(
    tunnel: Stream,
    target: Target,
    peer: SocketAddr,
    user_idx: usize,
    shared: &SharedState,
) -> Result<()> {
    let origin = Origin::new(shared.inbound_name.clone(), peer).user(Some(user_idx));
    if let Some(uot_ver) = detect_uot_version(&target) {
        if !shared.udp_over_tcp {
            bail!("naive inbound has UDP relay disabled");
        }
        return serve_uot_stream(tunnel, origin, uot_ver, Arc::clone(&shared.handler)).await;
    }

    ensure!(shared.allow_tcp, "naive inbound has TCP relay disabled");
    ensure!(target.port != 0, "CONNECT target port must be non-zero");
    let flow = Flow::new(target, origin);
    let (upstream, close) = timeout(UPSTREAM_DIAL_TIMEOUT, shared.handler.open_tcp(flow)).await??;
    close
        .run_until_cancelled(relay_tunnel_with_eof_drain(tunnel, upstream))
        .await
        .transpose()?;
    Ok(())
}

/// Relays bytes bidirectionally between `tunnel` (HTTP/2, HTTP/3, or HTTP/1.1 `CONNECT`) and
/// `upstream`, propagating client-first half-close (`END_STREAM` -> TCP `SHUT_WR`) cleanly while
/// bounding idle wait after origin-initiated EOF so Chromium Cronet `BidirectionalStream` clients
/// receive `END_STREAM` + `RST_STREAM(NO_ERROR)` without hanging.
async fn relay_tunnel_with_eof_drain(tunnel: Stream, upstream: Stream) -> io::Result<()> {
    let (mut t_rd, mut t_wr) = tokio::io::split(tunnel);
    let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
    let (u_eof_tx, mut u_eof_rx) = tokio::sync::watch::channel(false);

    let down = async move {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = u_rd.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            t_wr.write_all(&buf[..n]).await?;
        }
        t_wr.flush().await?;
        t_wr.shutdown().await?;
        let _ = u_eof_tx.send(true);
        Ok::<(), io::Error>(())
    };

    let up = async move {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = if *u_eof_rx.borrow() {
                match timeout(UPSTREAM_EOF_DRAIN_IDLE, t_rd.read(&mut buf)).await {
                    Ok(res) => res?,
                    Err(_) => break,
                }
            } else {
                tokio::select! {
                    res = t_rd.read(&mut buf) => res?,
                    changed = u_eof_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        continue;
                    }
                }
            };
            if n == 0 {
                let _ = u_wr.flush().await;
                let _ = u_wr.shutdown().await;
                break;
            }
            u_wr.write_all(&buf[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };

    tokio::try_join!(down, up)?;
    Ok(())
}

async fn relay_raw_fallback(
    stream: Stream,
    prefix: Vec<u8>,
    peer: SocketAddr,
    fb: &FallbackTarget,
    shared: &SharedState,
) -> Result<()> {
    let Ok(_permit) = shared.fallback_limit.clone().try_acquire_owned() else {
        return Ok(());
    };
    let target = parse_authority_target(&format!("{}:{}", fb.server, fb.port))?;
    let flow = Flow::new(target, Origin::new(shared.inbound_name.clone(), peer));
    let Ok(Ok((mut upstream, close))) =
        timeout(UPSTREAM_DIAL_TIMEOUT, shared.handler.open_tcp(flow)).await
    else {
        return Ok(());
    };

    let activity = Arc::new(AtomicU64::new(0));
    let mut client = ActivityPrefixedIo {
        prefix,
        pos: 0,
        inner: stream,
        activity: Arc::clone(&activity),
    };
    let idle_watchdog = async {
        let mut last = activity.load(Ordering::Relaxed);
        loop {
            tokio::time::sleep(FALLBACK_IDLE_TIMEOUT).await;
            let cur = activity.load(Ordering::Relaxed);
            if cur == last {
                break;
            }
            last = cur;
        }
    };
    tokio::select! {
        _ = idle_watchdog => {}
        _ = close.run_until_cancelled(copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            32 * 1024,
            32 * 1024,
        )) => {}
    }
    Ok(())
}

struct PrefixedStream {
    prefix: Bytes,
    inner: Stream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: Stream) -> Self {
        Self {
            prefix: Bytes::from(prefix),
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ActivityPrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: Stream,
    activity: Arc<AtomicU64>,
}

impl AsyncRead for ActivityPrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if n > 0 {
                self.activity.fetch_add(1, Ordering::Relaxed);
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.fetch_add(1, Ordering::Relaxed);
        }
        poll
    }
}

impl AsyncWrite for ActivityPrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.activity.fetch_add(1, Ordering::Relaxed);
        }
        poll
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
