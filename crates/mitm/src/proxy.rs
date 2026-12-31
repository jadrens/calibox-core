use anyhow::{Context, Result, bail, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::time::timeout;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::MitmRuntime;
use crate::capture::{
    CaptureStore, CaptureSummary, CapturedDetail, CapturedExchange, NewFrame, RewriteDiff, Update,
    authority, now_rfc3339,
};
use crate::matcher::normalize_host;
use crate::rewrite::{
    ContentEncodingKind, decompress_deflate, decompress_gzip, header_value, is_valid_header_name,
    is_valid_header_value, parse_content_encoding, restrict_accept_encoding,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_INTERIM_RESPONSES: usize = 16;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the upstream may take to start answering. Long polling and slow
/// APIs legitimately stay silent far longer than an idle keep-alive client.
const HTTP_RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(300);
/// Idle limit while relaying a response body (SSE and other streams).
const HTTP_RESPONSE_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// After one direction of an upgraded (101) connection ends, how long the
/// other direction may keep going before both sockets are closed.
const UPGRADED_HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
struct HttpTimeouts {
    /// Client request reads, request forwarding and error replies.
    io: Duration,
    /// Waiting for the first byte of the upstream response.
    response_head: Duration,
    /// Idle time between reads/writes while relaying the response.
    response_body: Duration,
}

impl HttpTimeouts {
    const DEFAULT: Self = Self {
        io: HTTP_IDLE_TIMEOUT,
        response_head: HTTP_RESPONSE_HEAD_TIMEOUT,
        response_body: HTTP_RESPONSE_BODY_IDLE_TIMEOUT,
    };
}

impl From<Duration> for HttpTimeouts {
    fn from(all: Duration) -> Self {
        Self {
            io: all,
            response_head: all,
            response_body: all,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectedProtocol {
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
        tls_version: Option<String>,
    },
    Http,
    Ssh {
        client_banner: Option<String>,
    },
    Other,
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
    b"CONNECT ",
];

/// Detect whether the initial bytes of a TCP stream look like a TLS ClientHello
/// (extracting SNI, ALPN, and TLS version), an HTTP/1.x request, or an SSH banner.
pub fn detect_protocol(buf: &[u8]) -> DetectedProtocol {
    if buf.len() >= 3
        && buf[0] == 0x16
        && buf[1] == 0x03
        && buf[2] <= 0x04
        && (buf.len() < 6 || buf[5] == 0x01)
    {
        let (sni, alpn, tls_version) = parse_tls_client_hello(buf);
        return DetectedProtocol::Tls {
            sni,
            alpn,
            tls_version,
        };
    }
    if HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return DetectedProtocol::Http;
    }
    if buf.starts_with(b"SSH-") {
        return DetectedProtocol::Ssh {
            client_banner: parse_ssh_banner(buf),
        };
    }
    DetectedProtocol::Other
}

/// Returns `true` when `buf` is empty or holds a partial TLS ClientHello (without
/// parsed SNI yet), a partial HTTP/1.x method prefix, or a partial SSH banner,
/// indicating the caller should read additional bytes before finalizing protocol detection.
pub fn needs_more_protocol_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    // Partial TLS record header or incomplete ClientHello record.
    if buf[0] == 0x16 {
        if buf.len() >= 2 && buf[1] != 0x03 {
            return false;
        }
        if buf.len() >= 3 && buf[2] > 0x04 {
            return false;
        }
        if buf.len() < 5 {
            return true;
        }
        if buf.len() >= 6 && buf[5] != 0x01 {
            return false;
        }
        let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if buf.len() >= 5usize.saturating_add(rec_len) {
            return false;
        }
        // Keep reading until we have the full ClientHello record (capped by caller's peek buffer)
        // or at least SNI if record is larger than caller's peek cap.
        return parse_tls_client_hello(buf).0.is_none()
            || buf.len() < 5usize.saturating_add(rec_len).min(2048);
    }
    // Partial SSH banner prefix ("SSH-" ... "\n").
    if buf.starts_with(b"SSH-") {
        return !buf.contains(&b'\n') && buf.len() < 255;
    }
    if b"SSH-".starts_with(buf) {
        return true;
    }
    // Partial HTTP/1.x method prefix (e.g. "GE" before "T ").
    if HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return false;
    }
    HTTP_METHODS.iter().any(|m| m.starts_with(buf))
}

fn parse_ssh_banner(buf: &[u8]) -> Option<String> {
    if !buf.starts_with(b"SSH-") {
        return None;
    }
    let end = buf
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(buf.len())
        .min(255);
    let s = std::str::from_utf8(&buf[..end]).ok()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn tls_version_name(major: u8, minor: u8) -> Option<String> {
    match (major, minor) {
        (0x03, 0x00) => Some("SSL 3.0".into()),
        (0x03, 0x01) => Some("TLS 1.0".into()),
        (0x03, 0x02) => Some("TLS 1.1".into()),
        (0x03, 0x03) => Some("TLS 1.2".into()),
        (0x03, 0x04) => Some("TLS 1.3".into()),
        _ => None,
    }
}

/// Minimal TLS ClientHello parser extracting SNI, ALPN protocols, and highest offered TLS version.
fn parse_tls_client_hello(data: &[u8]) -> (Option<String>, Vec<String>, Option<String>) {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
        return (None, Vec::new(), None);
    }
    let rec_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    let Some(record) = data.get(5..5 + rec_len.min(data.len() - 5)) else {
        return (None, Vec::new(), None);
    };
    if record.len() < 6 || record[0] != 0x01 {
        return (None, Vec::new(), None);
    }
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    let mut version = tls_version_name(record[4], record[5]);

    let mut pos = 4usize; // handshake header
    let Some(next) = pos.checked_add(2 + 32) else {
        return (sni, alpn, version);
    };
    pos = next;
    let Some(&sid_len_u8) = record.get(pos) else {
        return (sni, alpn, version);
    };
    let Some(next) = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(usize::from(sid_len_u8)))
    else {
        return (sni, alpn, version);
    };
    pos = next;
    let (Some(&cs0), Some(&cs1)) = (record.get(pos), record.get(pos.wrapping_add(1))) else {
        return (sni, alpn, version);
    };
    let cs_len = usize::from(u16::from_be_bytes([cs0, cs1]));
    let Some(next) = pos.checked_add(2).and_then(|p| p.checked_add(cs_len)) else {
        return (sni, alpn, version);
    };
    pos = next;
    let Some(&comp_len_u8) = record.get(pos) else {
        return (sni, alpn, version);
    };
    let Some(next) = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(usize::from(comp_len_u8)))
    else {
        return (sni, alpn, version);
    };
    pos = next;
    let (Some(&ext0), Some(&ext1)) = (record.get(pos), record.get(pos.wrapping_add(1))) else {
        return (sni, alpn, version);
    };
    let ext_len = usize::from(u16::from_be_bytes([ext0, ext1]));
    let Some(next) = pos.checked_add(2) else {
        return (sni, alpn, version);
    };
    pos = next;
    let ext_end = pos.saturating_add(ext_len).min(record.len());
    while pos.checked_add(4).is_some_and(|next| next <= ext_end) {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([record[pos + 2], record[pos + 3]]));
        pos += 4;
        let Some(ext_payload_end) = pos.checked_add(len) else {
            break;
        };
        if ext_payload_end > ext_end {
            break;
        }
        match ext_type {
            0x0000 if len >= 2 && sni.is_none() => {
                let list_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
                let mut p = pos + 2;
                let list_end = p.saturating_add(list_len).min(ext_payload_end);
                while p.checked_add(3).is_some_and(|next| next <= list_end) {
                    let name_type = record[p];
                    let name_len = usize::from(u16::from_be_bytes([record[p + 1], record[p + 2]]));
                    p += 3;
                    let Some(name_end) = p.checked_add(name_len) else {
                        break;
                    };
                    if name_end > list_end {
                        break;
                    }
                    if name_type == 0x00 && name_len > 0 {
                        sni = std::str::from_utf8(&record[p..name_end])
                            .ok()
                            .map(str::to_owned);
                        break;
                    }
                    p = name_end;
                }
            }
            0x0010 if len >= 2 && alpn.is_empty() => {
                let list_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
                let mut p = pos + 2;
                let list_end = p.saturating_add(list_len).min(ext_payload_end);
                while p < list_end {
                    let proto_len = usize::from(record[p]);
                    p += 1;
                    let Some(proto_end) = p.checked_add(proto_len) else {
                        break;
                    };
                    if proto_end > list_end {
                        break;
                    }
                    if let Ok(proto) = std::str::from_utf8(&record[p..proto_end])
                        && !proto.is_empty()
                    {
                        alpn.push(proto.to_owned());
                    }
                    p = proto_end;
                }
            }
            0x002b if len >= 3 => {
                // supported_versions extension: 1-byte list length followed by 2-byte versions.
                let list_len = usize::from(record[pos]);
                let mut p = pos + 1;
                let list_end = p.saturating_add(list_len).min(ext_payload_end);
                let mut best: Option<(u8, u8)> = None;
                while p + 1 < list_end {
                    let maj = record[p];
                    let min = record[p + 1];
                    p += 2;
                    // Ignore GREASE values (0x?a?a)
                    if maj == 0x03 && min <= 0x04 && best.is_none_or(|b| (maj, min) > b) {
                        best = Some((maj, min));
                    }
                }
                if let Some((maj, min)) = best {
                    version = tls_version_name(maj, min);
                }
            }
            _ => {}
        }
        pos = ext_payload_end;
    }
    (sni, alpn, version)
}

/// Stream wrapper that yields already-peeked initial bytes before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            if self.offset == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

static UPSTREAM_TLS_VERIFIED: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
static UPSTREAM_TLS_INSECURE: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

fn build_upstream_tls_config(skip_cert_verify: bool) -> Result<Arc<rustls::ClientConfig>> {
    let slot = if skip_cert_verify {
        &UPSTREAM_TLS_INSECURE
    } else {
        &UPSTREAM_TLS_VERIFIED
    };
    if let Some(cfg) = slot.get() {
        return Ok(Arc::clone(cfg));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    Ok(Arc::clone(slot.get_or_init(|| arc)))
}

fn upstream_server_name(host: &str) -> Result<ServerName<'static>> {
    let norm = normalize_host(host);
    ensure!(!norm.is_empty(), "empty upstream TLS server name");
    ServerName::try_from(norm.clone())
        .map_err(|_| anyhow::anyhow!("invalid upstream TLS server name: {norm}"))
}

/// Handle an intercepted HTTPS connection with dynamic leaf cert MITM,
/// HTTP/1.1 rewrite rules, and optional packet capture.
pub async fn handle_https_mitm<C, F, Fut, U>(
    client_stream: C,
    initial_bytes: Vec<u8>,
    upstream_connector: F,
    host: String,
    port: u16,
    runtime: Arc<MitmRuntime>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<U>> + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ca = runtime.ca()?;
    let prefixed = PrefixedStream::new(client_stream, initial_bytes);

    // Use LazyConfigAcceptor inside a single client TLS handshake timeout so that even if
    // `initial_bytes` was a partial/fragmented ClientHello (e.g. Fake-IP fallback in `host`),
    // we still recover the real ClientHello SNI for both leaf cert generation and upstream SNI.
    let (client_tls, effective_host) = timeout(TLS_HANDSHAKE_TIMEOUT, async {
        let start_handshake =
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), prefixed)
                .await
                .context("MITM client TLS ClientHello read failed")?;
        let effective_host = start_handshake
            .client_hello()
            .server_name()
            .map(normalize_host)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| normalize_host(&host));
        let server_cfg = ca.server_config_for_host(&effective_host)?;
        let tls = start_handshake
            .into_stream(server_cfg)
            .await
            .context("MITM client TLS handshake failed")?;
        Ok::<_, anyhow::Error>((tls, effective_host))
    })
    .await
    .context("MITM client TLS handshake timeout")??;

    let skip_verify = runtime.skip_cert_verify();
    let tls_host = effective_host.clone();
    let connect_upstream = move || async move {
        let tcp = upstream_connector().await?;
        let tls_cfg = build_upstream_tls_config(skip_verify)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = upstream_server_name(&tls_host)?;
        let tls = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .context("MITM upstream TLS handshake timeout")?
            .context("MITM upstream TLS handshake failed")?;
        Ok(tls)
    };

    run_http_loop(
        client_tls,
        connect_upstream,
        "https",
        &effective_host,
        port,
        true,
        runtime,
    )
    .await
}

/// Handle a plaintext HTTP/1.1 connection with rewrite rules and optional packet capture.
pub async fn handle_http_capture<C, F, Fut, U>(
    client_stream: C,
    initial_bytes: Vec<u8>,
    upstream_connector: F,
    host: String,
    port: u16,
    runtime: Arc<MitmRuntime>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<U>> + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prefixed = PrefixedStream::new(client_stream, initial_bytes);
    run_http_loop(
        prefixed,
        upstream_connector,
        "http",
        &host,
        port,
        false,
        runtime,
    )
    .await
}

struct ParsedRequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

struct ParsedResponseHead {
    version: String,
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    UntilEof,
}

enum RequestHeadOutcome {
    Eof,
    Ok(ParsedRequestHead),
    BadRequest(String),
}

enum RequestBodyMode {
    Buffered(Vec<u8>),
    StreamContentLength(usize),
    StreamChunked {
        buffered: Vec<u8>,
        remaining_in_chunk: usize,
    },
}

async fn run_http_loop<C, F, Fut, U>(
    client: C,
    upstream_connector: F,
    scheme: &str,
    default_host: &str,
    port: u16,
    mitm: bool,
    runtime: Arc<MitmRuntime>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<U>> + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_http_loop_with_timeout(
        client,
        upstream_connector,
        scheme,
        default_host,
        port,
        mitm,
        runtime,
        HttpTimeouts::DEFAULT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_http_loop_with_timeout<C, F, Fut, U>(
    client: C,
    upstream_connector: F,
    scheme: &str,
    default_host: &str,
    port: u16,
    mitm: bool,
    runtime: Arc<MitmRuntime>,
    timeouts: impl Into<HttpTimeouts>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<U>> + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client = BufReader::with_capacity(16 * 1024, client);
    let mut connector = Some(upstream_connector);
    let mut upstream: Option<BufReader<U>> = None;
    let max_body_size = runtime.max_body_size();
    let timeouts: HttpTimeouts = timeouts.into();
    let io_timeout = timeouts.io;

    loop {
        let mut req = match read_request_head(&mut client, io_timeout).await? {
            RequestHeadOutcome::Eof => break,
            RequestHeadOutcome::BadRequest(reason) => {
                let _ = send_bad_request(client.get_mut(), &reason, io_timeout).await;
                break;
            }
            RequestHeadOutcome::Ok(req) => req,
        };
        let started = Instant::now();
        let timestamp = now_rfc3339();
        let req_host = header_value(&req.headers, "host")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format_host_port(default_host, port, scheme));
        let url = build_url(scheme, &req_host, &req.target);
        let req_close = wants_close(&req.version, &req.headers);
        let is_head = req.method.eq_ignore_ascii_case("HEAD");

        // Determine & strictly validate request body framing (rejects CL.TE / TE.CL / invalid CL).
        let req_framing = match parse_request_body_framing(&mut req.headers) {
            Ok(f) => f,
            Err(err) => {
                let _ = send_bad_request(client.get_mut(), &format!("{err:#}"), io_timeout).await;
                break;
            }
        };

        let mut req_body_mode = match req_framing {
            BodyFraming::None => RequestBodyMode::Buffered(Vec::new()),
            BodyFraming::ContentLength(n) if n <= max_body_size => {
                let mut buf = vec![0u8; n];
                read_exact_timeout(&mut client, &mut buf, io_timeout).await?;
                RequestBodyMode::Buffered(buf)
            }
            BodyFraming::ContentLength(n) => RequestBodyMode::StreamContentLength(n),
            BodyFraming::Chunked => {
                match read_chunked_bounded(&mut client, max_body_size, io_timeout).await {
                    Ok(ChunkedRead::Complete(decoded)) => {
                        req.headers
                            .retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));
                        crate::rewrite::set_header(
                            &mut req.headers,
                            "Content-Length",
                            decoded.len().to_string(),
                        );
                        RequestBodyMode::Buffered(decoded)
                    }
                    Ok(ChunkedRead::Exceeded {
                        buffered,
                        remaining_in_chunk,
                    }) => RequestBodyMode::StreamChunked {
                        buffered,
                        remaining_in_chunk,
                    },
                    Err(err) => {
                        let _ = send_bad_request(client.get_mut(), &format!("{err:#}"), io_timeout)
                            .await;
                        return Err(err);
                    }
                }
            }
            BodyFraming::UntilEof => RequestBodyMode::Buffered(Vec::new()),
        };

        let mut matched_rules = Vec::new();
        let mut rewritten = false;
        let capture_now = runtime.capture().is_enabled();
        let track_diff = capture_now && runtime.is_mitm_enabled();
        let mut diff = RewriteDiff::default();
        let orig_req_headers = track_diff.then(|| req.headers.clone());
        let orig_req_body_bytes = if track_diff {
            match &req_body_mode {
                RequestBodyMode::Buffered(b) if !b.is_empty() => Some(b.clone()),
                _ => None,
            }
        } else {
            None
        };

        // 1. Short-circuit URL rewrite check (never connects upstream if matched!).
        if runtime.is_mitm_enabled()
            && let Some(hit) = runtime.rewrite().apply_url(&url)
        {
            let force_close = match &req_body_mode {
                RequestBodyMode::Buffered(_) => false,
                // Large unbuffered request body: close cleanly instead of draining unbounded bytes.
                RequestBodyMode::StreamContentLength(_) | RequestBodyMode::StreamChunked { .. } => {
                    true
                }
            };
            let close_conn = req_close || force_close;
            rewritten = true;
            matched_rules.push(hit.rule_name);
            let mut resp_headers = hit.headers;
            crate::rewrite::set_header(
                &mut resp_headers,
                "Content-Length",
                hit.body.len().to_string(),
            );
            if close_conn {
                crate::rewrite::set_header(&mut resp_headers, "Connection", "close".into());
            }
            let wire_body: &[u8] = if is_head { &[] } else { &hit.body };
            write_response(
                client.get_mut(),
                "HTTP/1.1",
                hit.status,
                reason_phrase(hit.status),
                &resp_headers,
                wire_body,
                io_timeout,
            )
            .await?;
            if runtime.capture().is_enabled() {
                let (req_preview, req_size) = match &req_body_mode {
                    RequestBodyMode::Buffered(b) => (b.as_slice(), b.len()),
                    RequestBodyMode::StreamContentLength(n) => (&[][..], *n),
                    RequestBodyMode::StreamChunked { buffered, .. } => {
                        (buffered.as_slice(), buffered.len())
                    }
                };
                diff.original_url = Some(url.clone());
                if let Some(loc) = header_value(&resp_headers, "location") {
                    diff.rewritten_url = Some(loc.to_owned());
                }
                diff.rewritten_response_headers = Some(resp_headers.clone());
                if !hit.body.is_empty() {
                    diff.rewritten_response_body = runtime.capture().encode_body(&hit.body).data;
                }
                record_exchange(
                    runtime.capture(),
                    timestamp,
                    scheme,
                    &req.method,
                    scheme,
                    &req_host,
                    &url,
                    hit.status,
                    started.elapsed().as_millis() as u64,
                    mitm,
                    rewritten,
                    matched_rules,
                    req.headers,
                    resp_headers,
                    req_preview,
                    req_size,
                    &hit.body,
                    hit.body.len(),
                    (!diff.is_empty()).then_some(diff),
                    None,
                    None,
                );
            }
            if close_conn {
                break;
            }
            continue;
        }

        // 2. Request header & body rewrites.
        if runtime.is_mitm_enabled() {
            let rw = runtime.rewrite();
            if rw.apply_request_headers(&url, &mut req.headers, &mut matched_rules) {
                rewritten = true;
                if let Some(orig) = orig_req_headers.as_ref() {
                    diff.original_request_headers = Some(orig.clone());
                    diff.rewritten_request_headers = Some(req.headers.clone());
                }
            }
            // The response body can only be rewritten when we can decode it.
            if rw.has_response_body_rules_for(&url) {
                restrict_accept_encoding(&mut req.headers);
            }
            if let RequestBodyMode::Buffered(ref mut req_body) = req_body_mode
                && rw.has_request_body_rules_for(&url)
            {
                let taken = std::mem::take(req_body);
                let (next_body, changed) = rw.apply_request_body(
                    &url,
                    &mut req.headers,
                    taken,
                    max_body_size,
                    &mut matched_rules,
                );
                *req_body = next_body;
                if changed {
                    rewritten = true;
                    if track_diff {
                        if let Some(orig_b) = orig_req_body_bytes.as_ref() {
                            diff.original_request_body = runtime.capture().encode_body(orig_b).data;
                        }
                        diff.rewritten_request_body = runtime.capture().encode_body(req_body).data;
                    }
                }
            }
        }

        // 3. Connect upstream lazily.
        if upstream.is_none() {
            let Some(conn_fn) = connector.take() else {
                bail!("upstream connection already closed");
            };
            match conn_fn().await {
                Ok(u) => upstream = Some(BufReader::with_capacity(16 * 1024, u)),
                Err(err) => {
                    let msg = format!("{err:#}");
                    let err_body = format!("Bad Gateway: {msg}").into_bytes();
                    let err_headers = vec![
                        ("Content-Type".into(), "text/plain".into()),
                        ("Content-Length".into(), err_body.len().to_string()),
                        ("Connection".into(), "close".into()),
                    ];
                    let wire_body: &[u8] = if is_head { &[] } else { &err_body };
                    let _ = write_response(
                        client.get_mut(),
                        "HTTP/1.1",
                        502,
                        "Bad Gateway",
                        &err_headers,
                        wire_body,
                        io_timeout,
                    )
                    .await;
                    if runtime.capture().is_enabled() {
                        let (req_preview, req_size) = match &req_body_mode {
                            RequestBodyMode::Buffered(b) => (b.as_slice(), b.len()),
                            RequestBodyMode::StreamContentLength(n) => (&[][..], *n),
                            RequestBodyMode::StreamChunked { buffered, .. } => {
                                (buffered.as_slice(), buffered.len())
                            }
                        };
                        record_exchange(
                            runtime.capture(),
                            timestamp,
                            scheme,
                            &req.method,
                            scheme,
                            &req_host,
                            &url,
                            502,
                            started.elapsed().as_millis() as u64,
                            mitm,
                            rewritten,
                            matched_rules,
                            req.headers,
                            err_headers,
                            req_preview,
                            req_size,
                            &err_body,
                            err_body.len(),
                            (!diff.is_empty()).then_some(diff),
                            None,
                            Some(msg),
                        );
                    }
                    return Err(err);
                }
            }
        }
        let up = upstream.as_mut().expect("upstream initialized");

        // 4. Send request head + body to upstream.
        write_request_head(
            up.get_mut(),
            &req.method,
            &req.target,
            &req.version,
            &req.headers,
            io_timeout,
        )
        .await?;
        let (req_capture_preview, req_total_size) = match req_body_mode {
            RequestBodyMode::Buffered(req_body) => {
                if !req_body.is_empty() {
                    write_all_timeout(up.get_mut(), &req_body, io_timeout).await?;
                }
                flush_timeout(up.get_mut(), io_timeout).await?;
                let len = req_body.len();
                (req_body, len)
            }
            RequestBodyMode::StreamContentLength(stream_len) => {
                copy_exact_buffered(&mut client, up.get_mut(), stream_len, io_timeout).await?;
                flush_timeout(up.get_mut(), io_timeout).await?;
                (Vec::new(), stream_len)
            }
            RequestBodyMode::StreamChunked {
                buffered,
                remaining_in_chunk,
            } => {
                let mut total = buffered.len();
                if !buffered.is_empty() {
                    write_chunk(up.get_mut(), &buffered, io_timeout).await?;
                }
                if remaining_in_chunk > 0 {
                    let mut rem = vec![0u8; remaining_in_chunk.min(65536)];
                    let mut left = remaining_in_chunk;
                    while left > 0 {
                        let n = left.min(rem.len());
                        read_exact_timeout(&mut client, &mut rem[..n], io_timeout).await?;
                        write_chunk(up.get_mut(), &rem[..n], io_timeout).await?;
                        left -= n;
                        total = total.saturating_add(n);
                    }
                    read_and_verify_crlf(&mut client, io_timeout).await?;
                }
                total = total.saturating_add(
                    stream_remaining_chunks(&mut client, up.get_mut(), None, 0, io_timeout).await?,
                );
                flush_timeout(up.get_mut(), io_timeout).await?;
                let preview = if runtime.capture().is_enabled() {
                    let cap = runtime.capture().max_capture_body();
                    buffered[..buffered.len().min(cap)].to_vec()
                } else {
                    Vec::new()
                };
                (preview, total)
            }
        };

        // 5. Read response head from upstream, forwarding any 1xx interim responses (100, 102, 103...)
        // without advancing the keep-alive request loop.
        let mut interim_count = 0usize;
        let mut resp = loop {
            match timeout(timeouts.response_head, up.fill_buf()).await {
                Ok(first) => {
                    first?;
                }
                Err(_) => {
                    let body = b"Gateway Timeout: upstream did not respond in time";
                    let headers = vec![
                        ("Content-Type".into(), "text/plain".into()),
                        ("Content-Length".into(), body.len().to_string()),
                        ("Connection".into(), "close".into()),
                    ];
                    let wire_body: &[u8] = if is_head { &[] } else { body };
                    let _ = write_response(
                        client.get_mut(),
                        "HTTP/1.1",
                        504,
                        "Gateway Timeout",
                        &headers,
                        wire_body,
                        io_timeout,
                    )
                    .await;
                    bail!("upstream response timeout for {url}");
                }
            }
            let Some(r) = read_response_head(up, io_timeout).await? else {
                return Ok(());
            };
            if (100..200).contains(&r.status) && r.status != 101 {
                interim_count += 1;
                ensure!(
                    interim_count <= MAX_INTERIM_RESPONSES,
                    "too many 1xx interim responses from upstream"
                );
                write_response_head(
                    client.get_mut(),
                    &r.version,
                    r.status,
                    &r.reason,
                    &r.headers,
                    io_timeout,
                )
                .await?;
                flush_timeout(client.get_mut(), io_timeout).await?;
                continue;
            }
            break r;
        };
        // From here on only the response is relayed: use its idle limit.
        let io_timeout = timeouts.response_body;

        // Handle 101 Switching Protocols (WebSocket / h2c): forward response, capture WS frames if enabled, or splice raw streams.
        if resp.status == 101 {
            let orig_resp_headers = track_diff.then(|| resp.headers.clone());
            if runtime.is_mitm_enabled()
                && runtime.rewrite().apply_response_headers(
                    &url,
                    &mut resp.headers,
                    &mut matched_rules,
                )
            {
                rewritten = true;
                if let Some(orig) = orig_resp_headers {
                    diff.original_response_headers = Some(orig);
                    diff.rewritten_response_headers = Some(resp.headers.clone());
                }
            }
            let is_websocket = header_value(&resp.headers, "upgrade")
                .or_else(|| header_value(&req.headers, "upgrade"))
                .is_some_and(|v| v.to_ascii_lowercase().contains("websocket"));
            let ws_proto = if is_websocket {
                if mitm { "wss" } else { "ws" }
            } else {
                scheme
            };
            write_response_head(
                client.get_mut(),
                &resp.version,
                resp.status,
                &resp.reason,
                &resp.headers,
                io_timeout,
            )
            .await?;
            flush_timeout(client.get_mut(), io_timeout).await?;
            let exchange_id = if runtime.capture().is_enabled() {
                let meta = is_websocket.then(|| json!({ "upgrade": "websocket" }));
                record_exchange(
                    runtime.capture(),
                    timestamp,
                    ws_proto,
                    &req.method,
                    scheme,
                    &req_host,
                    &url,
                    resp.status,
                    started.elapsed().as_millis() as u64,
                    mitm,
                    rewritten,
                    matched_rules,
                    req.headers,
                    resp.headers,
                    &req_capture_preview,
                    req_total_size,
                    &[],
                    0,
                    (!diff.is_empty()).then_some(diff),
                    meta,
                    None,
                )
            } else {
                0
            };
            let client_buf = client.buffer().to_vec();
            let mut client_inner = client.into_inner();
            let up_reader = upstream.take().expect("upstream present");
            let up_buf = up_reader.buffer().to_vec();
            let mut up_inner = up_reader.into_inner();
            if is_websocket && runtime.capture().is_enabled() && exchange_id > 0 {
                let _ = relay_websocket_captured(
                    client_inner,
                    client_buf,
                    up_inner,
                    up_buf,
                    exchange_id,
                    Arc::clone(&runtime),
                    started,
                )
                .await;
                return Ok(());
            }
            if !client_buf.is_empty() {
                write_all_timeout(&mut up_inner, &client_buf, io_timeout).await?;
                flush_timeout(&mut up_inner, io_timeout).await?;
            }
            if !up_buf.is_empty() {
                write_all_timeout(&mut client_inner, &up_buf, io_timeout).await?;
                flush_timeout(&mut client_inner, io_timeout).await?;
            }
            relay_upgraded(
                client_inner,
                up_inner,
                |_| {},
                |_| {},
                UPGRADED_HALF_CLOSE_GRACE,
            )
            .await;
            return Ok(());
        }

        let resp_close = wants_close(&resp.version, &resp.headers);
        let resp_framing =
            parse_response_body_framing(&req.method, resp.status, &mut resp.headers)?;

        // Apply response header rewrites before deciding streaming/buffering.
        let orig_resp_headers = track_diff.then(|| resp.headers.clone());
        let rw = runtime.rewrite();
        if runtime.is_mitm_enabled()
            && rw.apply_response_headers(&url, &mut resp.headers, &mut matched_rules)
        {
            rewritten = true;
            if let Some(orig) = orig_resp_headers {
                diff.original_response_headers = Some(orig);
                diff.rewritten_response_headers = Some(resp.headers.clone());
            }
        }

        let need_resp_body_rewrite =
            runtime.is_mitm_enabled() && rw.has_response_body_rules_for(&url);
        let capture_enabled = runtime.capture().is_enabled();

        let (resp_body_preview, resp_total_size, connection_eof) = match resp_framing {
            BodyFraming::None => {
                write_response_head(
                    client.get_mut(),
                    &resp.version,
                    resp.status,
                    &resp.reason,
                    &resp.headers,
                    io_timeout,
                )
                .await?;
                flush_timeout(client.get_mut(), io_timeout).await?;
                (Vec::new(), 0usize, false)
            }
            BodyFraming::ContentLength(cl)
                if cl <= max_body_size && (need_resp_body_rewrite || capture_enabled) =>
            {
                let mut body = vec![0u8; cl];
                read_exact_timeout(up, &mut body, io_timeout).await?;
                if need_resp_body_rewrite {
                    let orig_preview = if track_diff {
                        Some(maybe_decode_for_capture(
                            &resp.headers,
                            &body,
                            runtime.capture().max_capture_body(),
                        ))
                    } else {
                        None
                    };
                    let (next_body, changed) = rw.apply_response_body(
                        &url,
                        &mut resp.headers,
                        body,
                        max_body_size,
                        &mut matched_rules,
                    );
                    body = next_body;
                    if changed {
                        rewritten = true;
                        if let Some(orig) = orig_preview {
                            diff.original_response_body = runtime.capture().encode_body(&orig).data;
                            let after = maybe_decode_for_capture(
                                &resp.headers,
                                &body,
                                runtime.capture().max_capture_body(),
                            );
                            diff.rewritten_response_body =
                                runtime.capture().encode_body(&after).data;
                        }
                    }
                }
                let total = body.len();
                write_response(
                    client.get_mut(),
                    &resp.version,
                    resp.status,
                    &resp.reason,
                    &resp.headers,
                    &body,
                    io_timeout,
                )
                .await?;
                let preview = if capture_enabled {
                    maybe_decode_for_capture(
                        &resp.headers,
                        &body,
                        runtime.capture().max_capture_body(),
                    )
                } else {
                    Vec::new()
                };
                (preview, total, false)
            }
            BodyFraming::ContentLength(cl) => {
                // Stream through cleanly without buffering large bodies.
                write_response_head(
                    client.get_mut(),
                    &resp.version,
                    resp.status,
                    &resp.reason,
                    &resp.headers,
                    io_timeout,
                )
                .await?;
                let preview_cap = if capture_enabled {
                    runtime.capture().max_capture_body()
                } else {
                    0
                };
                let preview =
                    copy_exact_with_preview(up, client.get_mut(), cl, preview_cap, io_timeout)
                        .await?;
                flush_timeout(client.get_mut(), io_timeout).await?;
                (preview, cl, false)
            }
            BodyFraming::Chunked if need_resp_body_rewrite => {
                match read_chunked_bounded(up, max_body_size, io_timeout).await? {
                    ChunkedRead::Complete(mut body) => {
                        resp.headers
                            .retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));
                        crate::rewrite::set_header(
                            &mut resp.headers,
                            "Content-Length",
                            body.len().to_string(),
                        );
                        let orig_preview = if track_diff {
                            Some(maybe_decode_for_capture(
                                &resp.headers,
                                &body,
                                runtime.capture().max_capture_body(),
                            ))
                        } else {
                            None
                        };
                        let (next_body, changed) = rw.apply_response_body(
                            &url,
                            &mut resp.headers,
                            body,
                            max_body_size,
                            &mut matched_rules,
                        );
                        body = next_body;
                        if changed {
                            rewritten = true;
                            if let Some(orig) = orig_preview {
                                diff.original_response_body =
                                    runtime.capture().encode_body(&orig).data;
                                let after = maybe_decode_for_capture(
                                    &resp.headers,
                                    &body,
                                    runtime.capture().max_capture_body(),
                                );
                                diff.rewritten_response_body =
                                    runtime.capture().encode_body(&after).data;
                            }
                        }
                        let total = body.len();
                        write_response(
                            client.get_mut(),
                            &resp.version,
                            resp.status,
                            &resp.reason,
                            &resp.headers,
                            &body,
                            io_timeout,
                        )
                        .await?;
                        let preview = if capture_enabled {
                            maybe_decode_for_capture(
                                &resp.headers,
                                &body,
                                runtime.capture().max_capture_body(),
                            )
                        } else {
                            Vec::new()
                        };
                        (preview, total, false)
                    }
                    ChunkedRead::Exceeded {
                        buffered,
                        remaining_in_chunk,
                    } => {
                        // Body exceeded max_body_size: fall back to streaming chunked response cleanly.
                        write_response_head(
                            client.get_mut(),
                            &resp.version,
                            resp.status,
                            &resp.reason,
                            &resp.headers,
                            io_timeout,
                        )
                        .await?;
                        let mut total = buffered.len();
                        if !buffered.is_empty() {
                            write_chunk(client.get_mut(), &buffered, io_timeout).await?;
                        }
                        if remaining_in_chunk > 0 {
                            let mut rem = vec![0u8; remaining_in_chunk.min(65536)];
                            let mut left = remaining_in_chunk;
                            while left > 0 {
                                let n = left.min(rem.len());
                                read_exact_timeout(up, &mut rem[..n], io_timeout).await?;
                                write_chunk(client.get_mut(), &rem[..n], io_timeout).await?;
                                left -= n;
                                total = total.saturating_add(n);
                            }
                            read_and_verify_crlf(up, io_timeout).await?;
                        }
                        total = total.saturating_add(
                            stream_remaining_chunks(up, client.get_mut(), None, 0, io_timeout)
                                .await?,
                        );
                        flush_timeout(client.get_mut(), io_timeout).await?;
                        let preview = if capture_enabled {
                            let preview_cap = runtime.capture().max_capture_body();
                            buffered[..buffered.len().min(preview_cap)].to_vec()
                        } else {
                            Vec::new()
                        };
                        (preview, total, false)
                    }
                }
            }
            BodyFraming::Chunked => {
                write_response_head(
                    client.get_mut(),
                    &resp.version,
                    resp.status,
                    &resp.reason,
                    &resp.headers,
                    io_timeout,
                )
                .await?;
                let mut preview = Vec::new();
                let preview_cap = if capture_enabled {
                    runtime.capture().max_capture_body()
                } else {
                    0
                };
                let total = stream_remaining_chunks(
                    up,
                    client.get_mut(),
                    Some(&mut preview),
                    preview_cap,
                    io_timeout,
                )
                .await?;
                flush_timeout(client.get_mut(), io_timeout).await?;
                let preview = maybe_decode_for_capture(&resp.headers, &preview, preview_cap);
                (preview, total, false)
            }
            BodyFraming::UntilEof => {
                let mut body = Vec::new();
                let mut buf = [0u8; 8192];
                let mut exceeded = false;
                let mut total = 0usize;
                loop {
                    let n = read_timeout(up, &mut buf, io_timeout).await?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n);
                    if !exceeded && body.len().saturating_add(n) <= max_body_size {
                        body.extend_from_slice(&buf[..n]);
                    } else if !exceeded {
                        exceeded = true;
                        write_response_head(
                            client.get_mut(),
                            &resp.version,
                            resp.status,
                            &resp.reason,
                            &resp.headers,
                            io_timeout,
                        )
                        .await?;
                        if !body.is_empty() {
                            write_all_timeout(client.get_mut(), &body, io_timeout).await?;
                        }
                        write_all_timeout(client.get_mut(), &buf[..n], io_timeout).await?;
                    } else {
                        write_all_timeout(client.get_mut(), &buf[..n], io_timeout).await?;
                    }
                }
                if !exceeded {
                    if need_resp_body_rewrite {
                        let orig_preview = if track_diff {
                            Some(maybe_decode_for_capture(
                                &resp.headers,
                                &body,
                                runtime.capture().max_capture_body(),
                            ))
                        } else {
                            None
                        };
                        let (next_body, changed) = rw.apply_response_body(
                            &url,
                            &mut resp.headers,
                            body,
                            max_body_size,
                            &mut matched_rules,
                        );
                        body = next_body;
                        total = body.len();
                        if changed {
                            rewritten = true;
                            if let Some(orig) = orig_preview {
                                diff.original_response_body =
                                    runtime.capture().encode_body(&orig).data;
                                let after = maybe_decode_for_capture(
                                    &resp.headers,
                                    &body,
                                    runtime.capture().max_capture_body(),
                                );
                                diff.rewritten_response_body =
                                    runtime.capture().encode_body(&after).data;
                            }
                        }
                    }
                    write_response(
                        client.get_mut(),
                        &resp.version,
                        resp.status,
                        &resp.reason,
                        &resp.headers,
                        &body,
                        io_timeout,
                    )
                    .await?;
                    let preview = if capture_enabled {
                        maybe_decode_for_capture(
                            &resp.headers,
                            &body,
                            runtime.capture().max_capture_body(),
                        )
                    } else {
                        Vec::new()
                    };
                    (preview, total, true)
                } else {
                    flush_timeout(client.get_mut(), io_timeout).await?;
                    let preview = if capture_enabled {
                        let preview_cap = runtime.capture().max_capture_body();
                        body[..body.len().min(preview_cap)].to_vec()
                    } else {
                        Vec::new()
                    };
                    (preview, total, true)
                }
            }
        };

        if capture_enabled {
            record_exchange(
                runtime.capture(),
                timestamp,
                scheme,
                &req.method,
                scheme,
                &req_host,
                &url,
                resp.status,
                started.elapsed().as_millis() as u64,
                mitm,
                rewritten,
                matched_rules,
                req.headers,
                resp.headers,
                &req_capture_preview,
                req_total_size,
                &resp_body_preview,
                resp_total_size,
                (!diff.is_empty()).then_some(diff),
                None,
                None,
            );
        }

        if req_close || resp_close || connection_eof {
            break;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_exchange(
    store: &CaptureStore,
    timestamp: String,
    protocol: &str,
    method: &str,
    scheme: &str,
    host: &str,
    url: &str,
    status: u16,
    duration_ms: u64,
    mitm: bool,
    rewritten: bool,
    matched_rules: Vec<String>,
    request_headers: Vec<(String, String)>,
    response_headers: Vec<(String, String)>,
    request_body_bytes: &[u8],
    request_size: usize,
    response_body_bytes: &[u8],
    response_size: usize,
    rewrite_diff: Option<RewriteDiff>,
    metadata: Option<Value>,
    error: Option<String>,
) -> u64 {
    let (connection, mut all) = crate::capture::current().unzip();
    if let Some(Value::Object(metadata)) = metadata {
        all.get_or_insert_default().extend(metadata);
    }
    let body = |bytes: &[u8], size: usize| {
        let mut body = store.encode_body(bytes);
        body.truncated |= size > bytes.len();
        body
    };
    store.record(CapturedExchange {
        summary: CaptureSummary {
            timestamp,
            protocol: protocol.to_owned(),
            method: method.to_owned(),
            scheme: scheme.to_owned(),
            host: host.to_owned(),
            url: url.to_owned(),
            status,
            duration_ms,
            mitm,
            rewritten,
            matched_rules,
            request_size,
            response_size,
            connection,
            metadata: all.filter(|all| !all.is_empty()).map(Value::Object),
            error,
            ..Default::default()
        },
        detail: CapturedDetail {
            request_headers,
            response_headers,
            request_body: body(request_body_bytes, request_size),
            response_body: body(response_body_bytes, response_size),
            rewrite_diff,
        },
    })
}

fn ws_opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0x0 => "continuation",
        0x1 => "text",
        0x2 => "binary",
        0x8 => "close",
        0x9 => "ping",
        0xA => "pong",
        _ => "reserved",
    }
}

fn payload_text_preview(bytes: &[u8], max_chars: usize) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let slice = &bytes[..bytes.len().min(max_chars.saturating_mul(4))];
    let text = std::str::from_utf8(slice).ok()?;
    let printable = text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
    if !printable {
        return None;
    }
    let trimmed: String = text.chars().take(max_chars).collect();
    Some(trimmed)
}

/// Frame currently being consumed by [`WsFrameParser`].
struct WsPendingFrame {
    fin: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    payload_len: u64,
    received: u64,
    /// Leading payload bytes kept for the capture (at most `max_payload`).
    stored: Vec<u8>,
}

/// Incremental WebSocket frame parser for capture. Memory use is bounded by
/// `max_payload` per frame: larger payloads are counted and skipped byte for
/// byte, so the parser stays aligned with the stream whatever the frame size.
struct WsFrameParser {
    /// Partial frame header (at most 14 bytes).
    header: Vec<u8>,
    pending: Option<WsPendingFrame>,
    direction: &'static str,
    exchange_id: u64,
    max_payload: usize,
}

impl WsFrameParser {
    fn new(direction: &'static str, exchange_id: u64, max_payload: usize) -> Self {
        Self {
            header: Vec::with_capacity(14),
            pending: None,
            direction,
            exchange_id,
            max_payload: max_payload.max(256),
        }
    }

    /// Length of the frame header once its first two bytes are known.
    fn header_len(b1: u8) -> usize {
        let ext = match b1 & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        2 + ext + if b1 & 0x80 != 0 { 4 } else { 0 }
    }

    fn feed(&mut self, mut data: &[u8], store: &CaptureStore) {
        while !data.is_empty() || self.pending.as_ref().is_some_and(|f| f.payload_len == 0) {
            if let Some(frame) = &mut self.pending {
                let remaining = frame.payload_len - frame.received;
                let take = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let keep = self
                    .max_payload
                    .saturating_sub(frame.stored.len())
                    .min(take);
                frame.stored.extend_from_slice(&data[..keep]);
                frame.received += take as u64;
                data = &data[take..];
                if frame.received == frame.payload_len {
                    let frame = self.pending.take().expect("pending frame");
                    self.emit(frame, store);
                }
                continue;
            }

            // Accumulate the header: 2 bytes first, then whatever they announce.
            let want = if self.header.len() < 2 {
                2
            } else {
                Self::header_len(self.header[1])
            };
            let take = (want - self.header.len()).min(data.len());
            self.header.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.header.len() < 2 || self.header.len() < Self::header_len(self.header[1]) {
                continue;
            }

            let b0 = self.header[0];
            let b1 = self.header[1];
            let mut pos = 2usize;
            let payload_len = match b1 & 0x7f {
                126 => {
                    pos += 2;
                    u64::from(u16::from_be_bytes([self.header[2], self.header[3]]))
                }
                127 => {
                    pos += 8;
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&self.header[2..10]);
                    u64::from_be_bytes(raw)
                }
                len7 => u64::from(len7),
            };
            let mask = (b1 & 0x80 != 0).then(|| {
                [
                    self.header[pos],
                    self.header[pos + 1],
                    self.header[pos + 2],
                    self.header[pos + 3],
                ]
            });
            self.header.clear();
            self.pending = Some(WsPendingFrame {
                fin: b0 & 0x80 != 0,
                opcode: b0 & 0x0f,
                mask,
                payload_len,
                received: 0,
                stored: Vec::new(),
            });
        }
    }

    fn emit(&self, frame: WsPendingFrame, store: &CaptureStore) {
        if !store.is_enabled() {
            return;
        }
        let WsPendingFrame {
            fin,
            opcode,
            mask,
            payload_len,
            stored: mut unmasked,
            ..
        } = frame;
        if let Some(mask) = mask {
            for (i, byte) in unmasked.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
        }

        let op_name = ws_opcode_name(opcode);
        let text_preview = if matches!(opcode, 0x1 | 0x8) {
            if opcode == 0x8 && unmasked.len() >= 2 {
                let code = u16::from_be_bytes([unmasked[0], unmasked[1]]);
                let reason = std::str::from_utf8(&unmasked[2..]).unwrap_or("");
                Some(if reason.is_empty() {
                    format!("close({code})")
                } else {
                    format!("close({code}): {reason}")
                })
            } else {
                payload_text_preview(&unmasked, 256)
            }
        } else {
            payload_text_preview(&unmasked, 128)
        };

        let frame = NewFrame {
            direction: self.direction,
            protocol_tag: "websocket".to_owned(),
            opcode: Some(op_name.to_owned()),
            fin: Some(fin),
            summary: format!("WS {op_name} ({payload_len} B)"),
            length: usize::try_from(payload_len).unwrap_or(usize::MAX),
            payload: &unmasked,
            text_preview,
        };
        store.record_frame(self.exchange_id, frame);
    }
}

/// Relays both directions until each side has finished. Once one direction
/// ends (EOF or error) the other gets `grace` to finish, so a peer that never
/// answers a half-close cannot pin the task and both sockets forever. Idle
/// connections are left alone: upgraded streams may be quiet for hours.
/// Returns the bytes relayed as `(client -> upstream, upstream -> client)`.
async fn relay_upgraded<C, U>(
    client: C,
    upstream: U,
    mut on_c2s: impl FnMut(&[u8]),
    mut on_s2c: impl FnMut(&[u8]),
    grace: Duration,
) -> (usize, usize)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    async fn pump<R, W>(
        mut reader: R,
        mut writer: W,
        total: &AtomicUsize,
        on_data: &mut impl FnMut(&[u8]),
    ) where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 || writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
            total.fetch_add(n, Ordering::Relaxed);
            on_data(&buf[..n]);
        }
        let _ = writer.shutdown().await;
    }

    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let c2s_total = AtomicUsize::new(0);
    let s2c_total = AtomicUsize::new(0);
    {
        let c2s = pump(cr, uw, &c2s_total, &mut on_c2s);
        let s2c = pump(ur, cw, &s2c_total, &mut on_s2c);
        tokio::pin!(c2s, s2c);
        tokio::select! {
            () = &mut c2s => {
                let _ = timeout(grace, &mut s2c).await;
            }
            () = &mut s2c => {
                let _ = timeout(grace, &mut c2s).await;
            }
        }
    }
    (
        c2s_total.load(Ordering::Relaxed),
        s2c_total.load(Ordering::Relaxed),
    )
}

async fn relay_websocket_captured<C, U>(
    client_inner: C,
    client_buf: Vec<u8>,
    up_inner: U,
    up_buf: Vec<u8>,
    exchange_id: u64,
    runtime: Arc<MitmRuntime>,
    started: Instant,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let max_payload = runtime.capture().max_capture_body();
    let mut c2s_parser = WsFrameParser::new("c2s", exchange_id, max_payload);
    let mut s2c_parser = WsFrameParser::new("s2c", exchange_id, max_payload);
    let capture = runtime.capture();

    // Both parsers see every byte, including what was read ahead with the
    // upgrade request/response, and keep parsing while capture is toggled off
    // so they are still aligned when it is turned back on.
    let (c2s_bytes, s2c_bytes) = relay_upgraded(
        PrefixedStream::new(client_inner, client_buf),
        PrefixedStream::new(up_inner, up_buf),
        |data| c2s_parser.feed(data, capture),
        |data| s2c_parser.feed(data, capture),
        UPGRADED_HALF_CLOSE_GRACE,
    )
    .await;
    runtime.capture().update(
        exchange_id,
        Update {
            duration_ms: Some(started.elapsed().as_millis() as u64),
            sizes: Some((c2s_bytes, s2c_bytes)),
            ..Default::default()
        },
    );
    Ok(())
}

/// Relays a TCP connection whose content stays as it is, and records what both sides send.
/// `protocol` is a name for connections other than TLS and SSH.
#[allow(clippy::too_many_arguments)]
pub async fn handle_passthrough_capture<C, U>(
    client: C,
    initial_bytes: Vec<u8>,
    upstream: U,
    detected: DetectedProtocol,
    protocol: Option<&str>,
    host: String,
    port: u16,
    runtime: Arc<MitmRuntime>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let started = Instant::now();
    let mut metadata = json!({"port": port});
    let (protocol, host) = match detected {
        DetectedProtocol::Tls {
            sni,
            alpn,
            tls_version,
        } => {
            metadata["sni"] = json!(sni);
            metadata["alpn"] = json!(alpn);
            metadata["tls_version"] = json!(tls_version);
            ("tls", sni.unwrap_or(host))
        }
        DetectedProtocol::Ssh { client_banner } => {
            metadata["client_banner"] = json!(client_banner);
            ("ssh", host)
        }
        DetectedProtocol::Http | DetectedProtocol::Other => (protocol.unwrap_or("tcp"), host),
    };
    let store = runtime.capture();
    let id = record_exchange(
        store,
        now_rfc3339(),
        protocol,
        crate::capture::STREAM,
        protocol,
        &host,
        &format!("{protocol}://{}", authority(&host, port)),
        0,
        0,
        false,
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        &[],
        0,
        &[],
        0,
        None,
        Some(metadata),
        None,
    );
    // The server of SSH can speak first.
    let is_ssh = AtomicBool::new(protocol == "ssh");
    let record = |direction: &'static str, first: bool, data: &[u8]| {
        let mut known = None;
        if first && let Some(banner) = parse_ssh_banner(data) {
            let key = match direction {
                "c2s" => "client_banner",
                _ => "server_banner",
            };
            let renamed = !is_ssh.swap(true, Ordering::Relaxed);
            store.update(
                id,
                Update {
                    protocol: renamed.then(|| "ssh".to_owned()),
                    metadata: Some(
                        [(key.to_owned(), Value::String(banner))]
                            .into_iter()
                            .collect(),
                    ),
                    ..Default::default()
                },
            );
            known = Some("SSH banner");
        }
        let tag = match is_ssh.load(Ordering::Relaxed) {
            true => "ssh",
            false => protocol,
        };
        if first && tag == "tls" && data.starts_with(&[0x16, 0x03]) {
            known = Some(match direction {
                "c2s" => "TLS ClientHello",
                _ => "TLS ServerHello",
            });
        }
        let summary = match known {
            Some(name) => name.to_owned(),
            None => format!(
                "{} {direction} ({} B)",
                tag.to_ascii_uppercase(),
                data.len()
            ),
        };
        let frame = NewFrame {
            direction,
            protocol_tag: tag.to_owned(),
            summary,
            length: data.len(),
            payload: data,
            ..Default::default()
        };
        store.record_frame(id, frame);
    };

    let (client_read, client_write) = tokio::io::split(PrefixedStream::new(client, initial_bytes));
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    tokio::join!(
        relay_recorded(client_read, upstream_write, |first, data| record(
            "c2s", first, data
        )),
        relay_recorded(upstream_read, client_write, |first, data| record(
            "s2c", first, data
        )),
    );
    store.update(
        id,
        Update {
            duration_ms: Some(started.elapsed().as_millis() as u64),
            ..Default::default()
        },
    );
    Ok(())
}

/// Copies one direction. `record` also gets whether the data is the first.
async fn relay_recorded(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    record: impl Fn(bool, &[u8]),
) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut first = true;
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 || writer.write_all(&buf[..n]).await.is_err() || writer.flush().await.is_err() {
            break;
        }
        record(std::mem::take(&mut first), &buf[..n]);
    }
    let _ = writer.shutdown().await;
}

fn maybe_decode_for_capture(
    headers: &[(String, String)],
    body: &[u8],
    max_capture_body: usize,
) -> Vec<u8> {
    if body.is_empty() || max_capture_body == 0 {
        return Vec::new();
    }
    match parse_content_encoding(headers) {
        ContentEncodingKind::Gzip => {
            if let Ok(decoded) = decompress_gzip(body, max_capture_body.saturating_add(1024)) {
                return decoded;
            }
        }
        ContentEncodingKind::Deflate => {
            if let Ok(decoded) = decompress_deflate(body, max_capture_body.saturating_add(1024)) {
                return decoded;
            }
        }
        ContentEncodingKind::Identity | ContentEncodingKind::Unsupported => {}
    }
    body[..body.len().min(max_capture_body.saturating_add(1))].to_vec()
}

fn format_host_port(host: &str, port: u16, scheme: &str) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        host.to_owned()
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn build_url(scheme: &str, host_header: &str, target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        target.to_owned()
    } else if target.starts_with('/') {
        format!("{scheme}://{host_header}{target}")
    } else {
        format!("{scheme}://{host_header}/{target}")
    }
}

fn wants_close(version: &str, headers: &[(String, String)]) -> bool {
    let mut saw_keep_alive = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let t = token.trim();
                if t.eq_ignore_ascii_case("close") {
                    return true;
                }
                if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if saw_keep_alive {
        return false;
    }
    version.eq_ignore_ascii_case("HTTP/1.0")
}

fn collect_transfer_codings(headers: &[(String, String)]) -> Option<Vec<String>> {
    let mut present = false;
    let mut codings = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            present = true;
            for token in v.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    codings.push(t);
                }
            }
        }
    }
    if present { Some(codings) } else { None }
}

fn parse_and_normalize_content_length(
    headers: &mut Vec<(String, String)>,
) -> Result<Option<usize>> {
    let mut parsed: Option<usize> = None;
    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("content-length") {
            let mut saw_part = false;
            for part in v.split(',') {
                saw_part = true;
                let trimmed = part.trim();
                ensure!(
                    !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()),
                    "invalid Content-Length value: {trimmed:?}"
                );
                let val = trimmed
                    .parse::<usize>()
                    .with_context(|| format!("overflowing Content-Length: {trimmed}"))?;
                if let Some(prev) = parsed {
                    ensure!(
                        prev == val,
                        "conflicting Content-Length headers ({prev} vs {val})"
                    );
                } else {
                    parsed = Some(val);
                }
            }
            ensure!(saw_part, "empty Content-Length header");
        }
    }
    // The peer must not see `5, 5` or repeated headers it may read differently.
    if let Some(val) = parsed {
        crate::rewrite::set_header(headers, "Content-Length", val.to_string());
    }
    Ok(parsed)
}

fn parse_request_body_framing(headers: &mut Vec<(String, String)>) -> Result<BodyFraming> {
    let te_codings = collect_transfer_codings(headers);
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));

    if te_codings.is_some() && has_cl {
        bail!("ambiguous request with both Transfer-Encoding and Content-Length");
    }

    if let Some(codings) = te_codings {
        ensure!(
            !codings.is_empty(),
            "empty Transfer-Encoding header in request"
        );
        let chunked_count = codings.iter().filter(|c| c.as_str() == "chunked").count();
        ensure!(
            chunked_count == 1 && codings.last().map(String::as_str) == Some("chunked"),
            "invalid Transfer-Encoding in request: chunked must be final and appear once"
        );
        return Ok(BodyFraming::Chunked);
    }

    if let Some(n) = parse_and_normalize_content_length(headers)? {
        if n == 0 {
            return Ok(BodyFraming::None);
        }
        return Ok(BodyFraming::ContentLength(n));
    }

    Ok(BodyFraming::None)
}

fn parse_response_body_framing(
    method: &str,
    status: u16,
    headers: &mut Vec<(String, String)>,
) -> Result<BodyFraming> {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(BodyFraming::None);
    }

    let te_codings = collect_transfer_codings(headers);
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));

    if te_codings.is_some() && has_cl {
        bail!("ambiguous response with both Transfer-Encoding and Content-Length");
    }

    if let Some(codings) = te_codings {
        ensure!(
            !codings.is_empty(),
            "empty Transfer-Encoding header in response"
        );
        let chunked_count = codings.iter().filter(|c| c.as_str() == "chunked").count();
        ensure!(
            chunked_count <= 1,
            "duplicate chunked Transfer-Encoding in response"
        );
        if codings.last().map(String::as_str) == Some("chunked") {
            return Ok(BodyFraming::Chunked);
        }
        return Ok(BodyFraming::UntilEof);
    }

    if let Some(n) = parse_and_normalize_content_length(headers)? {
        if n == 0 {
            return Ok(BodyFraming::None);
        }
        return Ok(BodyFraming::ContentLength(n));
    }

    Ok(BodyFraming::UntilEof)
}

async fn read_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    io_timeout: Duration,
) -> Result<usize> {
    let n = timeout(io_timeout, reader.read(buf))
        .await
        .context("HTTP read idle timeout")??;
    Ok(n)
}

async fn read_exact_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    io_timeout: Duration,
) -> Result<()> {
    let mut pos = 0;
    while pos < buf.len() {
        let n = read_timeout(reader, &mut buf[pos..], io_timeout).await?;
        if n == 0 {
            bail!("unexpected EOF while reading HTTP body");
        }
        pos += n;
    }
    Ok(())
}

async fn write_all_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut buf: &[u8],
    io_timeout: Duration,
) -> Result<()> {
    while !buf.is_empty() {
        let n = timeout(io_timeout, writer.write(buf))
            .await
            .context("HTTP write idle timeout")??;
        if n == 0 {
            bail!("unexpected write zero while writing HTTP data");
        }
        buf = &buf[n..];
    }
    Ok(())
}

async fn flush_timeout<W: AsyncWrite + Unpin>(writer: &mut W, io_timeout: Duration) -> Result<()> {
    timeout(io_timeout, writer.flush())
        .await
        .context("HTTP flush idle timeout")??;
    Ok(())
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Reads a single `\n`-terminated line from `reader` without ever allocating more than `max_len` bytes.
async fn read_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_len: usize,
    io_timeout: Duration,
    allow_idle_eof: bool,
) -> Result<BoundedLine> {
    let mut line = Vec::new();
    loop {
        let available = match timeout(io_timeout, reader.fill_buf()).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) if allow_idle_eof && line.is_empty() => return Ok(BoundedLine::Eof),
            Err(_) => bail!("HTTP read idle timeout"),
        };
        if available.is_empty() {
            if line.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(line));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len().saturating_add(take) > max_len {
                reader.consume(take);
                return Ok(BoundedLine::TooLong);
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line(line));
        }
        let avail_len = available.len();
        if line.len().saturating_add(avail_len) > max_len {
            reader.consume(avail_len);
            return Ok(BoundedLine::TooLong);
        }
        line.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

enum HeadLinesOutcome {
    Eof,
    Lines(Vec<String>),
    Invalid(String),
}

async fn read_head_lines<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
    allow_idle_eof: bool,
) -> Result<HeadLinesOutcome> {
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_bytes);
        if remaining == 0 {
            return Ok(HeadLinesOutcome::Invalid(
                "HTTP headers exceed 64 KiB".to_owned(),
            ));
        }
        let raw = match read_line_bounded(
            reader,
            remaining,
            io_timeout,
            allow_idle_eof && lines.is_empty(),
        )
        .await?
        {
            BoundedLine::Eof => {
                if lines.is_empty() {
                    return Ok(HeadLinesOutcome::Eof);
                }
                bail!("unexpected EOF while reading HTTP headers");
            }
            BoundedLine::TooLong => {
                return Ok(HeadLinesOutcome::Invalid(
                    "HTTP headers exceed 64 KiB".to_owned(),
                ));
            }
            BoundedLine::Line(bytes) => bytes,
        };
        if !raw.ends_with(b"\n") {
            bail!("unexpected EOF while reading HTTP headers");
        }
        total_bytes = total_bytes.saturating_add(raw.len());
        if total_bytes > MAX_HEADER_BYTES {
            return Ok(HeadLinesOutcome::Invalid(
                "HTTP headers exceed 64 KiB".to_owned(),
            ));
        }
        let Ok(line_str) = std::str::from_utf8(&raw) else {
            return Ok(HeadLinesOutcome::Invalid(
                "non-UTF8 bytes in HTTP header block".to_owned(),
            ));
        };
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if lines.is_empty() {
                continue;
            }
            return Ok(HeadLinesOutcome::Lines(lines));
        }
        // `lines[0]` is the start-line; subsequent lines are header fields (capped at MAX_HEADERS).
        if lines.len() > MAX_HEADERS {
            return Ok(HeadLinesOutcome::Invalid(format!(
                "HTTP header count exceeds limit ({MAX_HEADERS})"
            )));
        }
        lines.push(trimmed.to_owned());
    }
}

async fn read_request_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<RequestHeadOutcome> {
    let lines = match read_head_lines(reader, io_timeout, true).await? {
        HeadLinesOutcome::Eof => return Ok(RequestHeadOutcome::Eof),
        HeadLinesOutcome::Invalid(msg) => return Ok(RequestHeadOutcome::BadRequest(msg)),
        HeadLinesOutcome::Lines(lines) => lines,
    };
    let mut parts = lines[0].split(' ');
    let Some(method) = parts.next() else {
        return Ok(RequestHeadOutcome::BadRequest("missing HTTP method".into()));
    };
    let Some(target) = parts.next() else {
        return Ok(RequestHeadOutcome::BadRequest("missing HTTP target".into()));
    };
    let Some(version) = parts.next() else {
        return Ok(RequestHeadOutcome::BadRequest(
            "missing HTTP version".into(),
        ));
    };
    if parts.next().is_some() {
        return Ok(RequestHeadOutcome::BadRequest(
            "malformed HTTP request line".into(),
        ));
    }
    if !is_valid_header_name(method)
        || target.is_empty()
        || !is_valid_header_value(target)
        || !(version == "HTTP/1.1" || version == "HTTP/1.0")
    {
        return Ok(RequestHeadOutcome::BadRequest(
            "invalid HTTP request line".into(),
        ));
    }
    let headers = match parse_headers_strict(&lines[1..]) {
        Ok(h) => h,
        Err(err) => return Ok(RequestHeadOutcome::BadRequest(format!("{err:#}"))),
    };
    Ok(RequestHeadOutcome::Ok(ParsedRequestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version.to_owned(),
        headers,
    }))
}

async fn read_response_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<Option<ParsedResponseHead>> {
    let lines = match read_head_lines(reader, io_timeout, false).await? {
        HeadLinesOutcome::Eof => return Ok(None),
        HeadLinesOutcome::Invalid(msg) => bail!("invalid upstream HTTP response: {msg}"),
        HeadLinesOutcome::Lines(lines) => lines,
    };
    let line = &lines[0];
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .context("missing HTTP response version")?
        .to_owned();
    ensure!(
        version.starts_with("HTTP/1.") && is_valid_header_value(&version),
        "invalid HTTP response version: {version:?}"
    );
    let status_str = parts.next().context("missing HTTP status code")?;
    ensure!(
        status_str.len() == 3
            && !status_str.starts_with('0')
            && status_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid HTTP status code: {status_str:?}"
    );
    let status: u16 = status_str.parse().context("invalid HTTP status code")?;
    let reason = parts
        .next()
        .unwrap_or_else(|| reason_phrase(status))
        .to_owned();
    ensure!(
        is_valid_header_value(&reason),
        "invalid HTTP response reason phrase"
    );
    let headers = parse_headers_strict(&lines[1..])?;
    Ok(Some(ParsedResponseHead {
        version,
        status,
        reason,
        headers,
    }))
}

fn parse_headers_strict(lines: &[String]) -> Result<Vec<(String, String)>> {
    let mut headers = Vec::with_capacity(lines.len());
    for line in lines {
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            bail!("malformed HTTP header line without colon");
        };
        // RFC 9112 §5.1: no whitespace is allowed between the field name and colon.
        ensure!(
            is_valid_header_name(raw_name),
            "invalid HTTP header name: {raw_name:?}"
        );
        let value = raw_value.trim();
        ensure!(
            is_valid_header_value(value),
            "invalid HTTP header value for {raw_name}"
        );
        headers.push((raw_name.to_owned(), value.to_owned()));
    }
    Ok(headers)
}

async fn send_bad_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reason: &str,
    io_timeout: Duration,
) -> Result<()> {
    let body = format!("Bad Request: {reason}").into_bytes();
    let headers = vec![
        ("Content-Type".into(), "text/plain".into()),
        ("Content-Length".into(), body.len().to_string()),
        ("Connection".into(), "close".into()),
    ];
    write_response(
        writer,
        "HTTP/1.1",
        400,
        "Bad Request",
        &headers,
        &body,
        io_timeout,
    )
    .await
}

fn validate_headers_for_wire(headers: &[(String, String)]) -> Result<()> {
    for (k, v) in headers {
        ensure!(
            is_valid_header_name(k),
            "refusing to serialize invalid HTTP header name: {k:?}"
        );
        ensure!(
            is_valid_header_value(v),
            "refusing to serialize invalid HTTP header value for {k}"
        );
    }
    Ok(())
}

async fn write_request_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    target: &str,
    version: &str,
    headers: &[(String, String)],
    io_timeout: Duration,
) -> Result<()> {
    ensure!(
        is_valid_header_name(method)
            && is_valid_header_value(target)
            && is_valid_header_value(version),
        "refusing to serialize invalid HTTP request line"
    );
    validate_headers_for_wire(headers)?;
    let mut out = format!("{method} {target} {version}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    write_all_timeout(writer, out.as_bytes(), io_timeout).await?;
    Ok(())
}

async fn write_response_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: &str,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    io_timeout: Duration,
) -> Result<()> {
    ensure!(
        is_valid_header_value(version) && is_valid_header_value(reason),
        "refusing to serialize invalid HTTP response status line"
    );
    validate_headers_for_wire(headers)?;
    let mut out = format!("{version} {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    write_all_timeout(writer, out.as_bytes(), io_timeout).await?;
    Ok(())
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: &str,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
    io_timeout: Duration,
) -> Result<()> {
    write_response_head(writer, version, status, reason, headers, io_timeout).await?;
    if !body.is_empty() {
        write_all_timeout(writer, body, io_timeout).await?;
    }
    flush_timeout(writer, io_timeout).await?;
    Ok(())
}

async fn copy_exact_buffered<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    mut remaining: usize,
    io_timeout: Duration,
) -> Result<()> {
    let mut buf = [0u8; 16384];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        read_exact_timeout(reader, &mut buf[..take], io_timeout).await?;
        write_all_timeout(writer, &buf[..take], io_timeout).await?;
        remaining -= take;
    }
    Ok(())
}

async fn copy_exact_with_preview<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    mut remaining: usize,
    preview_cap: usize,
    io_timeout: Duration,
) -> Result<Vec<u8>> {
    let mut preview = Vec::with_capacity(preview_cap.min(4096));
    let mut buf = [0u8; 16384];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        read_exact_timeout(reader, &mut buf[..take], io_timeout).await?;
        if preview.len() < preview_cap {
            let add = (preview_cap - preview.len()).min(take);
            preview.extend_from_slice(&buf[..add]);
        }
        write_all_timeout(writer, &buf[..take], io_timeout).await?;
        remaining -= take;
    }
    Ok(preview)
}

enum ChunkedRead {
    Complete(Vec<u8>),
    Exceeded {
        buffered: Vec<u8>,
        remaining_in_chunk: usize,
    },
}

async fn read_and_verify_crlf<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<()> {
    let mut crlf = [0u8; 2];
    read_exact_timeout(reader, &mut crlf, io_timeout).await?;
    ensure!(crlf == *b"\r\n", "missing CRLF after chunk data");
    Ok(())
}

async fn read_chunk_size<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<usize> {
    let raw = match read_line_bounded(reader, MAX_CHUNK_LINE_BYTES, io_timeout, false).await? {
        BoundedLine::Eof => bail!("unexpected EOF reading chunk size"),
        BoundedLine::TooLong => bail!("chunk size line exceeds limit"),
        BoundedLine::Line(bytes) => bytes,
    };
    ensure!(raw.ends_with(b"\r\n"), "chunk size line missing CRLF");
    let line = std::str::from_utf8(&raw[..raw.len() - 2]).context("non-UTF8 chunk size line")?;
    let size_part = line
        .split(';')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '\t']);
    ensure!(
        !size_part.is_empty() && size_part.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid chunk size: {size_part:?}"
    );
    usize::from_str_radix(size_part, 16).context("chunk size hex overflow")
}

async fn drain_chunk_trailers<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<()> {
    let mut trailer_bytes = 0usize;
    let mut trailer_count = 0usize;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
        ensure!(remaining > 0, "chunk trailers exceed 64 KiB");
        let raw = match read_line_bounded(reader, remaining, io_timeout, false).await? {
            BoundedLine::Eof => bail!("unexpected EOF while reading chunk trailers"),
            BoundedLine::TooLong => bail!("chunk trailers exceed 64 KiB"),
            BoundedLine::Line(bytes) => bytes,
        };
        ensure!(raw.ends_with(b"\r\n"), "chunk trailer line missing CRLF");
        trailer_bytes = trailer_bytes.saturating_add(raw.len());
        if raw == b"\r\n" {
            return Ok(());
        }
        trailer_count += 1;
        ensure!(
            trailer_count <= MAX_HEADERS,
            "chunk trailer count exceeds limit"
        );
    }
}

async fn read_chunked_bounded<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_size: usize,
    io_timeout: Duration,
) -> Result<ChunkedRead> {
    let mut out = Vec::new();
    loop {
        let size = read_chunk_size(reader, io_timeout).await?;
        if size == 0 {
            drain_chunk_trailers(reader, io_timeout).await?;
            return Ok(ChunkedRead::Complete(out));
        }
        if out.len().saturating_add(size) > max_size {
            return Ok(ChunkedRead::Exceeded {
                buffered: out,
                remaining_in_chunk: size,
            });
        }
        let start = out.len();
        out.resize(start + size, 0);
        read_exact_timeout(reader, &mut out[start..], io_timeout).await?;
        read_and_verify_crlf(reader, io_timeout).await?;
    }
}

async fn write_chunk<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> Result<()> {
    let header = format!("{:x}\r\n", data.len());
    write_all_timeout(writer, header.as_bytes(), io_timeout).await?;
    write_all_timeout(writer, data, io_timeout).await?;
    write_all_timeout(writer, b"\r\n", io_timeout).await?;
    Ok(())
}

async fn stream_remaining_chunks<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    mut preview: Option<&mut Vec<u8>>,
    preview_cap: usize,
    io_timeout: Duration,
) -> Result<usize> {
    let mut total = 0usize;
    let mut buf = vec![0u8; 16384];
    loop {
        let size = read_chunk_size(reader, io_timeout).await?;
        if size == 0 {
            write_all_timeout(writer, b"0\r\n", io_timeout).await?;
            let mut trailer_bytes = 0usize;
            let mut trailer_count = 0usize;
            loop {
                let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
                ensure!(remaining > 0, "chunk trailers exceed 64 KiB");
                let raw = match read_line_bounded(reader, remaining, io_timeout, false).await? {
                    BoundedLine::Eof => bail!("unexpected EOF while reading chunk trailers"),
                    BoundedLine::TooLong => bail!("chunk trailers exceed 64 KiB"),
                    BoundedLine::Line(bytes) => bytes,
                };
                ensure!(raw.ends_with(b"\r\n"), "chunk trailer line missing CRLF");
                trailer_bytes = trailer_bytes.saturating_add(raw.len());
                if raw == b"\r\n" {
                    write_all_timeout(writer, b"\r\n", io_timeout).await?;
                    break;
                }
                trailer_count += 1;
                ensure!(
                    trailer_count <= MAX_HEADERS,
                    "chunk trailer count exceeds limit"
                );
                write_all_timeout(writer, &raw, io_timeout).await?;
            }
            return Ok(total);
        }
        let header = format!("{size:x}\r\n");
        write_all_timeout(writer, header.as_bytes(), io_timeout).await?;
        let mut left = size;
        while left > 0 {
            let take = left.min(buf.len());
            read_exact_timeout(reader, &mut buf[..take], io_timeout).await?;
            if let Some(p) = preview.as_deref_mut()
                && p.len() < preview_cap
            {
                let add = (preview_cap - p.len()).min(take);
                p.extend_from_slice(&buf[..add]);
            }
            write_all_timeout(writer, &buf[..take], io_timeout).await?;
            left -= take;
            total = total.saturating_add(take);
        }
        read_and_verify_crlf(reader, io_timeout).await?;
        write_all_timeout(writer, b"\r\n", io_timeout).await?;
    }
}

fn reason_phrase(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("OK")
}

#[doc(hidden)]
pub fn fuzz_wire(data: &[u8]) {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        static STORE: CaptureStore = CaptureStore::in_memory(true, crate::CaptureLimits {
            entries: 1,
            body: 256,
            connection: 0,
            total: 0,
        })
        .unwrap();
    }
    let _ = detect_protocol(data);
    let _ = needs_more_protocol_bytes(data);
    let _ = parse_ssh_banner(data);
    let _ = parse_tls_client_hello(data);
    STORE.with(|store| fuzz_websocket(data, store));
    RUNTIME.with(|rt| {
        rt.block_on(async {
            fuzz_heads(data).await;
            fuzz_chunked(data).await;
        });
    });
}

/// The capture must not depend on how the stream is split into reads.
fn fuzz_websocket(data: &[u8], store: &CaptureStore) {
    let run = |step: usize| {
        let mut parser = WsFrameParser::new("client", 1, 256);
        for part in data.chunks(step) {
            parser.feed(part, store);
        }
        let pending = parser
            .pending
            .map(|f| (f.opcode, f.payload_len, f.received, f.stored));
        (parser.header, pending)
    };
    assert_eq!(run(data.len().max(1)), run(3));
}

/// A head that is accepted must mean the same to the peer it is forwarded to.
async fn fuzz_heads(data: &[u8]) {
    const LIMIT: Duration = Duration::from_secs(5);
    fn length(framing: &BodyFraming) -> (u8, usize) {
        match framing {
            BodyFraming::None => (0, 0),
            BodyFraming::ContentLength(n) => (1, *n),
            BodyFraming::Chunked => (2, 0),
            BodyFraming::UntilEof => (3, 0),
        }
    }
    fn check_length_header(headers: &[(String, String)], framing: &BodyFraming) {
        if let BodyFraming::ContentLength(n) = framing {
            let values: Vec<_> = headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(values, [n.to_string()]);
        }
    }

    if let Ok(RequestHeadOutcome::Ok(mut head)) =
        read_request_head(&mut BufReader::new(data), LIMIT).await
        && let Ok(framing) = parse_request_body_framing(&mut head.headers)
    {
        check_length_header(&head.headers, &framing);
        let mut wire = Vec::new();
        write_request_head(
            &mut wire,
            &head.method,
            &head.target,
            &head.version,
            &head.headers,
            LIMIT,
        )
        .await
        .expect("an accepted request head can be written");
        // Separators added on output can push a head at the limit over it.
        if wire.len() <= MAX_HEADER_BYTES {
            let Ok(RequestHeadOutcome::Ok(mut again)) =
                read_request_head(&mut BufReader::new(&wire[..]), LIMIT).await
            else {
                panic!("a forwarded request head must parse");
            };
            assert_eq!(
                (&head.method, &head.target, &head.headers),
                (&again.method, &again.target, &again.headers)
            );
            let second = parse_request_body_framing(&mut again.headers).expect("same framing");
            assert_eq!(length(&framing), length(&second));
        }
    }

    if let Ok(Some(mut head)) = read_response_head(&mut BufReader::new(data), LIMIT).await
        && let Ok(framing) = parse_response_body_framing("GET", head.status, &mut head.headers)
    {
        check_length_header(&head.headers, &framing);
        let mut wire = Vec::new();
        write_response_head(
            &mut wire,
            &head.version,
            head.status,
            &head.reason,
            &head.headers,
            LIMIT,
        )
        .await
        .expect("an accepted response head can be written");
        if wire.len() <= MAX_HEADER_BYTES {
            let mut again = read_response_head(&mut BufReader::new(&wire[..]), LIMIT)
                .await
                .expect("a forwarded response head must parse")
                .expect("a forwarded response head is not empty");
            assert_eq!((head.status, &head.headers), (again.status, &again.headers));
            let second = parse_response_body_framing("GET", again.status, &mut again.headers)
                .expect("same framing");
            assert_eq!(length(&framing), length(&second));
        }
    }
}

/// Buffering and streaming a chunked body must agree on where it ends and what is in it.
async fn fuzz_chunked(data: &[u8]) {
    const LIMIT: Duration = Duration::from_secs(5);
    const MAX: usize = 64 * 1024;
    let mut reader = BufReader::new(data);
    let buffered = read_chunked_bounded(&mut reader, MAX, LIMIT).await;
    let Ok(ChunkedRead::Complete(body)) = buffered else {
        return;
    };
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.unwrap();

    let mut reader = BufReader::new(data);
    let mut wire = Vec::new();
    let total = stream_remaining_chunks(&mut reader, &mut wire, None, 0, LIMIT)
        .await
        .expect("a body that can be buffered can be streamed");
    let mut streamed_rest = Vec::new();
    reader.read_to_end(&mut streamed_rest).await.unwrap();
    assert_eq!((total, &streamed_rest), (body.len(), &rest));

    let Ok(ChunkedRead::Complete(again)) =
        read_chunked_bounded(&mut BufReader::new(&wire[..]), MAX, LIMIT).await
    else {
        panic!("a streamed chunked body must parse");
    };
    assert_eq!(again, body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CaptureConfig, MitmConfig};
    use base64::Engine as _;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use tokio::io::duplex;
    use tokio_rustls::TlsAcceptor;

    fn build_client_hello_with_sni(sni: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let name_bytes = sni.as_bytes();
        let list_len = (3 + name_bytes.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn detect_protocol_handles_tls_partial_short_and_non_tls() {
        let ch = build_client_hello_with_sni("api.example.com");
        assert_eq!(
            detect_protocol(&ch),
            DetectedProtocol::Tls {
                sni: Some("api.example.com".to_owned()),
                alpn: Vec::new(),
                tls_version: Some("TLS 1.2".to_owned()),
            }
        );

        // Partial ClientHello truncated at various points must never panic.
        for cut in 0..ch.len() {
            let res = detect_protocol(&ch[..cut]);
            if cut < 3 {
                assert_eq!(res, DetectedProtocol::Other);
            } else {
                assert!(matches!(res, DetectedProtocol::Tls { .. }));
            }
        }

        // Empty SNI name must not return Some("").
        let empty_sni = build_client_hello_with_sni("");
        assert_eq!(
            detect_protocol(&empty_sni),
            DetectedProtocol::Tls {
                sni: None,
                alpn: Vec::new(),
                tls_version: Some("TLS 1.2".to_owned()),
            }
        );

        // SSH banner detection.
        assert_eq!(
            detect_protocol(b"SSH-2.0-OpenSSH_9.6\r\n"),
            DetectedProtocol::Ssh {
                client_banner: Some("SSH-2.0-OpenSSH_9.6".to_owned()),
            }
        );

        // Invalid TLS minor version or non-ClientHello handshake must not match TLS.
        assert_eq!(
            detect_protocol(&[0x16, 0x03, 0xff, 0x00, 0x05, 0x01]),
            DetectedProtocol::Other
        );
        assert_eq!(
            detect_protocol(&[0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00]),
            DetectedProtocol::Other
        );

        // HTTP and short non-HTTP reads.
        assert_eq!(
            detect_protocol(b"GET / HTTP/1.1\r\n"),
            DetectedProtocol::Http
        );
        assert_eq!(detect_protocol(b"GET"), DetectedProtocol::Other);
        assert_eq!(detect_protocol(b""), DetectedProtocol::Other);
    }

    #[test]
    fn upstream_server_name_normalizes_ipv6_ports_and_dots() {
        assert!(matches!(
            upstream_server_name("[::1]:443").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            upstream_server_name("[2001:0DB8::0001]:8443").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            upstream_server_name("127.0.0.1:443").unwrap(),
            ServerName::IpAddress(_)
        ));
        let dns = upstream_server_name("API.EXAMPLE.COM.:443").unwrap();
        assert_eq!(dns.to_str(), "api.example.com");
        assert!(upstream_server_name("   ").is_err());
    }

    #[test]
    fn skip_cert_verify_defaults_false_and_configs_cached() {
        assert!(!MitmConfig::default().skip_cert_verify);
        let verified_a = build_upstream_tls_config(false).unwrap();
        let verified_b = build_upstream_tls_config(false).unwrap();
        assert!(Arc::ptr_eq(&verified_a, &verified_b));
        let insecure_a = build_upstream_tls_config(true).unwrap();
        assert!(!Arc::ptr_eq(&verified_a, &insecure_a));
        assert_eq!(verified_a.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(insecure_a.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[tokio::test]
    async fn handle_https_mitm_recovers_sni_from_fragmented_client_hello_and_enforces_verify() {
        let dir = tempfile::tempdir().unwrap();
        let mitm_cfg = MitmConfig {
            enable: true,
            hosts: vec!["*".into()],
            skip_cert_verify: false, // default safe mode must reject self-signed upstream!
            ..Default::default()
        };
        let runtime = Arc::new(
            MitmRuntime::new(
                &mitm_cfg,
                &CaptureConfig::default(),
                dir.path(),
                false,
                None,
            )
            .unwrap(),
        );
        let ca_pem = runtime.ca().unwrap().ca_cert_pem().to_owned();
        let ca_der = CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap();

        // Spawn a self-signed upstream TLS server for "real.example.test".
        let up_cert = rcgen::generate_simple_self_signed(vec!["real.example.test".into()]).unwrap();
        let up_server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![up_cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(up_cert.key_pair.serialize_der())),
        )
        .unwrap();
        let up_acceptor = TlsAcceptor::from(Arc::new(up_server_cfg));

        let (client_io, proxy_client_io) = duplex(16 * 1024);
        let (proxy_up_io, up_server_io) = duplex(16 * 1024);

        let up_task = tokio::spawn(async move {
            let _ = up_acceptor.accept(up_server_io).await;
        });

        // Pass Fake-IP ("198.18.0.5") as `host` and empty `initial_bytes` so LazyConfigAcceptor
        // must recover the real SNI ("real.example.test") from the client's TLS ClientHello!
        let runtime_bg = Arc::clone(&runtime);
        let proxy_task = tokio::spawn(async move {
            handle_https_mitm(
                proxy_client_io,
                Vec::new(),
                || async move { Ok(proxy_up_io) },
                "198.18.0.5".to_owned(),
                443,
                runtime_bg,
            )
            .await
        });

        // Client trusts MITM CA and connects with SNI "real.example.test".
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let mut tls = connector
            .connect(
                ServerName::try_from("real.example.test").unwrap(),
                client_io,
            )
            .await
            .expect("client TLS handshake must succeed with dynamically recovered SNI leaf cert");

        // Send HTTP request to trigger lazy upstream TLS connect (which must fail cert verify!).
        tls.write_all(b"GET / HTTP/1.1\r\nHost: real.example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 502 Bad Gateway"),
            "disable-cert-verify=false must reject self-signed upstream with 502, got: {resp_str}"
        );
        assert!(proxy_task.await.unwrap().is_err());
        let _ = up_task.await;
    }

    fn test_runtime(mitm_cfg: MitmConfig) -> Arc<MitmRuntime> {
        let dir = tempfile::tempdir().unwrap();
        Arc::new(
            MitmRuntime::new(&mitm_cfg, &CaptureConfig::default(), dir.path(), true, None).unwrap(),
        )
    }

    async fn run_single_bad_request(raw_req: &[u8]) -> String {
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(128 * 1024);
        let upstream_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let upstream_called_bg = Arc::clone(&upstream_called);

        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move {
                    upstream_called_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                    let (a, _b) = duplex(1024);
                    Ok(a)
                },
                "http",
                "example.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });

        client_io.write_all(raw_req).await.unwrap();
        client_io.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        let _ = proxy_task.await.unwrap();
        assert!(
            !upstream_called.load(std::sync::atomic::Ordering::SeqCst),
            "malformed/smuggled request must never connect upstream"
        );
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn rejects_cl_te_and_invalid_content_length_with_400_and_closes() {
        let cases: &[&[u8]] = &[
            // CL.TE / TE.CL smuggling
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            // Conflicting Content-Length headers
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            // Conflicting comma-separated Content-Length
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5, 10\r\n\r\nhello",
            // Invalid / signed / negative / overflowing Content-Length
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: +5\r\n\r\nhello",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: -1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: abc\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
            // Whitespace before colon (obs-fold / smuggling)
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length : 5\r\n\r\nhello",
            // Non-final chunked Transfer-Encoding
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
            // Duplicate chunked Transfer-Encoding
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ];
        for raw in cases {
            let resp = run_single_bad_request(raw).await;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected 400 Bad Request, got: {resp:?}"
            );
            assert!(
                resp.contains("Connection: close\r\n"),
                "400 response must close connection, got: {resp:?}"
            );
        }
    }

    #[test]
    fn forwards_a_repeated_content_length_as_one_number() {
        for value in ["5, 5", "5,5", "005"] {
            let headers = || vec![("Content-Length".to_owned(), value.to_owned())];
            let one = [("Content-Length".to_owned(), "5".to_owned())];

            let mut request = headers();
            let framing = parse_request_body_framing(&mut request).unwrap();
            assert!(matches!(framing, BodyFraming::ContentLength(5)));
            assert_eq!(request, one, "request {value:?}");

            let mut response = headers();
            let framing = parse_response_body_framing("GET", 200, &mut response).unwrap();
            assert!(matches!(framing, BodyFraming::ContentLength(5)));
            assert_eq!(response, one, "response {value:?}");
        }
    }

    #[tokio::test]
    async fn rejects_a_status_code_that_would_lose_its_leading_zeros() {
        for (status, valid) in [("000", false), ("099", false), ("100", true), ("999", true)] {
            let wire = format!("HTTP/1.1 {status} X\r\n\r\n");
            let head =
                read_response_head(&mut BufReader::new(wire.as_bytes()), Duration::from_secs(5))
                    .await;
            assert_eq!(head.is_ok(), valid, "{status}");
        }
    }

    #[tokio::test]
    async fn rejects_header_flood_count_and_oversized_line_with_400() {
        // 1. > MAX_HEADERS headers
        let mut flood = String::from("GET / HTTP/1.1\r\nHost: a.test\r\n");
        for i in 0..=MAX_HEADERS {
            flood.push_str(&format!("X-H-{i}: 1\r\n"));
        }
        flood.push_str("\r\n");
        let resp = run_single_bad_request(flood.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        // 2. Single unbounded line > 64 KiB without newline
        let mut huge = b"GET / HTTP/1.1\r\nX-Huge: ".to_vec();
        huge.resize(MAX_HEADER_BYTES + 1024, b'A');
        let resp = run_single_bad_request(&huge).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    #[tokio::test]
    async fn interim_1xx_responses_and_head_204_304_preserve_keep_alive() {
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(64 * 1024);
        let (proxy_up_io, mut up_io) = duplex(64 * 1024);

        let up_task = tokio::spawn(async move {
            let mut up_reader = BufReader::new(&mut up_io);
            for (expected_prefix, raw_resp) in [
                (
                    "GET /early HTTP/1.1",
                    "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n\
                     HTTP/1.1 100 Continue\r\n\r\n\
                     HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                ),
                (
                    "HEAD /meta HTTP/1.1",
                    "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n",
                ),
                ("GET /empty HTTP/1.1", "HTTP/1.1 204 No Content\r\n\r\n"),
                (
                    "GET /cached HTTP/1.1",
                    "HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n",
                ),
                (
                    "GET /final HTTP/1.1",
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone",
                ),
            ] {
                let mut line = String::new();
                up_reader.read_line(&mut line).await.unwrap();
                assert!(
                    line.starts_with(expected_prefix),
                    "expected {expected_prefix}, got {line:?}"
                );
                loop {
                    line.clear();
                    up_reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                up_reader
                    .get_mut()
                    .write_all(raw_resp.as_bytes())
                    .await
                    .unwrap();
                up_reader.get_mut().flush().await.unwrap();
            }
        });

        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "example.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });

        let pipeline = concat!(
            "GET /early HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "HEAD /meta HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "GET /empty HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "GET /final HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        client_io.write_all(pipeline.as_bytes()).await.unwrap();
        let mut all_resp = Vec::new();
        client_io.read_to_end(&mut all_resp).await.unwrap();
        let resp_str = String::from_utf8(all_resp).unwrap();

        assert!(resp_str.contains("HTTP/1.1 103 Early Hints\r\n"));
        assert!(resp_str.contains("HTTP/1.1 100 Continue\r\n"));
        assert!(resp_str.contains("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        assert!(
            resp_str.contains(
                "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\nHTTP/1.1 204 No Content"
            )
        );
        assert!(
            resp_str.contains(
                "HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\nHTTP/1.1 200 OK"
            )
        );
        assert!(resp_str.ends_with("done"));

        proxy_task.await.unwrap().unwrap();
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn head_url_rewrite_omits_body_on_wire_and_keeps_connection_synced() {
        let mitm_cfg = MitmConfig {
            enable: true,
            rewrite_rules: vec!["^http://ads\\.test/.* - reject".into()],
            ..Default::default()
        };
        let runtime = test_runtime(mitm_cfg);
        let (mut client_io, proxy_client_io) = duplex(16 * 1024);

        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move {
                    let (a, _b) = duplex(1024);
                    Ok(a)
                },
                "http",
                "ads.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });

        client_io
            .write_all(
                b"HEAD /ad HTTP/1.1\r\nHost: ads.test\r\n\r\nGET /ad HTTP/1.1\r\nHost: ads.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        let s = String::from_utf8(resp).unwrap();
        // First response (HEAD) must have Content-Length: 9 followed immediately by second response (no "Forbidden" body!).
        assert!(
            s.starts_with("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nHTTP/1.1 403 Forbidden\r\n"),
            "HEAD URL rewrite must omit body on wire, got: {s:?}"
        );
        assert!(s.ends_with("\r\n\r\nForbidden"));
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn switching_protocols_101_flushes_buffered_frames_before_splice() {
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(16 * 1024);
        let (proxy_up_io, mut up_io) = duplex(16 * 1024);

        let up_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut collected = Vec::new();
            while !collected.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = up_io.read(&mut buf).await.unwrap();
                assert!(n > 0);
                collected.extend_from_slice(&buf[..n]);
            }
            // Send 101 response + an immediate server frame in a single write so it lands in BufReader!
            up_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nSERVER_EARLY_FRAME",
                )
                .await
                .unwrap();
            up_io.flush().await.unwrap();

            // Read client's early pipelined frame (may arrive after headers) + second frame.
            let header_end = collected.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let mut client_frames = collected[header_end..].to_vec();
            while !client_frames.ends_with(b"CLIENT_SECOND") {
                let n = up_io.read(&mut buf).await.unwrap();
                assert!(n > 0);
                client_frames.extend_from_slice(&buf[..n]);
            }
            assert_eq!(client_frames, b"CLIENT_EARLY_FRAMECLIENT_SECOND");
            up_io.write_all(b"SERVER_SECOND").await.unwrap();
            up_io.shutdown().await.unwrap();
        });

        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "ws.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });

        // Pipeline upgrade request + early raw frame together so BufReader buffers the early frame.
        client_io
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nCLIENT_EARLY_FRAME",
            )
            .await
            .unwrap();
        client_io.flush().await.unwrap();

        let mut received = Vec::new();
        let mut tmp = [0u8; 1024];
        while !received
            .windows(b"SERVER_EARLY_FRAME".len())
            .any(|w| w == b"SERVER_EARLY_FRAME")
        {
            let n = client_io.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&tmp[..n]);
        }
        client_io.write_all(b"CLIENT_SECOND").await.unwrap();
        client_io.shutdown().await.unwrap();
        client_io.read_to_end(&mut received).await.unwrap();
        let rec_str = String::from_utf8(received).unwrap();
        assert!(rec_str.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(rec_str.ends_with("SERVER_EARLY_FRAMESERVER_SECOND"));

        proxy_task.await.unwrap().unwrap();
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn chunked_extensions_trailers_overflow_malformed_and_streaming_passthrough() {
        // 1. Valid chunk extensions + trailers
        let wire =
            b"5;ext=foo\r\nhello\r\n6 ; bar=baz\r\n world\r\n0;last=1\r\nX-Trailer: ok\r\n\r\n";
        let mut reader = BufReader::new(&wire[..]);
        let res = read_chunked_bounded(&mut reader, 1024, Duration::from_secs(1))
            .await
            .unwrap();
        match res {
            ChunkedRead::Complete(v) => assert_eq!(v, b"hello world"),
            ChunkedRead::Exceeded { .. } => panic!("expected Complete"),
        }

        // 2. Missing CRLF after chunk data must error
        let bad_crlf = b"5\r\nhelloXX0\r\n\r\n";
        let mut reader = BufReader::new(&bad_crlf[..]);
        assert!(
            read_chunked_bounded(&mut reader, 1024, Duration::from_secs(1))
                .await
                .is_err()
        );

        // 3. Hex size overflow / signed chunk size must error
        for bad_size in [
            &b"ffffffffffffffffffffffff\r\n"[..],
            &b"+5\r\nhello\r\n0\r\n\r\n"[..],
        ] {
            let mut reader = BufReader::new(bad_size);
            assert!(
                read_chunked_bounded(&mut reader, 1024, Duration::from_secs(1))
                    .await
                    .is_err()
            );
        }

        // 4. Premature EOF mid-trailers must error
        let eof_trailers = b"0\r\nX-Trailer: incomplete\r\n";
        let mut reader = BufReader::new(&eof_trailers[..]);
        assert!(
            read_chunked_bounded(&mut reader, 1024, Duration::from_secs(1))
                .await
                .is_err()
        );

        // 5. Streaming passthrough when chunked response exceeds max_body_size with body rewrite enabled
        let mitm_cfg = MitmConfig {
            enable: true,
            max_body_size: Some(8), // tiny cap to force streaming fallback
            rewrite_rules: vec!["http-response ^http://stream\\.test/ foo bar".into()],
            ..Default::default()
        };
        let runtime = test_runtime(mitm_cfg);
        let (mut client_io, proxy_client_io) = duplex(16 * 1024);
        let (proxy_up_io, mut up_io) = duplex(16 * 1024);

        let up_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = up_io.read(&mut req_buf).await.unwrap();
            // Chunked response: 6 + 10 = 16 bytes (> max_body_size=8)
            up_io
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\na\r\n0123456789\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            up_io.shutdown().await.unwrap();
        });

        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "stream.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });

        client_io
            .write_all(b"GET /big HTTP/1.1\r\nHost: stream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        proxy_task.await.unwrap().unwrap();
        up_task.await.unwrap();

        let header_end = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = std::str::from_utf8(&resp[..header_end]).unwrap();
        assert!(head.contains("Transfer-Encoding: chunked\r\n"));
        // Decode the forwarded chunked stream to verify valid wire framing and exact payload!
        let mut decoded_reader = BufReader::new(&resp[header_end..]);
        match read_chunked_bounded(&mut decoded_reader, 1024, Duration::from_secs(1))
            .await
            .unwrap()
        {
            ChunkedRead::Complete(v) => assert_eq!(v, b"hello 0123456789"),
            ChunkedRead::Exceeded { .. } => panic!("expected complete decoded stream"),
        }
    }

    #[tokio::test]
    async fn slowloris_mid_header_and_stalled_upstream_hit_idle_timeout() {
        // 1. Slowloris client sends partial headers then stalls.
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(1024);
        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move {
                    let (a, _b) = duplex(1024);
                    Ok(a)
                },
                "http",
                "slow.test",
                80,
                false,
                runtime,
                Duration::from_millis(60),
            )
            .await
        });
        client_io.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let res = timeout(Duration::from_secs(2), proxy_task)
            .await
            .expect("slowloris must time out promptly")
            .unwrap();
        assert!(res.is_err(), "mid-header stall must return timeout error");

        // 2. Stalled upstream after receiving request must time out promptly.
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(1024);
        let (proxy_up_io, _up_io_held_open) = duplex(1024);
        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "slow.test",
                80,
                false,
                runtime,
                Duration::from_millis(60),
            )
            .await
        });
        client_io
            .write_all(b"GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n")
            .await
            .unwrap();
        let res = timeout(Duration::from_secs(2), proxy_task)
            .await
            .expect("stalled upstream must time out promptly")
            .unwrap();
        assert!(res.is_err(), "stalled upstream must return timeout error");
    }

    fn ws_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        let mask_bit = if masked { 0x80 } else { 0 };
        match payload.len() {
            n if n <= 125 => out.push(mask_bit | n as u8),
            n if n <= u16::MAX as usize => {
                out.push(mask_bit | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(mask_bit | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        if masked {
            let mask = [1u8, 2, 3, 4];
            out.extend_from_slice(&mask);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    #[tokio::test]
    async fn response_body_rules_keep_upstream_from_using_undecodable_encodings() {
        let mitm_cfg = MitmConfig {
            enable: true,
            rewrite_rules: vec!["http-response ^http://api\\.test/ false true".into()],
            ..Default::default()
        };
        let runtime = test_runtime(mitm_cfg);
        let (mut client_io, proxy_client_io) = duplex(16 * 1024);
        let (proxy_up_io, mut up_io) = duplex(16 * 1024);
        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "api.test",
                80,
                false,
                runtime,
                Duration::from_secs(2),
            )
            .await
        });
        client_io
            .write_all(b"GET /me HTTP/1.1\r\nHost: api.test\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n\r\n")
            .await
            .unwrap();

        let mut seen = Vec::new();
        let mut buf = [0u8; 1024];
        while !seen.ends_with(b"\r\n\r\n") {
            let n = up_io.read(&mut buf).await.unwrap();
            assert!(n > 0);
            seen.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8(seen).unwrap();
        assert!(
            head.contains("Accept-Encoding: gzip, deflate\r\n"),
            "{head}"
        );

        up_io
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"vip\":false}")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.ends_with("{\"vip\":true}"), "{text}");
        proxy_task.await.unwrap().unwrap();
    }

    #[test]
    fn ws_parser_stays_aligned_after_oversized_frames() {
        let limits = crate::CaptureLimits {
            entries: 10,
            body: 1024,
            connection: 1 << 20,
            total: 1 << 20,
        };
        let store = CaptureStore::in_memory(true, limits).unwrap();
        let id = record_exchange(
            &store,
            now_rfc3339(),
            "ws",
            "GET",
            "http",
            "ws.test",
            "http://ws.test/",
            101,
            0,
            false,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            &[],
            0,
            &[],
            0,
            None,
            None,
            None,
        );
        let big = vec![b'a'; 1024 * 1024];
        let mut stream = ws_frame(0x1, b"before", true);
        stream.extend(ws_frame(0x2, &big, true));
        stream.extend(ws_frame(0x1, b"", false));
        stream.extend(ws_frame(0x1, b"after", true));

        // Odd-sized pieces so headers and payloads straddle reads.
        let mut parser = WsFrameParser::new("c2s", id, store.max_capture_body());
        for piece in stream.chunks(7919) {
            parser.feed(piece, &store);
        }

        let frames = store.list_frames(id, 0, 10).unwrap().frames;
        let seen: Vec<_> = frames
            .iter()
            .map(|f| (f.opcode.clone().unwrap(), f.length))
            .collect();
        assert_eq!(
            seen,
            [
                ("text".to_owned(), 6),
                ("binary".to_owned(), big.len()),
                ("text".to_owned(), 0),
                ("text".to_owned(), 5),
            ]
        );
        assert_eq!(frames[0].text_preview.as_deref(), Some("before"));
        assert_eq!(frames[3].text_preview.as_deref(), Some("after"));
        // The oversized frame is recorded truncated, not buffered whole.
        let stored = base64::engine::general_purpose::STANDARD
            .decode(&frames[1].payload_base64)
            .unwrap();
        assert_eq!(stored, vec![b'a'; store.max_capture_body()]);
    }

    #[tokio::test(start_paused = true)]
    async fn upgraded_relay_closes_after_half_close_grace() {
        let (client_io, proxy_client_io) = duplex(1024);
        // The upstream never reads, writes or closes.
        let (proxy_up_io, _up_io_held_open) = duplex(1024);
        let relay = tokio::spawn(relay_upgraded(
            proxy_client_io,
            proxy_up_io,
            |_| {},
            |_| {},
            Duration::from_secs(30),
        ));
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        client_write.write_all(b"bye").await.unwrap();
        client_write.shutdown().await.unwrap();

        let totals = timeout(Duration::from_secs(60), relay)
            .await
            .expect("relay must end once the grace period is over")
            .unwrap();
        assert_eq!(totals, (3, 0));
        let mut rest = Vec::new();
        client_read.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    /// Long polling: the upstream answers long after the client idle timeout.
    #[tokio::test(start_paused = true)]
    async fn slow_response_head_and_idle_stream_outlive_client_idle_timeout() {
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(64 * 1024);
        let (proxy_up_io, mut up_io) = duplex(64 * 1024);
        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "slow.test",
                80,
                false,
                runtime,
                HttpTimeouts::DEFAULT,
            )
            .await
        });
        client_io
            .write_all(b"GET /events HTTP/1.1\r\nHost: slow.test\r\n\r\n")
            .await
            .unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let _ = up_io.read(&mut buf).await.unwrap();
            tokio::time::sleep(HTTP_IDLE_TIMEOUT * 2).await;
            up_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfirst\n\r\n")
                .await
                .unwrap();
            // A quiet SSE stream between two events.
            tokio::time::sleep(HTTP_IDLE_TIMEOUT * 3).await;
            up_io
                .write_all(b"7\r\nsecond\n\r\n0\r\n\r\n")
                .await
                .unwrap();
            up_io
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while !got.ends_with(b"0\r\n\r\n") {
            let n = client_io.read(&mut buf).await.unwrap();
            assert!(
                n > 0,
                "proxy closed early: {}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8(got).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(
            text.contains("first\n") && text.contains("second\n"),
            "{text}"
        );
        drop(client_io);
        drop(upstream.await.unwrap());
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn silent_upstream_gets_gateway_timeout() {
        let runtime = test_runtime(MitmConfig::default());
        let (mut client_io, proxy_client_io) = duplex(64 * 1024);
        let (proxy_up_io, _up_io_held_open) = duplex(64 * 1024);
        let proxy_task = tokio::spawn(async move {
            run_http_loop_with_timeout(
                proxy_client_io,
                || async move { Ok(proxy_up_io) },
                "http",
                "slow.test",
                80,
                false,
                runtime,
                HttpTimeouts::DEFAULT,
            )
            .await
        });
        client_io
            .write_all(b"GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 504 Gateway Timeout"), "{text}");
        assert!(proxy_task.await.unwrap().is_err());
    }

    #[test]
    fn wants_close_respects_http10_and_multiple_connection_headers() {
        assert!(wants_close("HTTP/1.0", &[]));
        assert!(!wants_close(
            "HTTP/1.0",
            &[("Connection".into(), "keep-alive".into())]
        ));
        assert!(!wants_close("HTTP/1.1", &[]));
        // Second Connection header with `close` must override earlier `keep-alive`.
        assert!(wants_close(
            "HTTP/1.1",
            &[
                ("Connection".into(), "keep-alive".into()),
                ("Connection".into(), "close".into()),
            ]
        ));
    }

    #[test]
    fn needs_more_protocol_bytes_handles_partial_tls_and_http_prefixes() {
        assert!(needs_more_protocol_bytes(&[]));
        // Partial HTTP methods require more bytes; full method or non-HTTP do not.
        for partial in [&b"G"[..], b"GE", b"GET", b"PO", b"CONNEC"] {
            assert!(
                needs_more_protocol_bytes(partial),
                "expected needs_more for {:?}",
                std::str::from_utf8(partial)
            );
        }
        assert!(!needs_more_protocol_bytes(b"GET "));
        assert!(!needs_more_protocol_bytes(b"CONNECT "));
        assert!(!needs_more_protocol_bytes(b"SSH-2.0-OpenSSH_9.0\r\n"));

        // Partial TLS ClientHello records require more bytes until complete or SNI parsed.
        assert!(needs_more_protocol_bytes(&[0x16]));
        assert!(needs_more_protocol_bytes(&[0x16, 0x03, 0x01]));
        assert!(needs_more_protocol_bytes(&[
            0x16, 0x03, 0x01, 0x00, 0xc8, 0x01, 0x00
        ]));
        // Non-ClientHello TLS handshake record (ServerHello = 0x02) does not need more bytes.
        assert!(!needs_more_protocol_bytes(&[
            0x16, 0x03, 0x03, 0x00, 0x20, 0x02
        ]));
        // Complete record without SNI stops requesting more bytes once record length is reached.
        let complete_no_sni = [0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
        assert!(!needs_more_protocol_bytes(&complete_no_sni));
    }

    #[tokio::test]
    async fn prefixed_stream_releases_buffer_and_preserves_order_with_immediate_eof() {
        let (writer, reader) = duplex(64);
        drop(writer); // Immediate EOF on inner stream
        let mut prefixed = PrefixedStream::new(reader, b"hello-prefix".to_vec());
        let mut out = Vec::new();
        prefixed.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello-prefix");
        assert!(
            prefixed.prefix.is_empty(),
            "prefix buffer should be freed after drain"
        );

        // Also verify exact ordering when inner stream has trailing bytes.
        let (mut writer2, reader2) = duplex(64);
        writer2.write_all(b"-tail").await.unwrap();
        drop(writer2);
        let mut prefixed2 = PrefixedStream::new(reader2, b"head".to_vec());
        let mut out2 = Vec::new();
        prefixed2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"head-tail");
        assert!(prefixed2.prefix.is_empty());
    }
}
