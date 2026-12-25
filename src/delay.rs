use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use http::header::{HeaderName, HeaderValue};
use http::{StatusCode, Uri, Version};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_HISTORY_ENTRIES: usize = 10;
const PROBE_INBOUND: &str = "delay";

#[derive(Debug, Clone)]
struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    target: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
        let uri: Uri = without_fragment
            .try_into()
            .with_context(|| format!("invalid probe url: {raw}"))?;

        let (is_https, default_port) =
            match uri.scheme_str().map(str::to_ascii_lowercase).as_deref() {
                Some("http") => (false, 80),
                Some("https") => (true, 443),
                Some(other) => bail!("unsupported url scheme: {other}"),
                None => bail!("missing url scheme"),
            };

        if uri.authority().is_some_and(|a| a.as_str().contains('@')) || uri.port_u16() == Some(0) {
            bail!("invalid probe authority");
        }
        let raw_host = uri.host().ok_or_else(|| anyhow!("url missing host"))?;
        let host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            bail!("url has empty host");
        }

        let port = uri.port_u16().unwrap_or(default_port);
        let host_header = if port == default_port {
            raw_host.to_string()
        } else {
            format!("{raw_host}:{port}")
        };

        let raw_target = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
        let target = if raw_target.starts_with('/') {
            raw_target.to_string()
        } else {
            format!("/{raw_target}")
        };

        if host_header.contains(['\r', '\n']) || target.contains(['\r', '\n']) {
            bail!("url contains invalid control characters");
        }

        Ok(Self {
            is_https,
            host,
            port,
            host_header,
            target,
        })
    }
}

#[derive(Debug, Clone)]
enum ExpectedStatus {
    Any,
    Ranges(Vec<RangeInclusive<u16>>),
}

impl ExpectedStatus {
    fn parse(spec: Option<&str>) -> Result<Self> {
        let Some(raw) = spec else {
            return Ok(Self::Any);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return Ok(Self::Any);
        }

        let mut ranges = Vec::new();
        for part in trimmed.split(['/', ',']) {
            let token = part.trim();
            if token.is_empty() {
                bail!("invalid expected_status: {raw}");
            }
            if token == "*" {
                return Ok(Self::Any);
            }
            if let Some((lo_s, hi_s)) = token.split_once('-') {
                let lo: u16 = lo_s
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid expected_status range: {raw}"))?;
                let hi: u16 = hi_s
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid expected_status range: {raw}"))?;
                StatusCode::from_u16(lo)
                    .with_context(|| format!("invalid status code {lo} in expected_status"))?;
                StatusCode::from_u16(hi)
                    .with_context(|| format!("invalid status code {hi} in expected_status"))?;
                if lo > hi {
                    bail!("invalid expected_status range {lo}-{hi}: start > end");
                }
                ranges.push(lo..=hi);
            } else {
                let code: u16 = token
                    .parse()
                    .with_context(|| format!("invalid expected_status code: {raw}"))?;
                StatusCode::from_u16(code)
                    .with_context(|| format!("invalid status code {code} in expected_status"))?;
                ranges.push(code..=code);
            }
        }

        Ok(Self::Ranges(ranges))
    }

    fn matches(&self, status: StatusCode) -> bool {
        match self {
            Self::Any => true,
            Self::Ranges(ranges) => {
                let code = status.as_u16();
                ranges.iter().any(|r| r.contains(&code))
            }
        }
    }
}

fn default_tls_config() -> Result<Arc<ClientConfig>> {
    static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(cfg) = TLS_CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to initialize rustls protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let arc = Arc::new(config);
    let _ = TLS_CONFIG.set(Arc::clone(&arc));
    Ok(arc)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_response_headers(raw: &[u8]) -> Result<(StatusCode, bool)> {
    // Header values may legally carry non-UTF-8 bytes (obs-text, e.g. a Latin-1 `Server`).
    // Everything the probe interprets is ASCII, so decode lossily instead of failing.
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP response status line"))?;

    let (version_str, rest) = status_line
        .split_once(' ')
        .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line}"))?;

    let version = match version_str {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => bail!("unsupported HTTP response version: {version_str}"),
    };

    if rest.len() < 3 || !rest.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        bail!("malformed HTTP status code: {status_line}");
    }
    if rest.len() > 3 && !rest.as_bytes()[3].is_ascii_whitespace() {
        bail!("malformed HTTP status line: {status_line}");
    }
    if rest.len() > 3 && rest.as_bytes()[3] != b' ' {
        bail!("malformed HTTP status line delimiter: {status_line}");
    }

    let status = StatusCode::from_bytes(&rest.as_bytes()[..3])
        .with_context(|| format!("invalid HTTP status code in: {status_line}"))?;

    let mut server_closed = version == Version::HTTP_10;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("malformed HTTP header line: {line}"))?;
        if name.is_empty() {
            bail!("empty HTTP header name");
        }
        HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid HTTP header name: {name}"))?;
        let trimmed_value = value.trim_matches(|c| c == ' ' || c == '\t');
        HeaderValue::from_bytes(trimmed_value.as_bytes())
            .with_context(|| format!("invalid HTTP header value for {name}"))?;
        if name.eq_ignore_ascii_case("connection") {
            for token in trimmed_value.split(',') {
                let token = token.trim();
                if token.eq_ignore_ascii_case("close") {
                    server_closed = true;
                } else if token.eq_ignore_ascii_case("keep-alive") && version == Version::HTTP_10 {
                    server_closed = false;
                }
            }
        }
    }

    Ok((status, server_closed))
}

async fn send_http_and_read_status<S>(
    stream: &mut S,
    method: &str,
    target: &str,
    host_header: &str,
    connection: &str,
) -> Result<(StatusCode, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: calibox-core\r\nAccept: */*\r\nConnection: {connection}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("failed to write HTTP probe request")?;
    stream
        .flush()
        .await
        .context("failed to flush HTTP probe request")?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut interim_responses = 0usize;

    loop {
        while let Some(end) = find_header_end(&buf) {
            let (status, server_closed) = parse_response_headers(&buf[..end])?;
            buf.drain(..end + 4);
            if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
                interim_responses += 1;
                if interim_responses > MAX_INTERIM_RESPONSES {
                    bail!("too many HTTP 1xx interim responses");
                }
                continue;
            }
            return Ok((status, server_closed));
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("HTTP response headers exceed {MAX_HEADER_BYTES} bytes");
        }

        let n = stream
            .read(&mut chunk)
            .await
            .context("failed to read HTTP probe response")?;
        if n == 0 {
            bail!("unexpected EOF before end of HTTP response headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn run_unified_http<S>(
    stream: &mut S,
    target: &str,
    host_header: &str,
    fallback_start: Instant,
) -> Result<(StatusCode, Duration)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (first_status, server_closed) =
        send_http_and_read_status(stream, "HEAD", target, host_header, "keep-alive").await?;
    let first_elapsed = fallback_start.elapsed();
    if !server_closed {
        let second_start = Instant::now();
        if let Ok((second_status, _)) =
            send_http_and_read_status(stream, "HEAD", target, host_header, "close").await
        {
            return Ok((second_status, second_start.elapsed()));
        }
    }
    Ok((first_status, first_elapsed))
}

async fn probe_with_connector<F, Fut>(
    connect: F,
    url: &str,
    timeout_ms: u64,
    expected_status: Option<&str>,
    tls_config: Option<Arc<ClientConfig>>,
    unified: bool,
) -> Result<u16>
where
    F: FnOnce(calibox_transport::Flow) -> Fut,
    Fut: Future<Output = Result<calibox_transport::Stream>>,
{
    if timeout_ms == 0 {
        bail!("timeout_ms must be greater than 0");
    }

    let parsed = ParsedUrl::parse(url)?;
    let expected = ExpectedStatus::parse(expected_status)?;
    let tls_cfg = if parsed.is_https {
        Some(match tls_config {
            Some(cfg) => cfg,
            None => default_tls_config()?,
        })
    } else {
        None
    };

    let flow = calibox_transport::Flow::new(
        calibox_transport::Target::new(parsed.host.clone(), parsed.port),
        calibox_transport::Origin::new(
            PROBE_INBOUND.to_string(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        ),
    );

    let start = Instant::now();
    let duration = Duration::from_millis(timeout_ms);

    let (status, elapsed) = tokio::time::timeout(duration, async move {
        let mut stream = connect(flow).await?;
        if let Some(cfg) = tls_cfg {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("invalid TLS server name: {}", parsed.host))?;
            let connector = TlsConnector::from(cfg);
            let mut tls_stream = connector
                .connect(server_name, stream)
                .await
                .context("TLS handshake failed")?;
            if unified {
                let after_tls = Instant::now();
                run_unified_http(
                    &mut tls_stream,
                    &parsed.target,
                    &parsed.host_header,
                    after_tls,
                )
                .await
            } else {
                let (status, _) = send_http_and_read_status(
                    &mut tls_stream,
                    "GET",
                    &parsed.target,
                    &parsed.host_header,
                    "close",
                )
                .await?;
                Ok((status, start.elapsed()))
            }
        } else if unified {
            run_unified_http(&mut stream, &parsed.target, &parsed.host_header, start).await
        } else {
            let (status, _) = send_http_and_read_status(
                &mut stream,
                "GET",
                &parsed.target,
                &parsed.host_header,
                "close",
            )
            .await?;
            Ok((status, start.elapsed()))
        }
    })
    .await
    .map_err(|_| anyhow!("probe timed out after {timeout_ms}ms"))??;

    if !expected.matches(status) {
        bail!(
            "unexpected HTTP status {} (expected {})",
            status.as_u16(),
            expected_status.unwrap_or("*")
        );
    }

    let delay = elapsed.as_millis().clamp(1, u16::MAX as u128) as u16;
    Ok(delay)
}

pub fn validate(url: &str, expected: Option<&str>) -> Result<()> {
    ParsedUrl::parse(url)?;
    ExpectedStatus::parse(expected)?;
    Ok(())
}

pub async fn probe(
    handler: &dyn calibox_transport::Handler,
    url: &str,
    timeout_ms: u64,
    expected_status: Option<&str>,
    unified: bool,
) -> Result<u16> {
    probe_with_connector(
        |flow| handler.connect(flow),
        url,
        timeout_ms,
        expected_status,
        None,
        unified,
    )
    .await
}

#[derive(Debug, Clone)]
struct HistoryEntry {
    time: String,
    delay: u16,
}

#[derive(Default)]
pub struct History {
    entries: RwLock<HashMap<String, VecDeque<HistoryEntry>>>,
    store: Option<Arc<crate::state::HistoryStore>>,
}

impl History {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_store(store: Arc<crate::state::HistoryStore>) -> Result<Self> {
        let mut entries = HashMap::new();
        for (target, rows) in store.load(MAX_HISTORY_ENTRIES)? {
            let queue = rows
                .into_iter()
                .map(|(time, delay)| HistoryEntry { time, delay })
                .collect();
            entries.insert(target, queue);
        }
        Ok(Self {
            entries: RwLock::new(entries),
            store: Some(store),
        })
    }

    fn record_in_memory(&self, name: &str, delay: u16) -> String {
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let queue = map.entry(name.to_string()).or_default();
        queue.push_back(HistoryEntry {
            time: timestamp.clone(),
            delay,
        });
        while queue.len() > MAX_HISTORY_ENTRIES {
            queue.pop_front();
        }
        timestamp
    }

    #[cfg(test)]
    pub fn record(&self, name: &str, delay: u16) {
        let timestamp = self.record_in_memory(name, delay);
        if let Some(store) = &self.store
            && let Err(err) = store.append(name, &timestamp, delay, MAX_HISTORY_ENTRIES)
        {
            tracing::warn!(%err, target = name, "failed to persist delay history");
        }
    }

    pub async fn record_async(&self, name: &str, delay: u16) {
        let timestamp = self.record_in_memory(name, delay);

        if let Some(store) = self.store.clone() {
            let target = name.to_owned();
            let res = tokio::task::spawn_blocking(move || {
                store.append(&target, &timestamp, delay, MAX_HISTORY_ENTRIES)
            })
            .await;
            match res {
                Ok(Err(err)) => {
                    tracing::warn!(%err, target = name, "failed to persist delay history");
                }
                Err(err) => {
                    tracing::warn!(%err, target = name, "delay history persistence task failed");
                }
                Ok(Ok(())) => {}
            }
        }
    }

    pub fn get(&self, name: &str) -> Value {
        let map = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = map.get(name) else {
            return Value::Array(Vec::new());
        };
        let items = queue
            .iter()
            .map(|entry| json!({ "time": entry.time, "delay": entry.delay }))
            .collect();
        Value::Array(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::TlsAcceptor;

    fn test_tls_server_config(cert: &rcgen::CertifiedKey) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let leaf = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        Arc::new(cfg)
    }

    fn test_tls_client_config(cert: CertificateDer<'static>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    #[test]
    fn parse_url_variants() {
        let u = ParsedUrl::parse("http://www.gstatic.com/generate_204").unwrap();
        assert!(!u.is_https);
        assert_eq!(u.host, "www.gstatic.com");
        assert_eq!(u.port, 80);
        assert_eq!(u.host_header, "www.gstatic.com");
        assert_eq!(u.target, "/generate_204");

        let u = ParsedUrl::parse("https://[::1]:8443/check?a=1#frag").unwrap();
        assert!(u.is_https);
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.host_header, "[::1]:8443");
        assert_eq!(u.target, "/check?a=1");

        let u = ParsedUrl::parse("https://example.test").unwrap();
        assert!(u.is_https);
        assert_eq!(u.port, 443);
        assert_eq!(u.target, "/");

        assert!(ParsedUrl::parse("ftp://example.test/file").is_err());
        assert!(ParsedUrl::parse("example.test/generate_204").is_err());
    }

    #[test]
    fn expected_status_matching() {
        let any = ExpectedStatus::parse(None).unwrap();
        assert!(any.matches(StatusCode::OK));
        assert!(any.matches(StatusCode::INTERNAL_SERVER_ERROR));

        let star = ExpectedStatus::parse(Some("*")).unwrap();
        assert!(star.matches(StatusCode::NOT_FOUND));

        let exact = ExpectedStatus::parse(Some("204")).unwrap();
        assert!(exact.matches(StatusCode::NO_CONTENT));
        assert!(!exact.matches(StatusCode::OK));

        let multi = ExpectedStatus::parse(Some("200-299/302, 404")).unwrap();
        assert!(multi.matches(StatusCode::OK));
        assert!(multi.matches(StatusCode::NO_CONTENT));
        assert!(multi.matches(StatusCode::FOUND));
        assert!(multi.matches(StatusCode::NOT_FOUND));
        assert!(!multi.matches(StatusCode::INTERNAL_SERVER_ERROR));

        assert!(ExpectedStatus::parse(Some("300-200")).is_err());
        assert!(ExpectedStatus::parse(Some("abc")).is_err());
        assert!(ExpectedStatus::parse(Some("99")).is_err());
    }

    #[test]
    fn response_header_validation() {
        assert_eq!(
            parse_response_headers(b"HTTP/1.1 204 No Content\r\nContent-Length: 0").unwrap(),
            (StatusCode::NO_CONTENT, false)
        );
        assert_eq!(
            parse_response_headers(b"HTTP/1.1 204 No Content\r\nConnection: Upgrade, close")
                .unwrap(),
            (StatusCode::NO_CONTENT, true)
        );
        assert_eq!(
            parse_response_headers(b"HTTP/1.0 200 OK").unwrap(),
            (StatusCode::OK, true)
        );
        assert_eq!(
            parse_response_headers(b"HTTP/1.0 200 OK\r\nConnection: keep-alive").unwrap(),
            (StatusCode::OK, false)
        );
        // Latin-1 / obs-text header values are legal and must not fail the probe.
        assert_eq!(
            parse_response_headers(
                b"HTTP/1.1 204 No Content\r\nServer: caf\xe9\r\nConnection: close"
            )
            .unwrap(),
            (StatusCode::NO_CONTENT, true)
        );
        assert!(parse_response_headers(b"NOTHTTP 200 OK").is_err());
        assert!(parse_response_headers(b"HTTP/1.1 200 OK\r\nBad Header Without Colon").is_err());
        assert!(parse_response_headers(b"HTTP/1.1 200 OK\r\nBad Name: val").is_err());
    }

    #[tokio::test]
    async fn probe_http_success_and_flow_fields() {
        let captured_flow = Arc::new(Mutex::new(None));
        let captured_req = Arc::new(Mutex::new(String::new()));
        let flow_clone = Arc::clone(&captured_flow);
        let req_clone = Arc::clone(&captured_req);

        let delay = probe_with_connector(
            move |flow| async move {
                *flow_clone.lock().unwrap() = Some(flow);
                let (client, mut server) = duplex(4096);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    let n = server.read(&mut buf).await.unwrap();
                    *req_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                    server
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "http://www.gstatic.com/generate_204",
            2000,
            Some("204"),
            None,
            false,
        )
        .await
        .unwrap();

        assert!(delay >= 1);
        let flow = captured_flow.lock().unwrap().clone().unwrap();
        assert_eq!(flow.origin.client.inbound, "delay");
        assert_eq!(flow.target.host, "www.gstatic.com");
        assert_eq!(flow.target.port, 80);
        assert_eq!(flow.origin.client.user, None);

        let req = captured_req.lock().unwrap().clone();
        assert!(req.starts_with("GET /generate_204 HTTP/1.1\r\n"));
        assert!(req.contains("Host: www.gstatic.com\r\n"));
    }

    #[tokio::test]
    async fn probe_http_status_mismatch_and_invalid_headers() {
        let err = probe_with_connector(
            |_flow| async {
                let (client, mut server) = duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    let _ = server
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                        .await;
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "http://example.test/generate_204",
            2000,
            Some("200-299"),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("503"));

        let err = probe_with_connector(
            |_flow| async {
                let (client, mut server) = duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = server.read(&mut buf).await;
                    let _ = server.write_all(b"GARBAGE\r\n\r\n").await;
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "http://example.test/generate_204",
            2000,
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("status line"));
    }

    #[tokio::test]
    async fn probe_timeout() {
        let err = probe_with_connector(
            |_flow| async {
                let (client, _server) = duplex(4096);
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "http://example.test/generate_204",
            50,
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn probe_https_valid_cert_and_cert_verification_failures() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["example.test".into(), "::1".into()]).unwrap();
        let acceptor = TlsAcceptor::from(test_tls_server_config(&cert));
        let client_cfg = test_tls_client_config(cert.cert.der().clone());

        // 1. Trusted cert + matching hostname succeeds.
        let acc = acceptor.clone();
        let delay = probe_with_connector(
            move |flow| async move {
                assert_eq!(flow.target.host, "example.test");
                assert_eq!(flow.target.port, 443);
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let mut tls = acc.accept(server).await.unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await.unwrap();
                    tls.write_all(b"HTTP/1.1 204 No Content\r\nServer: test\r\n\r\n")
                        .await
                        .unwrap();
                    tls.flush().await.unwrap();
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://example.test/generate_204",
            3000,
            Some("204"),
            Some(Arc::clone(&client_cfg)),
            false,
        )
        .await
        .unwrap();
        assert!(delay >= 1);

        // 2. Trusted cert + IPv6 literal SAN succeeds and strips brackets in Flow.host.
        let acc = acceptor.clone();
        let ipv6_delay = probe_with_connector(
            move |flow| async move {
                assert_eq!(flow.target.host, "::1");
                assert_eq!(flow.target.port, 443);
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let mut tls = acc.accept(server).await.unwrap();
                    let mut buf = [0u8; 1024];
                    let n = tls.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]);
                    assert!(req.contains("Host: [::1]\r\n"));
                    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                    tls.flush().await.unwrap();
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://[::1]/generate_204",
            3000,
            Some("200-299"),
            Some(Arc::clone(&client_cfg)),
            false,
        )
        .await
        .unwrap();
        assert!(ipv6_delay >= 1);

        // 3. Hostname mismatch must fail verification.
        let acc = acceptor.clone();
        let mismatch_err = probe_with_connector(
            move |_flow| async move {
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let _ = acc.accept(server).await;
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://wrong-host.test/generate_204",
            3000,
            None,
            Some(client_cfg),
            false,
        )
        .await;
        assert!(mismatch_err.is_err());

        // 4. Untrusted CA cert must fail default webpki-roots verification.
        let acc = acceptor;
        let untrusted_err = probe_with_connector(
            move |_flow| async move {
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let _ = acc.accept(server).await;
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://example.test/generate_204",
            3000,
            None,
            None,
            false,
        )
        .await;
        assert!(untrusted_err.is_err());
    }

    #[test]
    fn history_records_latest_ten_with_rfc3339_and_zero_for_failure() {
        let history = History::default();
        assert_eq!(history.get("node-a"), json!([]));

        for i in 1..=12u16 {
            let delay = if i == 11 { 0 } else { i * 10 };
            history.record("node-a", delay);
        }
        history.record("node-b", 42);

        let a = history.get("node-a");
        let arr = a.as_array().unwrap();
        assert_eq!(arr.len(), 10);
        assert_eq!(arr[0]["delay"], json!(30));
        assert_eq!(arr[8]["delay"], json!(0));
        assert_eq!(arr[9]["delay"], json!(120));

        for item in arr {
            let ts = item["time"].as_str().unwrap();
            assert!(ts.contains('T') && ts.ends_with('Z'));
        }

        let b = history.get("node-b");
        assert_eq!(b.as_array().unwrap().len(), 1);
        assert_eq!(b[0]["delay"], json!(42));
    }

    #[tokio::test]
    async fn unified_delay_http_and_https_strip_connect_and_handshake_and_fallback_on_close() {
        // 1. Plain HTTP: slow connect (120ms), two fast HEAD requests -> delay < 80ms.
        let reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_clone = Arc::clone(&reqs);
        let delay = probe_with_connector(
            move |_flow| async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let (client, mut server) = duplex(8192);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    for _ in 0..2 {
                        let n = server.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        reqs_clone
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        server
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        server.flush().await.unwrap();
                    }
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "http://example.test/generate_204",
            3000,
            Some("204"),
            None,
            true,
        )
        .await
        .unwrap();
        assert!(delay < 80, "expected unified delay < 80ms, got {delay}ms");
        {
            let recorded = reqs.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert!(recorded[0].starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
            assert!(recorded[0].contains("Connection: keep-alive\r\n"));
            assert!(recorded[1].starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
            assert!(recorded[1].contains("Connection: close\r\n"));
        }

        // 2. HTTPS: slow connect + TLS handshake, keep-alive HEAD -> delay < 80ms.
        let cert = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let acceptor = TlsAcceptor::from(test_tls_server_config(&cert));
        let client_cfg = test_tls_client_config(cert.cert.der().clone());
        let acc = acceptor.clone();
        let https_delay = probe_with_connector(
            move |_flow| async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let mut tls = acc.accept(server).await.unwrap();
                    let mut buf = [0u8; 2048];
                    for _ in 0..2 {
                        let n = tls.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        tls.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await
                            .unwrap();
                        tls.flush().await.unwrap();
                    }
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://example.test/generate_204",
            3000,
            Some("204"),
            Some(Arc::clone(&client_cfg)),
            true,
        )
        .await
        .unwrap();
        assert!(
            https_delay < 80,
            "expected HTTPS unified delay < 80ms, got {https_delay}ms"
        );

        // 3. Fallback when server replies Connection: close on first HEAD:
        //    connect sleeps 120ms, HTTPS measures from after_tls -> still < 80ms & succeeds.
        let acc = acceptor;
        let close_delay = probe_with_connector(
            move |_flow| async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let (client, server) = duplex(16 * 1024);
                tokio::spawn(async move {
                    let mut tls = acc.accept(server).await.unwrap();
                    let mut buf = [0u8; 2048];
                    let _ = tls.read(&mut buf).await.unwrap();
                    tls.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                    tls.flush().await.unwrap();
                });
                Ok(Box::new(client) as calibox_transport::Stream)
            },
            "https://example.test/generate_204",
            3000,
            Some("204"),
            Some(client_cfg),
            true,
        )
        .await
        .unwrap();
        assert!(
            close_delay < 80,
            "expected HTTPS fallback delay < 80ms, got {close_delay}ms"
        );
    }
}
