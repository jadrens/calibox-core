//! Decoy HTTP website responder for NaiveProxy active-probing resistance across
//! HTTP/1.1, HTTP/2, and HTTP/3.
//!
//! When `probe-resistance: true` (the default), unauthenticated `CONNECT` attempts and
//! ordinary web requests (`GET`, `HEAD`, `POST`, etc.) are answered identically to a normal
//! HTTPS origin server — never emitting `407 Proxy Authentication Required`, `Proxy-Authenticate`,
//! `Via`, or client IP forwarding headers.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls as tcp_rustls;

use crate::config::Masquerade;
use crate::padding::{HEADER_PADDING, HEADER_PADDING_TYPE_REPLY, HEADER_PADDING_TYPE_REQUEST};

const ORIGIN_TIMEOUT: Duration = Duration::from_secs(15);
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const MAX_IDLE_CONNS: usize = 16;
const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ORIGIN_BODY_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_404_HTML: &[u8] = b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center></body></html>\n";

/// Materialized decoy response ready to be written to an HTTP/1.1, HTTP/2, or HTTP/3 client.
pub struct DecoyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    _held: Held,
}

/// Limits the memory that requests without a login can occupy at the same time.
#[derive(Clone)]
pub struct DecoyBudget(Arc<Semaphore>);

/// Share of a [`DecoyBudget`], returned when dropped.
#[derive(Default)]
pub struct Held(Option<OwnedSemaphorePermit>);

impl DecoyBudget {
    pub fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes)))
    }

    pub fn reserve(&self, held: &mut Held, bytes: usize) -> Result<()> {
        let permit = Arc::clone(&self.0)
            .try_acquire_many_owned(u32::try_from(bytes)?)
            .map_err(|_| anyhow!("decoy memory budget exhausted"))?;
        match &mut held.0 {
            Some(own) => own.merge(permit),
            None => held.0 = Some(permit),
        }
        Ok(())
    }
}

#[derive(Clone)]
pub enum DecoySite {
    NotFound,
    Fixed {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    },
    StaticDir {
        root: Arc<PathBuf>,
    },
    ReverseProxy(Arc<ReverseOrigin>),
}

struct PooledHttp1 {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    idle_since: Instant,
}

pub struct ReverseOrigin {
    endpoint: OriginEndpoint,
    authority_header: HeaderValue,
    path_prefix: String,
    rewrite_host: bool,
    pool: Mutex<Vec<PooledHttp1>>,
}

enum OriginEndpoint {
    Tcp(String, u16),
    Tls(String, u16, TlsConnector),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl DecoySite {
    pub fn validate(cfg: &Masquerade) -> Result<()> {
        let _ = Self::from_config(cfg)?;
        Ok(())
    }

    pub fn from_config(cfg: &Masquerade) -> Result<Self> {
        match cfg {
            Masquerade::NotFound => Ok(Self::NotFound),
            Masquerade::String {
                status_code,
                headers,
                content,
            } => {
                let status = StatusCode::from_u16(*status_code)
                    .with_context(|| format!("invalid masquerade status-code {status_code}"))?;
                ensure!(
                    *status_code != 407,
                    "naive masquerade status-code 407 leaks forward-proxy identity"
                );
                let mut map = HeaderMap::new();
                for (k, v) in headers {
                    let name = HeaderName::from_bytes(k.trim().as_bytes())
                        .with_context(|| format!("invalid masquerade header '{k}'"))?;
                    ensure!(
                        name != header::PROXY_AUTHENTICATE,
                        "naive masquerade must not emit proxy-authenticate"
                    );
                    let val = HeaderValue::from_str(v)
                        .with_context(|| format!("invalid masquerade header value for '{k}'"))?;
                    map.insert(name, val);
                }
                if !map.contains_key(header::CONTENT_TYPE) {
                    map.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                }
                let body = Bytes::from(content.clone().into_bytes());
                map.insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&body.len().to_string())
                        .expect("usize decimal is valid ASCII HeaderValue"),
                );
                Ok(Self::Fixed {
                    status,
                    headers: map,
                    body,
                })
            }
            Masquerade::File { dir } => {
                let root = std::fs::canonicalize(dir).with_context(|| {
                    format!("invalid naive masquerade directory '{}'", dir.display())
                })?;
                ensure!(
                    root.is_dir(),
                    "naive masquerade path '{}' is not a directory",
                    root.display()
                );
                Ok(Self::StaticDir {
                    root: Arc::new(root),
                })
            }
            Masquerade::Proxy {
                url,
                rewrite_host,
                insecure,
            } => {
                let unix_path = url
                    .strip_prefix("unix:")
                    .map(|p| p.strip_prefix("//").unwrap_or(p))
                    .or_else(|| url.starts_with('/').then_some(url.as_str()));
                let (endpoint, authority_header, path_prefix) = if let Some(path) = unix_path {
                    ensure!(
                        cfg!(unix) && path.starts_with('/'),
                        "invalid naive masquerade unix socket path '{url}'"
                    );
                    ensure!(
                        !insecure,
                        "naive masquerade 'insecure' only applies to https:// origins"
                    );
                    #[cfg(unix)]
                    let ep = OriginEndpoint::Unix(PathBuf::from(path));
                    #[cfg(not(unix))]
                    let ep = OriginEndpoint::Tcp(String::new(), 0);
                    (ep, HeaderValue::from_static("localhost"), String::new())
                } else {
                    let uri: Uri = url.parse().context("invalid naive masquerade proxy URL")?;
                    let authority = uri
                        .authority()
                        .context("naive masquerade proxy URL requires a host")?;
                    ensure!(
                        uri.query().is_none() && !authority.as_str().contains('@'),
                        "naive masquerade proxy URL must not include query parameters or credentials"
                    );
                    let host = authority.host().trim_matches(['[', ']']).to_owned();
                    let ep = match uri.scheme_str() {
                        Some("http") => {
                            ensure!(
                                !insecure,
                                "naive masquerade 'insecure' only applies to https:// origins"
                            );
                            OriginEndpoint::Tcp(host, authority.port_u16().unwrap_or(80))
                        }
                        Some("https") => OriginEndpoint::Tls(
                            host,
                            authority.port_u16().unwrap_or(443),
                            build_origin_tls_connector(*insecure)?,
                        ),
                        _ => {
                            bail!("naive masquerade proxy URL scheme must be http, https, or unix")
                        }
                    };
                    let prefix = uri.path().trim_end_matches('/').to_owned();
                    let auth_hdr = HeaderValue::from_str(authority.as_str())
                        .context("invalid naive masquerade authority")?;
                    (ep, auth_hdr, prefix)
                };
                Ok(Self::ReverseProxy(Arc::new(ReverseOrigin {
                    endpoint,
                    authority_header,
                    path_prefix,
                    rewrite_host: *rewrite_host,
                    pool: Mutex::new(Vec::new()),
                })))
            }
        }
    }

    pub async fn handle(
        &self,
        method: &Method,
        uri: &Uri,
        req_headers: &HeaderMap,
        req_body: Bytes,
        budget: &DecoyBudget,
    ) -> DecoyResponse {
        // An unauthenticated or malformed `CONNECT` presented to a real web server yields
        // 405 Method Not Allowed or 400 Bad Request — never 407 Proxy Authentication Required!
        if *method == Method::CONNECT {
            return match self {
                Self::ReverseProxy(_) | Self::StaticDir { .. } | Self::NotFound => {
                    fixed_405_or_404(StatusCode::METHOD_NOT_ALLOWED)
                }
                Self::Fixed {
                    status,
                    headers,
                    body,
                } => DecoyResponse {
                    status: *status,
                    headers: headers.clone(),
                    body: body.clone(),
                    _held: Held::default(),
                },
            };
        }

        let head_only = *method == Method::HEAD;
        match self {
            Self::NotFound => default_not_found(head_only),
            Self::Fixed {
                status,
                headers,
                body,
            } => DecoyResponse {
                status: *status,
                headers: headers.clone(),
                body: if head_only {
                    Bytes::new()
                } else {
                    body.clone()
                },
                _held: Held::default(),
            },
            Self::StaticDir { root } => {
                serve_static_file(root, method, uri.path(), head_only, budget).await
            }
            Self::ReverseProxy(origin) => {
                match origin
                    .forward(method, uri, req_headers, req_body, budget)
                    .await
                {
                    Ok(mut resp) => {
                        if head_only {
                            resp.body = Bytes::new();
                        }
                        resp
                    }
                    Err(_) => {
                        fixed_status(StatusCode::BAD_GATEWAY, b"502 Bad Gateway\n", head_only)
                    }
                }
            }
        }
    }
}

fn default_not_found(head_only: bool) -> DecoyResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&DEFAULT_404_HTML.len().to_string()).unwrap(),
    );
    DecoyResponse {
        status: StatusCode::NOT_FOUND,
        headers,
        body: if head_only {
            Bytes::new()
        } else {
            Bytes::from_static(DEFAULT_404_HTML)
        },
        _held: Held::default(),
    }
}

fn fixed_405_or_404(status: StatusCode) -> DecoyResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ALLOW,
        HeaderValue::from_static("GET, HEAD, OPTIONS"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    DecoyResponse {
        status,
        headers,
        body: Bytes::new(),
        _held: Held::default(),
    }
}

fn fixed_status(status: StatusCode, text: &'static [u8], head_only: bool) -> DecoyResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&text.len().to_string()).unwrap(),
    );
    DecoyResponse {
        status,
        headers,
        body: if head_only {
            Bytes::new()
        } else {
            Bytes::from_static(text)
        },
        _held: Held::default(),
    }
}

async fn serve_static_file(
    root: &Path,
    method: &Method,
    raw_path: &str,
    head_only: bool,
    budget: &DecoyBudget,
) -> DecoyResponse {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return fixed_405_or_404(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(decoded) = percent_decode_path(raw_path) else {
        return fixed_status(StatusCode::BAD_REQUEST, b"400 Bad Request\n", head_only);
    };
    if decoded.contains('\\') {
        return default_not_found(head_only);
    }
    let mut rel = PathBuf::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => return default_not_found(head_only),
            part => rel.push(part),
        }
    }
    let candidate = root.join(&rel);
    let target = if candidate.is_dir() {
        candidate.join("index.html")
    } else {
        candidate
    };
    let Ok(canon) = tokio::fs::canonicalize(&target).await else {
        return default_not_found(head_only);
    };
    if !canon.starts_with(root) {
        return default_not_found(head_only);
    }
    let Ok(meta) = tokio::fs::metadata(&canon).await else {
        return default_not_found(head_only);
    };
    if !meta.is_file() || meta.len() > MAX_STATIC_FILE_BYTES {
        return default_not_found(head_only);
    }
    let mut held = Held::default();
    if !head_only && budget.reserve(&mut held, meta.len() as usize).is_err() {
        return fixed_status(
            StatusCode::SERVICE_UNAVAILABLE,
            b"503 Service Unavailable\n",
            head_only,
        );
    }
    let data = if head_only {
        Bytes::new()
    } else {
        match tokio::fs::read(&canon).await {
            Ok(bytes) => Bytes::from(bytes),
            Err(_) => return default_not_found(head_only),
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(guess_mime(&canon)),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&meta.len().to_string()).unwrap(),
    );
    DecoyResponse {
        status: StatusCode::OK,
        headers,
        body: data,
        _held: held,
    }
}

fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

impl ReverseOrigin {
    async fn take_or_dial(&self) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
        {
            let mut guard = self.pool.lock().await;
            let now = Instant::now();
            guard.retain(|c| {
                now.duration_since(c.idle_since) < POOL_IDLE_TTL && !c.sender.is_closed()
            });
            if let Some(mut item) = guard.pop()
                && item.sender.ready().await.is_ok()
            {
                return Ok(item.sender);
            }
        }

        match &self.endpoint {
            OriginEndpoint::Tcp(host, port) => {
                let tcp =
                    timeout(ORIGIN_TIMEOUT, TcpStream::connect((host.as_str(), *port))).await??;
                let _ = tcp.set_nodelay(true);
                handshake_http1(tcp).await
            }
            OriginEndpoint::Tls(host, port, connector) => {
                let tcp =
                    timeout(ORIGIN_TIMEOUT, TcpStream::connect((host.as_str(), *port))).await??;
                let _ = tcp.set_nodelay(true);
                let sni = tcp_rustls::pki_types::ServerName::try_from(host.clone())?;
                let tls = timeout(ORIGIN_TIMEOUT, connector.connect(sni, tcp)).await??;
                handshake_http1(tls).await
            }
            #[cfg(unix)]
            OriginEndpoint::Unix(path) => {
                let stream =
                    timeout(ORIGIN_TIMEOUT, tokio::net::UnixStream::connect(path)).await??;
                handshake_http1(stream).await
            }
        }
    }

    async fn return_conn(&self, sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let mut guard = self.pool.lock().await;
        if guard.len() < MAX_IDLE_CONNS {
            guard.push(PooledHttp1 {
                sender,
                idle_since: Instant::now(),
            });
        }
    }

    async fn forward(
        &self,
        method: &Method,
        uri: &Uri,
        req_headers: &HeaderMap,
        req_body: Bytes,
        budget: &DecoyBudget,
    ) -> Result<DecoyResponse> {
        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let target_pq = if self.path_prefix.is_empty() {
            pq.to_owned()
        } else if pq.starts_with('/') {
            format!("{}{pq}", self.path_prefix)
        } else {
            format!("{}/{pq}", self.path_prefix)
        };

        let mut builder = Request::builder().method(method.clone()).uri(target_pq);
        let headers_out = builder
            .headers_mut()
            .context("invalid reverse-proxy request")?;
        for (name, val) in req_headers {
            let k = name.as_str();
            // Apply `hide_ip` + `hide_via` + proxy-header scrubbing so the decoy backend
            // never sees proxy headers or forwarded client IP markers.
            if matches!(
                k,
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "te"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "via"
                    | "forwarded"
                    | "x-forwarded-for"
                    | "x-real-ip"
                    | HEADER_PADDING
                    | HEADER_PADDING_TYPE_REQUEST
                    | HEADER_PADDING_TYPE_REPLY
            ) {
                continue;
            }
            if self.rewrite_host && *name == header::HOST {
                continue;
            }
            headers_out.append(name.clone(), val.clone());
        }
        if self.rewrite_host || !headers_out.contains_key(header::HOST) {
            if let Some(auth) = uri.authority().filter(|_| !self.rewrite_host)
                && let Ok(hv) = HeaderValue::from_str(auth.as_str())
            {
                headers_out.insert(header::HOST, hv);
            } else {
                headers_out.insert(header::HOST, self.authority_header.clone());
            }
        }

        let req = builder.body(Full::new(req_body))?;
        let mut sender = self.take_or_dial().await?;
        let resp = timeout(ORIGIN_TIMEOUT, sender.send_request(req)).await??;
        let status = resp.status();
        let mut resp_headers = HeaderMap::new();
        for (name, val) in resp.headers() {
            let k = name.as_str();
            if matches!(
                k,
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "via"
                    | "proxy-authenticate"
            ) {
                continue;
            }
            resp_headers.append(name.clone(), val.clone());
        }
        let mut held = Held::default();
        let mut incoming = resp.into_body();
        let body = timeout(ORIGIN_TIMEOUT, async {
            let mut body = BytesMut::new();
            while let Some(frame) = incoming.frame().await {
                let Ok(data) = frame?.into_data() else {
                    continue;
                };
                ensure!(
                    body.len() + data.len() <= MAX_ORIGIN_BODY_BYTES,
                    "decoy origin body too large"
                );
                budget.reserve(&mut held, data.len())?;
                body.extend_from_slice(&data);
            }
            Ok(body.freeze())
        })
        .await??;
        resp_headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string())?,
        );
        self.return_conn(sender).await;
        Ok(DecoyResponse {
            status,
            headers: resp_headers,
            body,
            _held: held,
        })
    }
}

async fn handshake_http1<I>(io: I) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = timeout(
        ORIGIN_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(io)),
    )
    .await??;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

fn build_origin_tls_connector(insecure: bool) -> Result<TlsConnector> {
    let provider = Arc::new(tcp_rustls::crypto::aws_lc_rs::default_provider());
    let cfg = if insecure {
        #[derive(Debug)]
        struct NoVerify(Arc<tcp_rustls::crypto::CryptoProvider>);
        impl tcp_rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &tcp_rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[tcp_rustls::pki_types::CertificateDer<'_>],
                _server_name: &tcp_rustls::pki_types::ServerName<'_>,
                _ocsp: &[u8],
                _now: tcp_rustls::pki_types::UnixTime,
            ) -> std::result::Result<
                tcp_rustls::client::danger::ServerCertVerified,
                tcp_rustls::Error,
            > {
                Ok(tcp_rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                msg: &[u8],
                cert: &tcp_rustls::pki_types::CertificateDer<'_>,
                dss: &tcp_rustls::DigitallySignedStruct,
            ) -> std::result::Result<
                tcp_rustls::client::danger::HandshakeSignatureValid,
                tcp_rustls::Error,
            > {
                tcp_rustls::crypto::verify_tls12_signature(
                    msg,
                    cert,
                    dss,
                    &self.0.signature_verification_algorithms,
                )
            }
            fn verify_tls13_signature(
                &self,
                msg: &[u8],
                cert: &tcp_rustls::pki_types::CertificateDer<'_>,
                dss: &tcp_rustls::DigitallySignedStruct,
            ) -> std::result::Result<
                tcp_rustls::client::danger::HandshakeSignatureValid,
                tcp_rustls::Error,
            > {
                tcp_rustls::crypto::verify_tls13_signature(
                    msg,
                    cert,
                    dss,
                    &self.0.signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<tcp_rustls::SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }
        tcp_rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = tcp_rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        tcp_rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(cfg)))
}
