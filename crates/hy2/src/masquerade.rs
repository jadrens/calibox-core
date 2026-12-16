//! What an unauthenticated HTTP/3 request gets: a fixed reply, a static file
//! directory, or the reply of an HTTP/1.1 origin reached through a reverse proxy.
use std::{
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
    uri::Authority,
};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex, mpsc},
    time::timeout,
};
use tokio_rustls::rustls as origin_tls;

use crate::{TIMEOUT, options::Masquerade};

/// Longest wait for the next piece of a request or response body.
const IDLE: Duration = Duration::from_secs(30);
/// Maximum idle HTTP/1.1 origin connections kept per masquerade origin.
const MAX_POOL_IDLE: usize = 16;
/// How long an idle HTTP/1.1 origin connection remains eligible for reuse.
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
/// Chunk size for streaming static files.
const FILE_CHUNK: usize = 64 * 1024;

pub type Stream = h3::server::RequestStream<crate::dispatch::ServerBidi<Bytes>, Bytes>;
type Sender = h3::server::RequestStream<crate::dispatch::ServerSend<Bytes>, Bytes>;
type Receiver = h3::server::RequestStream<crate::dispatch::ServerRecv, Bytes>;

pub enum Site {
    Fixed(Masquerade),
    File(Arc<StaticDir>),
    Proxy(Arc<Origin>),
}

pub struct StaticDir {
    root: PathBuf,
}

struct PooledConn {
    sender: hyper::client::conn::http1::SendRequest<Outgoing>,
    idle_since: Instant,
}

pub struct Origin {
    target: Target,
    /// `Host` sent to the origin when `rewrite-host` is set.
    host: HeaderValue,
    /// Path prefix of the configured URL, without a trailing slash.
    prefix: String,
    rewrite_host: bool,
    x_forwarded: bool,
    pool: Mutex<Vec<PooledConn>>,
}

enum Target {
    Tcp(String, u16),
    Tls(String, u16, tokio_rustls::TlsConnector),
    #[cfg(unix)]
    Unix(PathBuf),
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}

impl Masquerade {
    pub fn site(&self) -> Result<Site> {
        match self {
            Self::File { dir } => {
                let root = std::fs::canonicalize(dir).with_context(|| {
                    format!("invalid HY2 masquerade directory {}", dir.display())
                })?;
                ensure!(root.is_dir(), "HY2 masquerade path is not a directory");
                Ok(Site::File(Arc::new(StaticDir { root })))
            }
            Self::Proxy {
                url,
                rewrite_host,
                x_forwarded,
                insecure,
            } => {
                let unix = url
                    .strip_prefix("unix:")
                    .map(|path| path.strip_prefix("//").unwrap_or(path))
                    .or_else(|| url.starts_with('/').then_some(url.as_str()));
                let (target, host, prefix) = if let Some(path) = unix {
                    ensure!(
                        cfg!(unix) && path.starts_with('/'),
                        "invalid HY2 masquerade socket path"
                    );
                    ensure!(!insecure, "insecure applies to an https masquerade URL");
                    #[cfg(unix)]
                    let target = Target::Unix(path.into());
                    #[cfg(not(unix))]
                    let target = Target::Tcp(String::new(), 0);
                    (target, HeaderValue::from_static("localhost"), String::new())
                } else {
                    let uri: Uri = url.parse().context("invalid HY2 masquerade URL")?;
                    let authority = uri.authority().context("HY2 masquerade URL has no host")?;
                    ensure!(
                        uri.query().is_none() && !authority.as_str().contains('@'),
                        "HY2 masquerade URL takes neither query nor credentials"
                    );
                    let host = authority.host().trim_matches(['[', ']']).to_owned();
                    let target = match uri.scheme_str() {
                        Some("http") => {
                            ensure!(!insecure, "insecure applies to an https masquerade URL");
                            Target::Tcp(host, authority.port_u16().unwrap_or(80))
                        }
                        Some("https") => {
                            let port = authority.port_u16().unwrap_or(443);
                            Target::Tls(host, port, connector(*insecure)?)
                        }
                        _ => anyhow::bail!("HY2 masquerade URL must be http, https or unix"),
                    };
                    let prefix = uri.path().trim_end_matches('/').to_owned();
                    (target, HeaderValue::from_str(authority.as_str())?, prefix)
                };
                Ok(Site::Proxy(Arc::new(Origin {
                    target,
                    host,
                    prefix,
                    rewrite_host: *rewrite_host,
                    x_forwarded: *x_forwarded,
                    pool: Mutex::new(Vec::new()),
                })))
            }
            Self::NotFound | Self::Text { .. } => {
                self.response()?;
                Ok(Site::Fixed(self.clone()))
            }
        }
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let byte = ((hi << 4) | lo) as u8;
            if byte == 0 {
                return None;
            }
            out.push(byte);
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

fn content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("pdf") => "application/pdf",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        _ => "application/octet-stream",
    }
}

impl StaticDir {
    fn resolve(&self, raw_path: &str) -> std::result::Result<(PathBuf, u64), StatusCode> {
        let decoded = percent_decode(raw_path).ok_or(StatusCode::FORBIDDEN)?;
        if decoded.contains('\\') {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut relative = PathBuf::new();
        for segment in decoded.split('/') {
            match segment {
                "" | "." => {}
                ".." => return Err(StatusCode::FORBIDDEN),
                part => relative.push(part),
            }
        }
        let mut candidate = self.root.join(&relative);
        if candidate.is_dir() {
            candidate.push("index.html");
        }
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(StatusCode::NOT_FOUND);
            }
            Err(_) => return Err(StatusCode::FORBIDDEN),
        };
        if !canonical.starts_with(&self.root) {
            return Err(StatusCode::FORBIDDEN);
        }
        let meta = std::fs::metadata(&canonical).map_err(|_| StatusCode::NOT_FOUND)?;
        if !meta.is_file() {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok((canonical, meta.len()))
    }
}

/// Answers one unauthenticated request from the configured static file directory.
pub async fn serve_file(dir: Arc<StaticDir>, request: Request<()>, mut stream: Stream) {
    let method = request.method().clone();
    if method != Method::GET && method != Method::HEAD {
        if let Ok(reply) = Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET, HEAD")
            .body(())
        {
            let _ = stream.send_response(reply).await;
            let _ = stream.finish().await;
        }
        return;
    }
    let path = request.uri().path().to_owned();
    let resolved = tokio::task::spawn_blocking(move || dir.resolve(&path)).await;
    let (file_path, len) = match resolved {
        Ok(Ok(found)) => found,
        Ok(Err(status)) => {
            if let Ok(reply) = Response::builder().status(status).body(()) {
                let _ = stream.send_response(reply).await;
                let _ = stream.finish().await;
            }
            return;
        }
        Err(_) => {
            if let Ok(reply) = Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(())
            {
                let _ = stream.send_response(reply).await;
                let _ = stream.finish().await;
            }
            return;
        }
    };
    let mime = content_type(&file_path);
    let reply = match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, len)
        .body(())
    {
        Ok(reply) => reply,
        Err(_) => return,
    };
    if stream.send_response(reply).await.is_err() {
        return;
    }
    if method == Method::HEAD {
        let _ = stream.finish().await;
        return;
    }
    let (tx, mut rx) = mpsc::channel::<io::Result<Bytes>>(4);
    tokio::task::spawn_blocking(move || {
        let mut file = match std::fs::File::open(&file_path) {
            Ok(file) => file,
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };
        let mut buf = vec![0u8; FILE_CHUNK];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });
    while let Some(chunk) = rx.recv().await {
        match chunk {
            Ok(data) => {
                if stream.send_data(data).await.is_err() {
                    return;
                }
            }
            Err(_) => {
                stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }
    let _ = stream.finish().await;
}

fn connector(insecure: bool) -> Result<tokio_rustls::TlsConnector> {
    let provider = Arc::new(origin_tls::crypto::aws_lc_rs::default_provider());
    let builder = origin_tls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut tls = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyOrigin(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = origin_tls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(tls)))
}

/// `insecure`: the origin's certificate chain and name are not checked.
#[derive(Debug)]
struct AnyOrigin(Arc<origin_tls::crypto::CryptoProvider>);

impl origin_tls::client::danger::ServerCertVerifier for AnyOrigin {
    fn verify_server_cert(
        &self,
        _end_entity: &origin_tls::pki_types::CertificateDer<'_>,
        _intermediates: &[origin_tls::pki_types::CertificateDer<'_>],
        _server_name: &origin_tls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: origin_tls::pki_types::UnixTime,
    ) -> Result<origin_tls::client::danger::ServerCertVerified, origin_tls::Error> {
        Ok(origin_tls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &origin_tls::pki_types::CertificateDer<'_>,
        dss: &origin_tls::DigitallySignedStruct,
    ) -> Result<origin_tls::client::danger::HandshakeSignatureValid, origin_tls::Error> {
        origin_tls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &origin_tls::pki_types::CertificateDer<'_>,
        dss: &origin_tls::DigitallySignedStruct,
    ) -> Result<origin_tls::client::danger::HandshakeSignatureValid, origin_tls::Error> {
        origin_tls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<origin_tls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Request body relayed from the HTTP/3 stream to the origin.
struct Upload {
    first: Option<Bytes>,
    rest: mpsc::Receiver<io::Result<Bytes>>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(chunk) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        self.rest
            .poll_recv(cx)
            .map(|chunk| chunk.map(|chunk| chunk.map(Frame::data)))
    }
}

type Outgoing = http_body_util::Either<http_body_util::Empty<Bytes>, Upload>;

/// Headers that describe one connection and are never forwarded.
fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn connection_close(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn is_websocket_upgrade(request: &Request<()>) -> bool {
    request
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

impl Origin {
    async fn connect(&self) -> Result<Box<dyn Io>> {
        Ok(match &self.target {
            Target::Tcp(host, port) => Box::new(TcpStream::connect((host.as_str(), *port)).await?),
            Target::Tls(host, port, connector) => {
                let name = origin_tls::pki_types::ServerName::try_from(host.clone())?;
                let tcp = TcpStream::connect((host.as_str(), *port)).await?;
                Box::new(connector.connect(name, tcp).await?)
            }
            #[cfg(unix)]
            Target::Unix(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
        })
    }

    async fn connect_http1(&self) -> Result<hyper::client::conn::http1::SendRequest<Outgoing>> {
        let io = timeout(TIMEOUT, self.connect())
            .await
            .context("masquerade origin connect timeout")??;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        sender.ready().await?;
        Ok(sender)
    }

    async fn acquire(&self) -> Result<(hyper::client::conn::http1::SendRequest<Outgoing>, bool)> {
        loop {
            let candidate = {
                let mut pool = self.pool.lock().await;
                pool.retain(|entry| {
                    entry.idle_since.elapsed() <= POOL_IDLE_TTL && !entry.sender.is_closed()
                });
                pool.pop()
            };
            let Some(mut entry) = candidate else {
                return Ok((self.connect_http1().await?, false));
            };
            if entry.sender.ready().await.is_ok() {
                return Ok((entry.sender, true));
            }
        }
    }

    async fn release(&self, sender: hyper::client::conn::http1::SendRequest<Outgoing>) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self.pool.lock().await;
        pool.retain(|entry| {
            entry.idle_since.elapsed() <= POOL_IDLE_TTL && !entry.sender.is_closed()
        });
        if pool.len() < MAX_POOL_IDLE {
            pool.push(PooledConn {
                sender,
                idle_since: Instant::now(),
            });
        }
    }

    /// The origin's view of `request`, as Go's `ReverseProxy` rewrites it:
    /// the client's forwarding headers are dropped, never trusted.
    fn rewrite(
        &self,
        request: &Request<()>,
        peer: IpAddr,
        body: Outgoing,
        websocket: bool,
    ) -> Result<Request<Outgoing>> {
        let uri = request.uri();
        let mut target = format!("{}{}", self.prefix, uri.path());
        if let Some(query) = uri.query() {
            target.push('?');
            target.push_str(query);
        }
        let asked: Option<Authority> = uri.authority().cloned();
        let asked = asked
            .map(|a| HeaderValue::from_str(a.as_str()))
            .transpose()?
            .or_else(|| request.headers().get(header::HOST).cloned());
        let mut out = Request::builder().method(request.method()).uri(target);
        let headers = out.headers_mut().context("invalid masquerade request")?;
        for (name, value) in request.headers() {
            let forwarding = name == header::FORWARDED || name.as_str().starts_with("x-forwarded-");
            if !hop_by_hop(name) && !forwarding && name != header::HOST {
                headers.append(name, value.clone());
            }
        }
        let host = match (&asked, self.rewrite_host) {
            (Some(asked), false) => asked.clone(),
            _ => self.host.clone(),
        };
        headers.insert(header::HOST, host);
        if websocket {
            headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        }
        if self.x_forwarded {
            headers.insert("x-forwarded-for", HeaderValue::from_str(&peer.to_string())?);
            headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            if let Some(asked) = asked {
                headers.insert("x-forwarded-host", asked);
            }
        }
        Ok(out.body(body)?)
    }
}

fn response_head(
    status: StatusCode,
    headers: &HeaderMap,
    allow_upgrade: bool,
) -> Result<Response<()>> {
    if allow_upgrade && status == StatusCode::SWITCHING_PROTOCOLS {
        let mut response = Response::builder().status(status);
        let out = response.headers_mut().context("invalid origin response")?;
        for (name, value) in headers {
            if !hop_by_hop(name) || name == header::UPGRADE {
                out.append(name, value.clone());
            }
        }
        return Ok(response.body(())?);
    }
    ensure!(!status.is_informational(), "origin switched protocols");
    let mut response = Response::builder().status(status);
    let out = response.headers_mut().context("invalid origin response")?;
    for (name, value) in headers {
        if !hop_by_hop(name) {
            out.append(name, value.clone());
        }
    }
    Ok(response.body(())?)
}

async fn chunk(rx: &mut Receiver) -> Result<Option<Bytes>> {
    let data = timeout(IDLE, rx.recv_data()).await??;
    Ok(data.map(|mut data| data.copy_to_bytes(data.remaining())))
}

async fn forward_websocket(
    origin: &Origin,
    request: &Request<()>,
    peer: IpAddr,
    tx: &mut Sender,
    rx: &mut Receiver,
    started: &AtomicBool,
) -> Result<()> {
    let outgoing = origin.rewrite(
        request,
        peer,
        Outgoing::Left(http_body_util::Empty::new()),
        true,
    )?;
    let io = timeout(TIMEOUT, origin.connect())
        .await
        .context("masquerade origin connect timeout")??;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    sender.ready().await?;
    let response = timeout(IDLE, sender.send_request(outgoing)).await??;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (head, mut body) = response.into_parts();
        let head = response_head(head.status, &head.headers, false)?;
        started.store(true, Ordering::Relaxed);
        tx.send_response(head).await?;
        while let Some(frame) = timeout(IDLE, body.frame()).await? {
            if let Ok(data) = frame?.into_data() {
                tx.send_data(data).await?;
            }
        }
        tx.finish().await?;
        return Ok(());
    }
    let head = response_head(response.status(), response.headers(), true)?;
    started.store(true, Ordering::Relaxed);
    tx.send_response(head).await?;
    let upgraded = timeout(TIMEOUT, hyper::upgrade::on(response)).await??;
    let (mut up_read, mut up_write) = tokio::io::split(TokioIo::new(upgraded));

    let client_to_origin = async {
        while let Some(data) = chunk(rx).await? {
            up_write.write_all(&data).await?;
            up_write.flush().await?;
        }
        let _ = up_write.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let origin_to_client = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = timeout(IDLE, up_read.read(&mut buf)).await??;
            if n == 0 {
                break;
            }
            tx.send_data(Bytes::copy_from_slice(&buf[..n])).await?;
        }
        tx.finish().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(client_to_origin, origin_to_client)?;
    Ok(())
}

async fn forward(
    origin: &Origin,
    request: &Request<()>,
    peer: IpAddr,
    tx: &mut Sender,
    rx: &mut Receiver,
    started: &AtomicBool,
) -> Result<()> {
    if is_websocket_upgrade(request) {
        return forward_websocket(origin, request, peer, tx, rx, started).await;
    }
    // A request without a body ends here, so the origin gets none either.
    let first = chunk(rx).await?;
    let (feed, rest) = mpsc::channel(4);
    let body = match first {
        Some(first) => Outgoing::Right(Upload {
            first: Some(first),
            rest,
        }),
        None => Outgoing::Left(http_body_util::Empty::new()),
    };
    let has_body = matches!(body, Outgoing::Right(_));
    let outgoing = origin.rewrite(request, peer, body, false)?;
    let (mut sender, reused) = origin.acquire().await?;

    let upload = async {
        if has_body {
            loop {
                match chunk(rx).await {
                    Ok(Some(data)) => {
                        if feed.send(Ok(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let _ = feed.send(Err(io::Error::other(error.to_string()))).await;
                        break;
                    }
                }
            }
        }
        drop(feed);
        std::future::pending::<()>().await
    };
    let exchange = async {
        let response = match timeout(IDLE, sender.send_request(outgoing)).await? {
            Ok(response) => response,
            Err(_) if reused && !has_body => {
                // Pooled HTTP/1.1 connection closed by origin before our request; retry once.
                sender = origin.connect_http1().await?;
                let retry = origin.rewrite(
                    request,
                    peer,
                    Outgoing::Left(http_body_util::Empty::new()),
                    false,
                )?;
                timeout(IDLE, sender.send_request(retry)).await??
            }
            Err(error) => return Err(error.into()),
        };
        let (head, mut body) = response.into_parts();
        let should_close = connection_close(&head.headers);
        let head = response_head(head.status, &head.headers, false)?;
        started.store(true, Ordering::Relaxed);
        tx.send_response(head).await?;
        while let Some(frame) = timeout(IDLE, body.frame()).await? {
            match frame?.into_data() {
                Ok(data) => tx.send_data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        tx.send_trailers(trailers).await?;
                        let _ = tx.finish().await;
                        if !should_close {
                            origin.release(sender).await;
                        }
                        return Ok(());
                    }
                }
            }
        }
        tx.finish().await?;
        if !should_close {
            origin.release(sender).await;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(upload, exchange);
    tokio::select! {
        result = &mut exchange => result,
        _ = &mut upload => unreachable!("upload never completes"),
    }
}

/// Answers one unauthenticated request from the origin, or with 502.
pub async fn proxy(origin: Arc<Origin>, request: Request<()>, stream: Stream, peer: IpAddr) {
    let (mut tx, mut rx) = stream.split();
    let started = AtomicBool::new(false);
    let Err(error) = forward(&origin, &request, peer, &mut tx, &mut rx, &started).await else {
        return;
    };
    tracing::debug!(%error, "HY2 masquerade proxy failed");
    if started.load(Ordering::Relaxed) {
        tx.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        return;
    }
    let reply = Response::builder().status(StatusCode::BAD_GATEWAY).body(());
    if let Ok(reply) = reply {
        let _ = tx.send_response(reply).await;
        let _ = tx.finish().await;
    }
}
