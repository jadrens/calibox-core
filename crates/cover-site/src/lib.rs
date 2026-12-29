//! Reverse-proxy cover site (`http-target`) answering strangers with our own TLS / HTTP/3
//! certificate and forwarding requests to an ordinary HTTP/1.1 origin (`dest`).
//!
//! Shared across:
//! - REALITY (`transport.config.ext.http-target`), serving in-process accepted streams and probes;
//! - ADTP (`adtp-udp-quic` and `adtp-ftcp-tls`, `transport.config.http-target`) and `tsubasa`
//!   (`http-target`), binding a loopback random port (`127.0.0.1:<port>`) over TCP (TLS), UDP
//!   (HTTP/3), or both on the same port.

mod h3_server;
mod origin;
pub mod proxy_protocol;
mod target;

pub use target::{TargetAddr, TargetStream, connect_target};

use anyhow::{Context, Result, bail, ensure};
use calibox_transport::relay::PrefixedStream;
use http::HeaderValue;
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use origin::Origin;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream},
    net::TcpListener,
    sync::Semaphore,
    task::{AbortHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// Bounds slow TLS or QUIC handshakes from strangers, matching `dirtls::HANDSHAKE`.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds how long a stranger may take to send HTTP request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Matches the outer UDP relay flow ceiling (`quic/relay.rs` `MAX_FLOWS`) to bound memory.
pub(crate) const MAX_CONCURRENT_CONNECTIONS: usize = 512;
/// Allows normal browser asset parallelism per connection while bounding stream floods.
pub(crate) const MAX_CONCURRENT_STREAMS: u32 = 64;
/// Standard 16 KiB HTTP header block ceiling.
pub(crate) const MAX_HEADER_BYTES: u64 = 16 * 1024;
/// Holds a full TLS 1.3 server handshake flight without blocking in-process template probes.
const PROBE_DUPLEX_BUFFER: usize = 64 * 1024;
/// Retries ephemeral port pairing when a TCP loopback port is already occupied on UDP.
const MAX_SHARED_PORT_ATTEMPTS: usize = 32;
/// Pause after a failed `accept`, which happens while the process is out of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// TLS record content type for Handshake (`0x16`).
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
/// Default TCP/TLS ALPN protocols offered to strangers, matching nginx/Caddy defaults.
const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

fn deserialize_dest<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrPort {
        Text(String),
        Port(u16),
    }
    Ok(match Option::<StringOrPort>::deserialize(deserializer)? {
        Some(StringOrPort::Text(s)) => Some(s),
        Some(StringOrPort::Port(p)) => Some(p.to_string()),
        None => None,
    })
}

/// `http-target` configuration shared by REALITY, ADTP (`adtp-udp-quic`, `adtp-ftcp-tls`),
/// and `tsubasa` inbounds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct HttpTargetConfig {
    /// The HTTP site: `host:port`, a port on `127.0.0.1`, or a Unix socket path.
    #[serde(default, deserialize_with = "deserialize_dest")]
    pub dest: Option<String>,
    /// Overrides the `Host` header of every forwarded request when set.
    pub host: Option<String>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Inline PEM lines, instead of `cert-file`.
    pub cert: Option<Vec<String>>,
    /// Inline PEM lines, instead of `key-file`.
    pub key: Option<Vec<String>>,
    /// ALPN protocols offered over TCP/TLS (`h2` and `http/1.1` if omitted; ignored on HTTP/3).
    pub alpn: Option<Vec<String>>,
}

/// Which loopback sockets a [`CoverListener`] binds on `127.0.0.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenMode {
    /// Loopback TCP socket serving TLS (`h2`, `http/1.1`) and plaintext HTTP fallback.
    Tls,
    /// Loopback UDP socket serving HTTP/3 (`h3`).
    H3,
    /// Both TCP (TLS) and UDP (HTTP/3) bound to the same `127.0.0.1:<port>`.
    Both,
}

pub struct HttpTarget {
    tls_acceptor: TlsAcceptor,
    quic_server: quinn::ServerConfig,
    origin: Arc<Origin>,
}

/// Tracks every internal `EndpointDriver` and `ConnectionDriver` task spawned by `quinn`
/// so dropping [`CoverListener`] aborts them immediately and releases the UDP socket without
/// waiting for QUIC's 3xPTO draining timer.
#[derive(Debug, Default)]
struct TrackedQuicRuntime(Mutex<Vec<AbortHandle>>);

impl TrackedQuicRuntime {
    fn abort_all(&self) {
        for handle in self.0.lock().unwrap().drain(..) {
            handle.abort();
        }
    }
}

impl quinn::Runtime for TrackedQuicRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let handle = tokio::spawn(future).abort_handle();
        let mut handles = self.0.lock().unwrap();
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }

    fn wrap_udp_socket(
        &self,
        sock: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(sock)
    }

    fn now(&self) -> Instant {
        quinn::TokioRuntime.now()
    }
}

/// Running loopback cover-site listener(s). Dropping this value immediately closes the
/// listening socket(s) and aborts all active accept and connection tasks.
pub struct CoverListener {
    addr: SocketAddr,
    endpoint: Option<quinn::Endpoint>,
    quic_runtime: Option<Arc<TrackedQuicRuntime>>,
    tasks: Vec<AbortHandle>,
}

impl Drop for CoverListener {
    fn drop(&mut self) {
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(0u32.into(), b"");
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(runtime) = self.quic_runtime.take() {
            runtime.abort_all();
        }
    }
}

impl CoverListener {
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl HttpTargetConfig {
    /// Builds an [`HttpTarget`] using REALITY's `"transport.config.ext.http-target"` error label.
    pub fn build(self, xver: u8) -> Result<HttpTarget> {
        self.build_with_label(xver, "transport.config.ext.http-target")
    }

    /// Builds an [`HttpTarget`], tagging missing-`dest` and certificate errors with `label`.
    pub fn build_with_label(self, xver: u8, label: &str) -> Result<HttpTarget> {
        let dest = self
            .dest
            .as_deref()
            .with_context(|| format!("{label} requires dest"))?;
        let dest = TargetAddr::parse(dest)?;
        let host = self
            .host
            .map(|host| {
                let host = host.trim();
                ensure!(!host.is_empty(), "http-target host cannot be empty");
                HeaderValue::from_str(host).context("invalid http-target host")
            })
            .transpose()?;
        let alpn = self
            .alpn
            .unwrap_or_else(|| DEFAULT_ALPN.map(str::to_owned).to_vec());
        ensure!(!alpn.is_empty(), "TLS alpn cannot be empty");
        for protocol in &alpn {
            ensure!(
                matches!(protocol.as_str(), "h2" | "http/1.1"),
                "http-target alpn supports only h2 and http/1.1"
            );
        }

        let (tls_acceptor, quic_server) = load_tls_and_quic_configs(
            &self.cert_file,
            &self.cert,
            &self.key_file,
            &self.key,
            &alpn,
        )
        .with_context(|| format!("invalid {label} certificate"))?;

        Ok(HttpTarget {
            tls_acceptor,
            quic_server,
            origin: Arc::new(Origin { dest, xver, host }),
        })
    }
}

fn load_certs(
    file: &Option<PathBuf>,
    inline: &Option<Vec<String>>,
) -> Result<Vec<CertificateDer<'static>>> {
    match (file, inline) {
        (Some(path), None) => {
            let certs = CertificateDer::pem_file_iter(path)
                .context("failed to open server certificate file")?
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("invalid server certificate PEM")?;
            ensure!(!certs.is_empty(), "empty server certificate file");
            Ok(certs)
        }
        (None, Some(lines)) => {
            let pem = lines.join("\n");
            let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("invalid server inline certificate PEM")?;
            ensure!(!certs.is_empty(), "empty server inline certificate");
            Ok(certs)
        }
        _ => bail!("expected exactly one server certificate source"),
    }
}

fn load_key(
    file: &Option<PathBuf>,
    inline: &Option<Vec<String>>,
) -> Result<PrivateKeyDer<'static>> {
    match (file, inline) {
        (Some(path), None) => {
            PrivateKeyDer::from_pem_file(path).context("invalid server private key file")
        }
        (None, Some(lines)) => PrivateKeyDer::from_pem_slice(lines.join("\n").as_bytes())
            .context("invalid server inline private key"),
        _ => bail!("expected exactly one server private key source"),
    }
}

fn load_tls_and_quic_configs(
    cert_file: &Option<PathBuf>,
    cert_inline: &Option<Vec<String>>,
    key_file: &Option<PathBuf>,
    key_inline: &Option<Vec<String>>,
    alpn: &[String],
) -> Result<(TlsAcceptor, quinn::ServerConfig)> {
    let certs = load_certs(cert_file, cert_inline)?;
    let key = load_key(key_file, key_inline)?;
    let quic_key = key.clone_key();

    let tcp_provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut tcp_tls = tokio_rustls::rustls::ServerConfig::builder_with_provider(tcp_provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .context("invalid server certificate or private key")?;
    tcp_tls.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let tls_acceptor = TlsAcceptor::from(Arc::new(tcp_tls));

    let quic_server = h3_server::build_quic_server_config(certs, quic_key)?;
    Ok((tls_acceptor, quic_server))
}

impl HttpTarget {
    pub fn dest(&self) -> &TargetAddr {
        &self.origin.dest
    }

    /// Opens an in-process duplex connection to this server's TLS acceptor so REALITY can
    /// measure the cover certificate's handshake record framing.
    pub fn probe(&self) -> DuplexStream {
        let (probe, server) = tokio::io::duplex(PROBE_DUPLEX_BUFFER);
        let acceptor = self.tls_acceptor.clone();
        tokio::spawn(async move {
            // The probe disconnects after the first flight, so `accept` is expected to fail.
            let _ = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(server)).await;
        });
        probe
    }

    /// Serves a stranger stream whose leading bytes `initial` have already been read.
    /// A TLS ClientHello (`tls == true`) is terminated with our certificate; non-TLS input
    /// is handled as plain HTTP/1.1.
    pub async fn serve<S>(
        self: &Arc<Self>,
        client: S,
        initial: &[u8],
        tls: bool,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client = PrefixedStream::new(client, initial.to_vec().into_boxed_slice());
        if !tls {
            return self.serve_http(client, false, source, local).await;
        }
        let stream = timeout(HANDSHAKE_TIMEOUT, self.tls_acceptor.accept(client))
            .await
            .context("http-target TLS handshake timed out")??;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        self.serve_http(stream, h2, source, local).await
    }

    async fn serve_http<S>(
        self: &Arc<Self>,
        io: S,
        h2: bool,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let origin = self.origin.clone();
        let service = service_fn(move |request| {
            let origin = origin.clone();
            async move { Ok::<_, Infallible>(origin.forward_hyper(request, source, local).await) }
        });
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .max_buf_size(MAX_HEADER_BYTES as usize)
            .header_read_timeout(HEADER_READ_TIMEOUT);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(Some(MAX_CONCURRENT_STREAMS))
            .max_header_list_size(MAX_HEADER_BYTES as u32);
        let builder = if h2 {
            builder.http2_only()
        } else {
            builder.http1_only()
        };
        builder
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|error| anyhow::anyhow!("http-target: {error}"))
    }

    /// Binds loopback socket(s) on `127.0.0.1` for `mode` and spawns background accept task(s).
    pub fn listen(self: &Arc<Self>, mode: ListenMode) -> Result<CoverListener> {
        match mode {
            ListenMode::Tls => {
                let std_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .context("failed to bind cover-site TCP listener on 127.0.0.1")?;
                std_tcp
                    .set_nonblocking(true)
                    .context("failed to configure nonblocking cover-site TCP listener")?;
                let addr = std_tcp.local_addr()?;
                let listener = TcpListener::from_std(std_tcp)?;
                let task = self.spawn_tcp_listener(listener);
                Ok(CoverListener {
                    addr,
                    endpoint: None,
                    quic_runtime: None,
                    tasks: vec![task],
                })
            }
            ListenMode::H3 => {
                let std_udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                    .context("failed to bind cover-site UDP listener on 127.0.0.1")?;
                std_udp
                    .set_nonblocking(true)
                    .context("failed to configure nonblocking cover-site UDP listener")?;
                let (endpoint, runtime) = self.new_quic_endpoint(std_udp)?;
                let addr = endpoint.local_addr()?;
                let task = self.spawn_h3_listener(endpoint.clone());
                Ok(CoverListener {
                    addr,
                    endpoint: Some(endpoint),
                    quic_runtime: Some(runtime),
                    tasks: vec![task],
                })
            }
            ListenMode::Both => {
                let (std_tcp, std_udp, addr) = bind_shared_loopback_port()?;
                let listener = TcpListener::from_std(std_tcp)?;
                let (endpoint, runtime) = self.new_quic_endpoint(std_udp)?;
                let tcp_task = self.spawn_tcp_listener(listener);
                let h3_task = self.spawn_h3_listener(endpoint.clone());
                Ok(CoverListener {
                    addr,
                    endpoint: Some(endpoint),
                    quic_runtime: Some(runtime),
                    tasks: vec![tcp_task, h3_task],
                })
            }
        }
    }

    fn new_quic_endpoint(
        &self,
        std_udp: std::net::UdpSocket,
    ) -> Result<(quinn::Endpoint, Arc<TrackedQuicRuntime>)> {
        let endpoint_cfg = h3_server::build_endpoint_config()?;
        let runtime = Arc::new(TrackedQuicRuntime::default());
        let endpoint = quinn::Endpoint::new(
            endpoint_cfg,
            Some(self.quic_server.clone()),
            std_udp,
            runtime.clone(),
        )
        .context("failed to initialize cover-site QUIC endpoint")?;
        Ok((endpoint, runtime))
    }

    fn spawn_tcp_listener(self: &Arc<Self>, listener: TcpListener) -> AbortHandle {
        let this = self.clone();
        tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        let (mut stream, source) = match accepted {
                            Ok(accepted) => accepted,
                            Err(error) => {
                                tracing::debug!(%error, "cover-site accept failed");
                                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                                continue;
                            }
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            continue;
                        };
                        calibox_transport::net::apply_tcp_stream_options(&stream);
                        let local = stream
                            .local_addr()
                            .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                        let target = this.clone();
                        connections.spawn(async move {
                            let _permit = permit;
                            let mut first = [0u8; 1];
                            let n = match timeout(HANDSHAKE_TIMEOUT, stream.read(&mut first)).await {
                                Ok(Ok(n)) => n,
                                Ok(Err(_)) | Err(_) => return,
                            };
                            if n == 0 {
                                return;
                            }
                            let is_tls = first[0] == TLS_CONTENT_HANDSHAKE;
                            if let Err(error) = target.serve(stream, &first[..n], is_tls, source, local).await {
                                tracing::debug!(%error, "cover-site TCP connection ended");
                            }
                        });
                    }
                }
            }
        })
        .abort_handle()
    }

    fn spawn_h3_listener(self: &Arc<Self>, endpoint: quinn::Endpoint) -> AbortHandle {
        let origin = self.origin.clone();
        tokio::spawn(async move {
            h3_server::serve_endpoint(endpoint, origin).await;
        })
        .abort_handle()
    }
}

fn bind_shared_loopback_port() -> Result<(std::net::TcpListener, std::net::UdpSocket, SocketAddr)> {
    // Hold busy TCP listeners until the loop finishes so the kernel picks fresh ephemeral ports.
    let mut held_tcp = Vec::new();
    let mut last_udp_err = None;
    for _ in 0..MAX_SHARED_PORT_ATTEMPTS {
        let std_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("failed to bind cover-site TCP listener on 127.0.0.1")?;
        let addr = std_tcp.local_addr()?;
        match std::net::UdpSocket::bind(addr) {
            Ok(std_udp) => {
                std_tcp
                    .set_nonblocking(true)
                    .context("failed to configure nonblocking cover-site TCP listener")?;
                std_udp
                    .set_nonblocking(true)
                    .context("failed to configure nonblocking cover-site UDP listener")?;
                return Ok((std_tcp, std_udp, addr));
            }
            Err(err) => {
                last_udp_err = Some(err);
                held_tcp.push(std_tcp);
            }
        }
    }
    match last_udp_err {
        Some(err) => {
            Err(err).context("failed to bind cover-site TCP and UDP on a shared loopback port")
        }
        None => bail!("failed to bind cover-site TCP and UDP on a shared loopback port"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Buf, Bytes};
    use http::{Method, Request, Response, StatusCode};
    use http_body_util::{BodyExt, Empty, Full};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct CertFixture {
        der: CertificateDer<'static>,
        _dir: tempfile::TempDir,
        cert_file: PathBuf,
        key_file: PathBuf,
    }

    fn make_cert() -> CertFixture {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["cover.example".to_owned()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert_file = dir.path().join("cover.crt");
        let key_file = dir.path().join("cover.key");
        std::fs::write(&cert_file, cert.pem()).unwrap();
        std::fs::write(&key_file, key_pair.serialize_pem()).unwrap();
        CertFixture {
            der: cert.der().clone(),
            _dir: dir,
            cert_file,
            key_file,
        }
    }

    /// Starts an HTTP/1.1 origin echoing method, URI, Host, request body length, and optional large payload.
    async fn start_origin(reply_size: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let service =
                        service_fn(move |req: Request<hyper::body::Incoming>| async move {
                            let method = req.method().to_string();
                            let uri = req.uri().to_string();
                            let host = req
                                .headers()
                                .get(http::header::HOST)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let has_hop = req.headers().contains_key("x-custom-hop")
                                || req.headers().contains_key(http::header::CONNECTION);
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let prefix =
                                format!("{method} {uri}|{host}|len={}|hop={has_hop}|", body.len());
                            let mut out = prefix.into_bytes();
                            if reply_size > 0 {
                                out.extend((0..reply_size).map(|i| (i % 251) as u8));
                            } else {
                                out.extend_from_slice(&body);
                            }
                            let mut resp = Response::new(Full::new(Bytes::from(out)));
                            resp.headers_mut().insert(
                                http::header::CONNECTION,
                                HeaderValue::from_static("keep-alive, x-origin-hop"),
                            );
                            resp.headers_mut()
                                .insert("x-origin-hop", HeaderValue::from_static("secret"));
                            Ok::<_, Infallible>(resp)
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, hits)
    }

    fn h3_client_endpoint(cert: &CertificateDer<'static>) -> quinn::Endpoint {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        endpoint
    }

    #[tokio::test]
    async fn h3_streams_large_post_and_response_strips_hops_and_rejects_connect() {
        let reply_bytes = 512 * 1024;
        let (origin_addr, hits) = start_origin(reply_bytes).await;
        let cert = make_cert();
        let target = Arc::new(
            HttpTargetConfig {
                dest: Some(origin_addr.to_string()),
                host: Some("origin.internal".into()),
                cert_file: Some(cert.cert_file.clone()),
                key_file: Some(cert.key_file.clone()),
                ..Default::default()
            }
            .build_with_label(0, "http-target")
            .unwrap(),
        );
        let cover = target.listen(ListenMode::H3).unwrap();
        let cover_addr = cover.local_addr();

        // Intercept UDP datagrams to verify every server datagram stays <= 1250 B on loopback.
        let proxy_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_sock.local_addr().unwrap();
        let max_server_dgram = Arc::new(AtomicUsize::new(0));
        let max_clone = max_server_dgram.clone();
        let udp_proxy = tokio::spawn(async move {
            let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            upstream.connect(cover_addr).await.unwrap();
            let mut client_peer = None;
            let (mut a, mut b) = (vec![0u8; 65535], vec![0u8; 65535]);
            loop {
                tokio::select! {
                    Ok((n, src)) = proxy_sock.recv_from(&mut a) => {
                        client_peer = Some(src);
                        let _ = upstream.send(&a[..n]).await;
                    }
                    Ok(n) = upstream.recv(&mut b) => {
                        max_clone.fetch_max(n, Ordering::Relaxed);
                        if let Some(peer) = client_peer {
                            let _ = proxy_sock.send_to(&b[..n], peer).await;
                        }
                    }
                }
            }
        });

        let endpoint = h3_client_endpoint(&cert.der);
        let quic_conn = endpoint
            .connect(proxy_addr, "cover.example")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        // 1. Streaming large POST + large GET response + hop-by-hop header stripping.
        let post_payload: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31) & 0xff) as u8).collect();
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://cover.example/upload?k=v")
            .header(http::header::CONNECTION, "x-custom-hop")
            .header("x-custom-hop", "drop-me")
            .body(())
            .unwrap();
        let mut req_stream = sender.send_request(req).await.unwrap();
        for chunk in post_payload.chunks(32 * 1024) {
            req_stream
                .send_data(Bytes::copy_from_slice(chunk))
                .await
                .unwrap();
        }
        req_stream.finish().await.unwrap();

        let resp = req_stream.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("x-origin-hop"));
        assert!(!resp.headers().contains_key(http::header::CONNECTION));
        let mut got = Vec::new();
        while let Some(mut chunk) = req_stream.recv_data().await.unwrap() {
            got.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let expected_prefix = format!(
            "POST /upload?k=v|origin.internal|len={}|hop=false|",
            post_payload.len()
        );
        assert!(got.starts_with(expected_prefix.as_bytes()));
        assert_eq!(got.len(), expected_prefix.len() + reply_bytes);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Verify server never sent a datagram larger than QUIC_DATAGRAM_MTU (1250 B).
        let observed_max = max_server_dgram.load(Ordering::Relaxed);
        assert!(
            (1200..=1250).contains(&observed_max),
            "unexpected max server UDP datagram size {observed_max}"
        );

        // 2. Plain CONNECT and extended CONNECT must be rejected without dialing `dest`.
        let connect_req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://cover.example")
            .body(())
            .unwrap();
        let mut connect_stream = sender.send_request(connect_req).await.unwrap();
        let _ = connect_stream.finish().await;
        if let Ok(connect_resp) = connect_stream.recv_response().await {
            assert_eq!(connect_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
        let mut ext_connect_req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://cover.example/ws")
            .body(())
            .unwrap();
        ext_connect_req
            .extensions_mut()
            .insert(h3::ext::Protocol::CONNECT_UDP);
        if let Ok(mut ext_stream) = sender.send_request(ext_connect_req).await {
            let _ = ext_stream.finish().await;
            if let Ok(ext_resp) = ext_stream.recv_response().await {
                assert_eq!(ext_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        udp_proxy.abort();
        drop(endpoint);
        drop(cover);

        // 3. Port is released immediately once `CoverListener` is dropped.
        tokio::task::yield_now().await;
        let rebound = std::net::UdpSocket::bind(cover_addr);
        assert!(rebound.is_ok(), "UDP port {cover_addr} was not released");
    }

    #[tokio::test]
    async fn shared_port_listener_serves_both_tls_h2_and_h3_and_releases_both_ports() {
        let (origin_addr, _) = start_origin(0).await;
        let cert = make_cert();
        let target = Arc::new(
            HttpTargetConfig {
                dest: Some(origin_addr.to_string()),
                cert_file: Some(cert.cert_file.clone()),
                key_file: Some(cert.key_file.clone()),
                ..Default::default()
            }
            .build_with_label(0, "http-target")
            .unwrap(),
        );
        let cover = target.listen(ListenMode::Both).unwrap();
        let addr = cover.local_addr();

        // 1. HTTP/3 over UDP on `addr` (including with a different SNI; server presents its cert).
        let endpoint = h3_client_endpoint(&cert.der);
        let quic_conn = endpoint
            .connect(addr, "cover.example")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let mut s = sender
            .send_request(
                Request::get("https://cover.example/from-h3")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        s.finish().await.unwrap();
        let resp = s.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. TLS + HTTP/2 over TCP on the exact same `addr`.
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert.der.clone()).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect("cover.example".try_into().unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut h2_sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(h2_conn);
        let h2_resp = h2_sender
            .send_request(
                Request::get("https://cover.example/from-h2")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(h2_resp.status(), StatusCode::OK);
        let h2_body = h2_resp.into_body().collect().await.unwrap().to_bytes();
        assert!(h2_body.starts_with(b"GET /from-h2|cover.example|"));

        // 3. Plaintext HTTP over TCP on `addr` also forwards cleanly, and CONNECT gets 405.
        let mut plain = tokio::net::TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        plain.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 405"), "{reply}");

        drop(endpoint);
        drop(cover);
        tokio::task::yield_now().await;
        assert!(std::net::TcpListener::bind(addr).is_ok());
        assert!(std::net::UdpSocket::bind(addr).is_ok());
    }
}
