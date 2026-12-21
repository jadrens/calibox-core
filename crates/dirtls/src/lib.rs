//! VLESS with dirtls splice and automatic REALITY/Vision fallback.
#![forbid(unsafe_code)]
mod config;
#[cfg(test)]
mod direct_tests;
mod encryption;
#[cfg(test)]
mod encryption_tests;
mod fallback;
#[cfg(test)]
mod fallback_tests;
mod guard;
mod hello;
mod mlkem_seed;
mod proxy_protocol;
mod splice;
#[cfg(test)]
mod standard_tests;
mod tls;
mod tokens;
mod transport;
#[cfg(test)]
mod upgrade_tests;
mod vision;
mod vless;
mod ws;
mod xhttp;
mod xudp;

use anyhow::{Result, ensure};
use calibox_reality::{
    RealityClientConfig, RealityClientConnection, RealityServerConfig, RealityServerConnection,
    fingerprint::Fingerprint,
};
use calibox_transport::{Flow, Handler, Stream};
use config::Id;
pub use config::{Inbound, Proxy};
use transport::Connection;
use vision::Seed;

use splice::Identity;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, copy_buf, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

struct RetryableApp<'a, S> {
    inner: &'a mut S,
    sent: Vec<u8>,
    delivered_down: bool,
    retryable: bool,
}

impl<'a, S> RetryableApp<'a, S> {
    fn new(inner: &'a mut S) -> Self {
        Self {
            inner,
            sent: Vec::new(),
            delivered_down: false,
            retryable: true,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RetryableApp<'_, S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf);
        let added = &buf.filled()[before..];
        if !added.is_empty() && this.retryable {
            if this.sent.len() + added.len() <= 65536 {
                this.sent.extend_from_slice(added);
            } else {
                this.retryable = false;
                this.sent.clear();
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RetryableApp<'_, S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut *this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            this.delivered_down = true;
            this.retryable = false;
            this.sent.clear();
        }
        poll
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct NoopMeter;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl calibox_transport::splice::Meter for NoopMeter {
    fn upload(&self, _bytes: usize) {}
    fn download(&self, _bytes: usize) {}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static NOOP_METER: NoopMeter = NoopMeter;
#[derive(Clone)]
pub struct Outbound {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
    bind: calibox_transport::net::BindOptions,
    server: String,
    port: u16,
    id: Id,
    udp: bool,
    tfo: bool,
    udp443: bool,
    encryption: Option<Arc<encryption::ClientInstance>>,
    tunnels: Arc<xudp::Pool>,
    mode: OutboundMode,
}

#[derive(Clone)]
enum OutboundMode {
    Reality(Box<RealityOutbound>),
    Standard(Box<StandardOutbound>),
}

#[derive(Clone)]
struct RealityOutbound {
    tcp_cc: Option<calibox_transport::net::TcpCongestion>,
    cc_scope: u64,
    public: PublicKey,
    identity: Option<Arc<Identity>>,
    reality: RealityClientConfig,
    seed: Seed,
    hybrid: bool,
    fingerprint: Fingerprint,
    guards: Arc<Guards>,
}

struct CachedVlessAdtpPool {
    addr: SocketAddr,
    resolved_at: Instant,
    pool: Arc<calibox_adtp::ClientPool>,
}

#[derive(Clone)]
pub(crate) enum VlessAdtpOutbound {
    Static {
        pool: Arc<calibox_adtp::ClientPool>,
        cfg: calibox_adtp::ClientConfig,
    },
    Dynamic {
        base_cfg: calibox_adtp::ClientConfig,
        cached: Arc<tokio::sync::Mutex<Option<CachedVlessAdtpPool>>>,
    },
}

const ADTP_DNS_TTL: Duration = Duration::from_secs(30);

fn build_vless_adtp_pool_for_addr(
    mut cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Arc<calibox_adtp::ClientPool>> {
    cfg.server_addr = server_addr;
    if !bind.is_empty() {
        let is_v4 = cfg.server_addr.is_ipv4();
        let local_addr = bind.local_udp_addr(is_v4)?;
        if cfg.bind_addr.is_none() {
            cfg.bind_addr = Some(local_addr);
        }
        if bind.interface.is_some() {
            ensure!(
                cfg.carrier == calibox_adtp::CarrierKind::Udp,
                "VLESS ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
            );
            let raw = calibox_transport::net::udp_socket_with_bind(is_v4, bind)?;
            calibox_transport::net::tune_udp_socket(&raw, 2 * 1024 * 1024);
            let socket = tokio::net::UdpSocket::from_std(raw)?;
            let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(socket));
            return Ok(Arc::new(calibox_adtp::ClientPool::with_carrier(
                cfg, carrier,
            )?));
        }
    }
    Ok(Arc::new(calibox_adtp::ClientPool::new(cfg)?))
}

#[derive(Clone)]
struct StandardOutbound {
    tls: Option<tls::TlsConnectorWrap>,
    ws: Option<ws::WsOptions>,
    adtp: Option<VlessAdtpOutbound>,
    xhttp: Option<Arc<xhttp::Client>>,
}

/// Raw connection opener for XHTTP; `download-settings` may name another server.
struct XhttpDial {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
    bind: calibox_transport::net::BindOptions,
    tfo: bool,
}

impl xhttp::Dial for XhttpDial {
    fn dial(&self, server: String, port: u16) -> xhttp::BoxFuture<Result<Stream>> {
        let (resolver, dialer, bind, tfo) = (
            self.resolver.clone(),
            self.dialer.clone(),
            self.bind.clone(),
            self.tfo,
        );
        Box::pin(async move {
            if let Some(dialer) = dialer {
                return dialer.tcp(&server, port).await;
            }
            let addresses =
                calibox_transport::net::resolve_host(&server, port, resolver.as_deref()).await?;
            let socket = calibox_transport::net::connect_addresses_with_bind(
                addresses.as_slice(),
                tfo,
                None,
                &bind,
            )
            .await?;
            socket.set_nodelay(true)?;
            Ok(Box::new(socket) as Stream)
        })
    }
}
const HANDSHAKE: Duration = Duration::from_secs(8);
const PROBE: Duration = Duration::from_secs(10);
pub(crate) const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(15);
const TARGET_CACHE_TTL: Duration = Duration::from_secs(300);
const TARGET_CACHE_ERROR_TTL: Duration = Duration::from_secs(30);
const TARGET_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const TARGET_SEPARATE_RECORD_IDLE: Duration = Duration::from_millis(150);
const TARGET_CACHE_MAX_ENTRIES: usize = 64;
const MAX_PROBE_SERVER_HELLO: usize = 16384 + 5;
const SERVER_FLIGHT1_IDLE: Duration = Duration::from_millis(15);
const SERVER_FLIGHT1_BUDGET: Duration = Duration::from_millis(30);

async fn read_probe_server_hello(
    input: &mut (impl AsyncRead + Unpin),
    max_wait: Duration,
) -> (Vec<u8>, guard::Kind) {
    let mut response = Vec::new();
    let mut buf = vec![0u8; MAX_PROBE_SERVER_HELLO];
    let kind = timeout(max_wait, async {
        loop {
            let kind = guard::classify(&response);
            if kind != guard::Kind::Incomplete || response.len() >= MAX_PROBE_SERVER_HELLO {
                return kind;
            }
            let remain = MAX_PROBE_SERVER_HELLO - response.len();
            match input.read(&mut buf[..remain]).await {
                Ok(n) if n > 0 => response.extend_from_slice(&buf[..n]),
                _ => return guard::Kind::Incomplete,
            }
        }
    })
    .await
    .unwrap_or(guard::Kind::Incomplete);
    (response, kind)
}

fn server_flight1_complete(data: &[u8]) -> bool {
    let mut off = 0usize;
    let mut seen_encrypted = false;
    while off < data.len() {
        if data.len() - off < 5 {
            return false;
        }
        let ct = data[off];
        let major = data[off + 1];
        let minor = data[off + 2];
        let len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if !matches!(ct, 20..=23) || major != 3 || minor > 4 || !(1..=16640).contains(&len) {
            return true;
        }
        if off + 5 + len > data.len() {
            return false;
        }
        off += 5 + len;
        if ct == 23 {
            seen_encrypted = true;
        }
    }
    seen_encrypted
}

async fn finish_server_flight1(input: &mut (impl AsyncRead + Unpin), response: &mut Vec<u8>) {
    let deadline = Instant::now() + SERVER_FLIGHT1_BUDGET;
    let mut buf = vec![0u8; MAX_PROBE_SERVER_HELLO];
    while !server_flight1_complete(response) && response.len() < MAX_PROBE_SERVER_HELLO {
        let wait = SERVER_FLIGHT1_IDLE.min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        let remain = MAX_PROBE_SERVER_HELLO - response.len();
        match timeout(wait, input.read(&mut buf[..remain])).await {
            Ok(Ok(n)) if n > 0 => response.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
}

struct CachedTemplate {
    records: Vec<bytes::Bytes>,
    expires_at: Instant,
}

#[derive(Default)]
struct TargetTemplateCache {
    entries: Mutex<HashMap<String, CachedTemplate>>,
    refresh: tokio::sync::Mutex<()>,
}

/// Splice history shared by all flows of one outbound.
pub(crate) struct Guards {
    /// Origins that answered without TLS 1.3.
    legacy: guard::Cache,
    /// Origins that stayed silent or broke right after the ServerHello.
    skip: guard::Cache,
    breaker: guard::Breaker,
}
impl Default for Guards {
    fn default() -> Self {
        Self {
            legacy: guard::Cache::new(Duration::from_secs(600), Duration::from_secs(600)),
            skip: guard::Cache::new(Duration::from_secs(30), Duration::from_secs(600)),
            breaker: guard::Breaker::default(),
        }
    }
}
async fn record(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut buf = vec![0; 5];
    input.read_exact(&mut buf).await?;
    let n = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    ensure!(
        buf[0] == 22 && buf[1] == 3 && (1..=4).contains(&buf[2]) && (1..=16384).contains(&n),
        "expected TLS handshake"
    );
    buf.resize(5 + n, 0);
    input.read_exact(&mut buf[5..]).await?;
    Ok(buf)
}

// A ServerHello may span several records. Forward the original bytes only after
// confirming the negotiated version.
async fn server_hello(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut records = Vec::new();
    let mut handshake = Vec::new();
    loop {
        let fragment = record(input).await?;
        ensure!(
            records.len() + fragment.len() <= 16389,
            "oversized ServerHello"
        );
        records.extend_from_slice(&fragment);
        handshake.extend_from_slice(&fragment[5..]);
        ensure!(handshake[0] == 2, "expected ServerHello");
        if handshake.len() < 4 {
            continue;
        }
        let size = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        ensure!((38..=16380).contains(&size), "invalid ServerHello size");
        if let Some(body) = handshake.get(4..4 + size) {
            hello::check_server_hello(body)?;
            return Ok(records);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct HalfCloseActivity(Arc<AtomicU64>);

impl HalfCloseActivity {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn touch(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn snapshot(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub(crate) struct ActivityIo<T> {
    inner: T,
    activity: HalfCloseActivity,
}

impl<T> ActivityIo<T> {
    pub(crate) fn new(inner: T, activity: HalfCloseActivity) -> Self {
        Self { inner, activity }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.activity.touch();
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            this.activity.touch();
        }
        poll
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn wait_half_close_idle<F, T, E>(
    mut remaining: std::pin::Pin<&mut F>,
    activity: &HalfCloseActivity,
) -> std::result::Result<(), E>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
{
    loop {
        let mark = activity.snapshot();
        match timeout(HALF_CLOSE_TIMEOUT, &mut remaining).await {
            Ok(res) => return res.map(|_| ()),
            Err(_) => {
                if activity.snapshot() != mark {
                    continue;
                }
                return Ok(());
            }
        }
    }
}

pub(crate) async fn join_half_close<F1, F2, T1, T2, E>(
    first: F1,
    second: F2,
    activity: HalfCloseActivity,
) -> std::result::Result<(), E>
where
    F1: std::future::Future<Output = std::result::Result<T1, E>>,
    F2: std::future::Future<Output = std::result::Result<T2, E>>,
{
    tokio::pin!(first);
    tokio::pin!(second);
    tokio::select! {
        res = &mut first => {
            res?;
            wait_half_close_idle(second, &activity).await
        }
        res = &mut second => {
            res?;
            wait_half_close_idle(first, &activity).await
        }
    }
}

async fn copy_half(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    buf_size: usize,
) -> std::io::Result<()> {
    let mut buffered = BufReader::with_capacity(buf_size, reader);
    copy_buf(&mut buffered, writer).await?;
    writer.shutdown().await
}

pub(crate) async fn copy_bidirectional_half_close<A, B>(
    a: &mut A,
    b: &mut B,
    buf_size: usize,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = HalfCloseActivity::new();
    let (mut a_read, mut a_write) = tokio::io::split(ActivityIo::new(a, activity.clone()));
    let (mut b_read, mut b_write) = tokio::io::split(ActivityIo::new(b, activity.clone()));
    join_half_close(
        copy_half(&mut a_read, &mut b_write, buf_size),
        copy_half(&mut b_read, &mut a_write, buf_size),
        activity,
    )
    .await
}

async fn relay_tls(
    client: &mut TcpStream,
    upstream: &mut Stream,
    _handler: &dyn Handler,
) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(path) = _handler.direct_tcp(upstream)
        && let Ok(up) = calibox_transport::splice::Pipe::new()
        && let Ok(down) = calibox_transport::splice::Pipe::new()
    {
        tracing::debug!("dirtls TCP splice");
        let activity = HalfCloseActivity::new();
        let up_activity = activity.clone();
        let down_activity = activity.clone();
        let meter = path.meter;
        join_half_close(
            up.copy(client, path.socket, move |n| {
                if n > 0 {
                    up_activity.touch();
                }
                meter.upload(n);
            }),
            down.copy(path.socket, client, move |n| {
                if n > 0 {
                    down_activity.touch();
                }
                meter.download(n);
            }),
            activity,
        )
        .await?;
        return Ok(());
    }
    copy_bidirectional_half_close(client, upstream, 65536).await?;
    Ok(())
}

// Keep the prefix across timeouts. Only the ClientHello may be retried, never application data.
async fn prefix(input: &mut (impl AsyncRead + Unpin), data: &mut Vec<u8>) -> Result<()> {
    if data.is_empty() {
        data.push(input.read_u8().await?);
    }
    if data[0] != 22 {
        return Ok(());
    }
    while data.len() < 5 {
        let byte = input.read_u8().await?;
        data.push(byte);
    }
    let n = u16::from_be_bytes([data[3], data[4]]) as usize;
    if n <= 16384 && data.len() < 5 + n {
        let mut rest = input.take((5 + n - data.len()) as u64);
        rest.read_to_end(data).await?;
    }
    Ok(())
}

/// Splits a leading TLS handshake record (`5 + n` bytes) from any trailing bytes
/// that arrived in the same initial read (e.g. Sniffer prefetch or coalesced records).
fn split_client_hello(original: &[u8]) -> (&[u8], &[u8]) {
    if original.len() >= 5
        && original[0] == 22
        && original[1] == 3
        && (1..=4).contains(&original[2])
    {
        let n = u16::from_be_bytes([original[3], original[4]]) as usize;
        let end = 5 + n;
        if (1..=16384).contains(&n) && end <= original.len() {
            return (&original[..end], &original[end..]);
        }
    }
    (original, &[])
}

fn is_upstream_reset_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

fn observe_splice_verdict(
    guards: &Guards,
    tracker: &mut guard::Tracker,
    failed: &AtomicBool,
    host: &str,
    port: u16,
    data: &[u8],
) -> bool {
    match tracker.feed(data) {
        guard::Verdict::Healthy => true,
        guard::Verdict::Failed => {
            failed.store(true, Ordering::Release);
            let now = Instant::now();
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
            false
        }
        guard::Verdict::Open => false,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn read_tcp_ref(socket: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        socket.readable().await?;
        match socket.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn write_all_tcp_ref(
    socket: &TcpStream,
    mut data: &[u8],
    on_written: impl Fn(usize),
) -> std::io::Result<()> {
    while !data.is_empty() {
        socket.writable().await?;
        match socket.try_write(data) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                on_written(n);
                data = &data[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn copy_tcp_ref(
    from: &TcpStream,
    to: &TcpStream,
    delivered: impl Fn(usize),
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 16384];
    loop {
        let n = read_tcp_ref(from, &mut buf).await?;
        if n == 0 {
            return calibox_transport::splice::shutdown_write(to);
        }
        write_all_tcp_ref(to, &buf[..n], &delivered).await?;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct MeteredTcp<'a> {
    inner: TcpStream,
    meter: Option<&'a dyn calibox_transport::splice::Meter>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a> MeteredTcp<'a> {
    fn new(inner: TcpStream, meter: Option<&'a dyn calibox_transport::splice::Meter>) -> Self {
        Self { inner, meter }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl AsyncRead for MeteredTcp<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let added = buf.filled().len() - before;
        if added > 0
            && let Some(m) = self.meter
        {
            m.upload(added);
        }
        poll
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl tokio::io::AsyncWrite for MeteredTcp<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && n > 0
            && let Some(m) = self.meter
        {
            m.download(n);
        }
        poll
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl Outbound {
    #[cfg(test)]
    pub(crate) fn reality(&self) -> &RealityClientConfig {
        match &self.mode {
            OutboundMode::Reality(r) => &r.reality,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    #[cfg(test)]
    pub(crate) fn guards(&self) -> &Arc<Guards> {
        match &self.mode {
            OutboundMode::Reality(r) => &r.guards,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    fn reality_mode(&self) -> &RealityOutbound {
        match &self.mode {
            OutboundMode::Reality(r) => r,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    /// Raw relay after a spliced TLS 1.3 ServerHello. The client's first
    /// records tell whether the splice produced a working session.
    async fn spliced(
        &self,
        r: &RealityOutbound,
        app: tokio::io::DuplexStream,
        upstream: Stream,
        host: &str,
        port: u16,
        trailing: &[u8],
    ) -> Result<()> {
        let guards = &r.guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let uplink_bytes = AtomicUsize::new(0);
        let downlink_after_uplink = AtomicUsize::new(0);
        let upstream_reset = AtomicBool::new(false);
        let failed = AtomicBool::new(false);
        let confirmed = AtomicBool::new(false);
        let activity = HalfCloseActivity::new();
        let (mut app_read, mut app_write) =
            tokio::io::split(ActivityIo::new(app, activity.clone()));
        let (mut up_read, mut up_write) =
            tokio::io::split(ActivityIo::new(upstream, activity.clone()));
        let uplink = async {
            if !trailing.is_empty() {
                observe_splice_verdict(guards, &mut tracker, &failed, host, port, trailing);
                uplink_bytes.fetch_add(trailing.len(), Ordering::Release);
                if let Err(err) = up_write.write_all(trailing).await {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            let mut data = vec![0; 16384];
            loop {
                let n = app_read.read(&mut data).await?;
                if n == 0 {
                    break;
                }
                observe_splice_verdict(guards, &mut tracker, &failed, host, port, &data[..n]);
                uplink_bytes.fetch_add(n, Ordering::Release);
                if let Err(err) = up_write.write_all(&data[..n]).await {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            if let Err(err) = up_write.shutdown().await {
                if is_upstream_reset_error(&err) {
                    upstream_reset.store(true, Ordering::Release);
                }
                return Err(err);
            }
            Ok(())
        };
        let downlink = async {
            let mut data = vec![0; 16384];
            loop {
                let n = match up_read.read(&mut data).await {
                    Ok(n) => n,
                    Err(err) => {
                        if is_upstream_reset_error(&err) {
                            upstream_reset.store(true, Ordering::Release);
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }
                if uplink_bytes.load(Ordering::Acquire) > 0 {
                    let total = downlink_after_uplink.fetch_add(n, Ordering::AcqRel) + n;
                    if total >= 4096
                        && !failed.load(Ordering::Acquire)
                        && !confirmed.swap(true, Ordering::AcqRel)
                    {
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                    }
                }
                app_write.write_all(&data[..n]).await?;
            }
            app_write.shutdown().await
        };
        let result = join_half_close(uplink, downlink, activity).await;
        let now = Instant::now();
        let up = uplink_bytes.load(Ordering::Acquire);
        let down = downlink_after_uplink.load(Ordering::Acquire);
        if upstream_reset.load(Ordering::Acquire) && tracker.is_upstream_reset(now, up, down) {
            tracing::warn!(
                host,
                port,
                uplink_bytes = up,
                downlink_after_uplink = down,
                "dirtls splice hit upstream TCP reset, backing off to REALITY"
            );
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
        } else if tracker.early_close(now) {
            guards.skip.mark_early_close(host, port, now);
        } else if result.is_ok()
            && tracker.is_healthy()
            && !failed.load(Ordering::Acquire)
            && !confirmed.swap(true, Ordering::AcqRel)
        {
            guards.breaker.success();
            guards.skip.clear(host, port);
        }
        result?;
        Ok(())
    }
    pub fn with_dialer(mut self, dialer: Option<calibox_transport::Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: calibox_transport::net::BindOptions) -> Result<Self> {
        if !bind.is_empty()
            && let OutboundMode::Standard(std) = &mut self.mode
            && let Some(adtp) = &mut std.adtp
        {
            match adtp {
                VlessAdtpOutbound::Static { pool, cfg } => {
                    let target = cfg.server_addr;
                    *pool = build_vless_adtp_pool_for_addr(cfg.clone(), target, &bind)?;
                }
                VlessAdtpOutbound::Dynamic { base_cfg, .. } => {
                    if bind.interface.is_some() {
                        ensure!(
                            base_cfg.carrier == calibox_adtp::CarrierKind::Udp,
                            "VLESS ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
                        );
                    }
                }
            }
        }
        self.bind = bind;
        Ok(self)
    }

    async fn resolve_vless_adtp_pool(
        &self,
        base_cfg: &calibox_adtp::ClientConfig,
        cached: &tokio::sync::Mutex<Option<CachedVlessAdtpPool>>,
        force_refresh: bool,
    ) -> Result<Arc<calibox_adtp::ClientPool>> {
        if !force_refresh {
            let guard = cached.lock().await;
            if let Some(entry) = guard.as_ref()
                && entry.resolved_at.elapsed() < ADTP_DNS_TTL
            {
                return Ok(entry.pool.clone());
            }
        }
        let addresses =
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?;
        let filtered = if self.bind.is_empty() {
            addresses
        } else {
            self.bind.filter_addresses(&addresses)?
        };
        let target = *filtered.first().ok_or_else(|| {
            anyhow::anyhow!("failed to resolve VLESS ADTP host {}:{}", self.server, self.port)
        })?;
        let mut guard = cached.lock().await;
        if let Some(entry) = guard.as_mut()
            && entry.addr == target
        {
            entry.resolved_at = Instant::now();
            return Ok(entry.pool.clone());
        }
        let pool = build_vless_adtp_pool_for_addr(base_cfg.clone(), target, &self.bind)?;
        *guard = Some(CachedVlessAdtpPool {
            addr: target,
            resolved_at: Instant::now(),
            pool: pool.clone(),
        });
        Ok(pool)
    }

    async fn open_vless_adtp_stream(
        &self,
        adtp: &VlessAdtpOutbound,
    ) -> Result<calibox_adtp::AdtpStream> {
        match adtp {
            VlessAdtpOutbound::Static { pool, .. } => Ok(pool.open_stream().await?),
            VlessAdtpOutbound::Dynamic { base_cfg, cached } => {
                let pool = self
                    .resolve_vless_adtp_pool(base_cfg, cached, false)
                    .await?;
                match pool.open_stream().await {
                    Ok(s) => Ok(s),
                    Err(first_err) => {
                        let refreshed = self
                            .resolve_vless_adtp_pool(base_cfg, cached, true)
                            .await?;
                        if Arc::ptr_eq(&pool, &refreshed) {
                            Err(first_err.into())
                        } else {
                            Ok(refreshed.open_stream().await?)
                        }
                    }
                }
            }
        }
    }

    async fn dial_tcp(&self) -> Result<TcpStream> {
        let addresses =
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?;
        let socket = calibox_transport::net::connect_addresses_with_bind(
            addresses.as_slice(),
            self.tfo,
            None,
            &self.bind,
        )
        .await?;
        socket.set_nodelay(true)?;
        if let OutboundMode::Reality(r) = &self.mode
            && let Some(cc) = &r.tcp_cc
        {
            calibox_transport::net::apply_tcp_congestion(&socket, cc, r.cc_scope);
        }
        Ok(socket)
    }

    /// Two-phase Linux zero-copy relay after a spliced TLS 1.3 ServerHello:
    /// - Downlink switches immediately to kernel `splice(2)`.
    /// - Uplink observes the first records with `guard::Tracker` in userspace,
    ///   then switches immediately to kernel `splice(2)` once `Verdict::Healthy`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn spliced_tcp(
        &self,
        client: TcpStream,
        upstream: TcpStream,
        host: &str,
        port: u16,
        trailing: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<()> {
        let guards = &self.reality_mode().guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let uplink_bytes = AtomicUsize::new(0);
        let downlink_after_uplink = AtomicUsize::new(0);
        let upstream_reset = AtomicBool::new(false);
        let failed = AtomicBool::new(false);
        let confirmed = AtomicBool::new(false);
        let activity = HalfCloseActivity::new();
        let up_activity = activity.clone();
        let down_activity = activity.clone();
        let uplink = async {
            let mut data = vec![0u8; 16384];
            let mut healthy = false;
            if !trailing.is_empty() {
                healthy =
                    observe_splice_verdict(guards, &mut tracker, &failed, host, port, trailing);
                uplink_bytes.fetch_add(trailing.len(), Ordering::Release);
                if let Err(err) = write_all_tcp_ref(&upstream, trailing, |written| {
                    if written > 0 {
                        up_activity.touch();
                    }
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await
                {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            while !healthy {
                let n = read_tcp_ref(&client, &mut data).await?;
                if n == 0 {
                    return calibox_transport::splice::shutdown_write(&upstream);
                }
                up_activity.touch();
                healthy =
                    observe_splice_verdict(guards, &mut tracker, &failed, host, port, &data[..n]);
                uplink_bytes.fetch_add(n, Ordering::Release);
                if let Err(err) = write_all_tcp_ref(&upstream, &data[..n], |written| {
                    if written > 0 {
                        up_activity.touch();
                    }
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await
                {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            let copy_res = if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client uplink TCP splice");
                pipe.copy(&client, &upstream, |n| {
                    if n > 0 {
                        up_activity.touch();
                    }
                    uplink_bytes.fetch_add(n, Ordering::Release);
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            } else {
                copy_tcp_ref(&client, &upstream, |n| {
                    if n > 0 {
                        up_activity.touch();
                    }
                    uplink_bytes.fetch_add(n, Ordering::Release);
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            };
            if let Err(ref err) = copy_res
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted
                )
            {
                upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let downlink = async {
            let on_down = |n: usize| {
                if n > 0 {
                    down_activity.touch();
                }
                if uplink_bytes.load(Ordering::Acquire) > 0 {
                    let total = downlink_after_uplink.fetch_add(n, Ordering::AcqRel) + n;
                    if total >= 4096
                        && !failed.load(Ordering::Acquire)
                        && !confirmed.swap(true, Ordering::AcqRel)
                    {
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                    }
                }
                if let Some(m) = meter {
                    m.download(n);
                }
            };
            let copy_res = if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client downlink TCP splice");
                pipe.copy(&upstream, &client, on_down).await
            } else {
                copy_tcp_ref(&upstream, &client, on_down).await
            };
            if let Err(ref err) = copy_res
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                )
            {
                upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let result = join_half_close(uplink, downlink, activity).await;
        let now = Instant::now();
        let up = uplink_bytes.load(Ordering::Acquire);
        let down = downlink_after_uplink.load(Ordering::Acquire);
        if upstream_reset.load(Ordering::Acquire) && tracker.is_upstream_reset(now, up, down) {
            tracing::warn!(
                host,
                port,
                uplink_bytes = up,
                downlink_after_uplink = down,
                "dirtls splice hit upstream TCP reset, backing off to REALITY"
            );
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
        } else if tracker.early_close(now) {
            guards.skip.mark_early_close(host, port, now);
        } else if result.is_ok()
            && tracker.is_healthy()
            && !failed.load(Ordering::Acquire)
            && !confirmed.swap(true, Ordering::AcqRel)
        {
            guards.breaker.success();
            guards.skip.clear(host, port);
        }
        result?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp_direct(
        &self,
        r: &RealityOutbound,
        mut client: TcpStream,
        mut upstream: TcpStream,
        flow: Flow,
        initial: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<()> {
        let mut original = initial.to_vec();
        // Server-first, plaintext, non-splice REALITY, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if r.identity.is_none()
            || self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.port)
            || r
                .guards
                .skip
                .lookup(&flow.host, flow.port, Instant::now())
                == Some(true)
        {
            Duration::ZERO
        } else {
            Duration::from_millis(350)
        };
        if !wait.is_zero()
            && let Ok(result) = timeout(wait, prefix(&mut client, &mut original)).await
        {
            result?;
        }
        let (host, port) = (flow.host.as_str(), flow.port);
        let guards = &r.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip = r.identity.is_none()
            || self.encryption.is_some()
            || legacy
            || guards.skip.lookup(host, port, now).is_some()
            || guards.breaker.is_open(now);
        let (hello_part, trailing) = split_client_hello(&original);
        if !skip
            && let Some(identity) = &r.identity
            && let Ok(sealed) = identity.mask(hello_part, host, port, &r.public)
        {
            upstream.write_all(&sealed.record).await?;
            let (response, kind) = read_probe_server_hello(&mut upstream, PROBE).await;
            let first = response
                .get(3..5)
                .map_or(0, |len| 5 + u16::from_be_bytes([len[0], len[1]]) as usize);
            if kind == guard::Kind::Tls13
                && response.len() >= first
                && sealed.upgrade.matches(&response[..first])
            {
                let id = sealed.upgrade.vision;
                let conn = RealityClientConnection::in_place(
                    &sealed.record,
                    sealed.ephemeral,
                    sealed.upgrade,
                )?;
                let stream = timeout(
                    HANDSHAKE,
                    Connection::Client(conn).resume(Box::new(upstream), &response),
                )
                .await;
                return match stream {
                    Ok(Ok(stream)) => {
                        tracing::debug!("dirtls upgraded in place to REALITY");
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                        if let Some(m) = meter
                            && !original.is_empty()
                        {
                            m.upload(original.len());
                        }
                        vless::upgraded(
                            stream,
                            MeteredTcp::new(client, meter),
                            id,
                            r.seed.clone(),
                            true,
                            trailing,
                        )
                        .await
                    }
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = timeout(DIAL, self.dial()).await??;
                        let stream = timeout(
                            HANDSHAKE,
                            self.fallback_reality(r, upstream, Some(&flow)),
                        )
                        .await??;
                        if let Some(m) = meter
                            && !original.is_empty()
                        {
                            m.upload(original.len());
                        }
                        vless::relay(
                            stream,
                            MeteredTcp::new(client, meter),
                            self.id,
                            r.seed.clone(),
                            true,
                            direct,
                            &original,
                        )
                        .await
                    }
                };
            }
            if kind == guard::Kind::Tls13 {
                tracing::debug!("dirtls client splice negotiated");
                if let Some(m) = meter
                    && !hello_part.is_empty()
                {
                    m.upload(hello_part.len());
                }
                client.write_all(&response).await?;
                if let Some(m) = meter {
                    m.download(response.len());
                }
                return self
                    .spliced_tcp(client, upstream, host, port, trailing, meter)
                    .await;
            }
            match kind {
                guard::Kind::Other => guards.legacy.mark(host, port, Instant::now()),
                guard::Kind::Retry | guard::Kind::Alert => {}
                _ => guards
                    .skip
                    .mark_backoff(host, port, Instant::now(), response.is_empty()),
            }
            tracing::debug!(?kind, "dirtls splice refused, using REALITY");
            drop(upstream);
            upstream = timeout(DIAL, self.dial_tcp()).await??;
        }
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = timeout(
            HANDSHAKE,
            self.fallback_reality(r, Box::new(upstream), Some(&flow)),
        )
        .await??;
        tracing::debug!("dirtls REALITY fallback negotiated");
        if let Some(m) = meter
            && !original.is_empty()
        {
            m.upload(original.len());
        }
        if direct
            && let Ok(raw_up) = stream.duplicate_socket()
        {
            return vless::relay_direct_with(
                stream,
                raw_up,
                calibox_transport::splice::Direct {
                    socket: &mut client,
                    meter: meter.unwrap_or(&NOOP_METER),
                },
                self.id,
                r.seed.clone(),
                true,
                &original,
            )
            .await;
        }
        if stream.is_0rtt() {
            let mut metered = MeteredTcp::new(client, meter);
            let mut tracked = RetryableApp::new(&mut metered);
            match vless::relay(
                stream,
                &mut tracked,
                self.id,
                r.seed.clone(),
                true,
                direct,
                &original,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err)
                    if !tracked.delivered_down
                        && tracked.retryable
                        && encryption::is_new_handshake_needed(&err) =>
                {
                    tracing::debug!("VLESS 0-RTT rejected, retrying with 1-RTT");
                    let mut replay = original;
                    replay.extend_from_slice(&tracked.sent);
                    let upstream = timeout(DIAL, self.dial_tcp()).await??;
                    let stream = timeout(
                        HANDSHAKE,
                        self.fallback_reality(r, Box::new(upstream), Some(&flow)),
                    )
                    .await??;
                    return vless::relay(
                        stream,
                        metered,
                        self.id,
                        r.seed.clone(),
                        true,
                        direct,
                        &replay,
                    )
                    .await;
                }
                Err(err) => return Err(err),
            }
        }
        vless::relay(
            stream,
            MeteredTcp::new(client, meter),
            self.id,
            r.seed.clone(),
            true,
            direct,
            &original,
        )
        .await
    }

    async fn dial(&self) -> Result<Stream> {
        if let Some(dialer) = &self.dialer {
            return dialer.tcp(&self.server, self.port).await;
        }
        Ok(Box::new(self.dial_tcp().await?))
    }

    async fn open_standard_raw(
        &self,
        std: &StandardOutbound,
        tcp: Option<&Flow>,
        defer_vless_header: bool,
    ) -> Result<(Stream, Vec<u8>, bool)> {
        let mut stream: Stream = if let Some(xhttp) = &std.xhttp {
            xhttp
                .open(Arc::new(XhttpDial {
                    resolver: self.resolver.clone(),
                    dialer: self.dialer.clone(),
                    bind: self.bind.clone(),
                    tfo: self.tfo,
                }))
                .await?
        } else if let Some(adtp) = &std.adtp {
            ensure!(
                self.dialer.is_none(),
                "ADTP outbound does not support dialer-proxy"
            );
            Box::new(self.open_vless_adtp_stream(adtp).await?)
        } else {
            self.dial().await?
        };
        if let Some(tls) = &std.tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        if let Some(ws_opts) = &std.ws {
            let ws_host = std.tls.as_ref().map(|t| t.server_name());
            let host = ws_host.as_deref().unwrap_or(&self.server);
            stream = ws::connect_ws(stream, host, self.port, std.tls.is_some(), ws_opts).await?;
        }
        let mut is_0rtt = false;
        if let Some(enc) = &self.encryption {
            let enc_stream = enc.handshake(stream).await?;
            is_0rtt = enc_stream.is_0rtt();
            stream = Box::new(enc_stream);
        }
        if defer_vless_header {
            let header = vless::encode_request_standard(self.id, tcp)?;
            return Ok((stream, header, is_0rtt));
        }
        let mut vstream = vless::VlessStream::raw(stream);
        vless::request_standard(&mut vstream, self.id, tcp).await?;
        Ok((vstream.into_raw()?, Vec::new(), is_0rtt))
    }

    async fn open_standard_stream(
        &self,
        std: &StandardOutbound,
        tcp: Option<&Flow>,
    ) -> Result<vless::VlessStream> {
        let (stream, _, _) = self.open_standard_raw(std, tcp, false).await?;
        Ok(vless::VlessStream::raw(stream))
    }

    pub(crate) async fn open_mux(&self) -> Result<(vless::VlessStream, Option<Seed>)> {
        match &self.mode {
            OutboundMode::Reality(r) => {
                let stream = self.fallback_reality(r, self.dial().await?, None).await?;
                Ok((stream, Some(r.seed.clone())))
            }
            OutboundMode::Standard(std) => {
                let stream = self.open_standard_stream(std, None).await?;
                Ok((stream, None))
            }
        }
    }

    async fn fallback_reality(
        &self,
        r: &RealityOutbound,
        socket: Stream,
        tcp: Option<&Flow>,
    ) -> Result<vless::VlessStream> {
        let conn = Connection::Client(RealityClientConnection::with_fingerprint(
            r.reality.clone(),
            r.hybrid,
            r.fingerprint,
        )?);
        let stream = conn.resume(socket, &[]).await?;
        let mut stream = if let Some(enc) = &self.encryption {
            vless::VlessStream::Encrypted(Box::new(enc.handshake(stream).await?))
        } else {
            vless::VlessStream::plain(stream)
        };
        vless::request(&mut stream, self.id, tcp).await?;
        Ok(stream)
    }

    async fn relay(
        self,
        mut app: tokio::io::DuplexStream,
        mut upstream: Stream,
        flow: Flow,
    ) -> Result<()> {
        let r = self.reality_mode();
        let mut original = Vec::new();
        // Server-first, plaintext, non-splice REALITY, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if r.identity.is_none()
            || self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.port)
            || r
                .guards
                .skip
                .lookup(&flow.host, flow.port, Instant::now())
                == Some(true)
        {
            Duration::ZERO
        } else {
            Duration::from_millis(350)
        };
        if !wait.is_zero()
            && let Ok(result) = timeout(wait, prefix(&mut app, &mut original)).await
        {
            result?;
        }
        let (host, port) = (flow.host.as_str(), flow.port);
        let guards = &r.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip = r.identity.is_none()
            || self.encryption.is_some()
            || legacy
            || guards.skip.lookup(host, port, now).is_some()
            || guards.breaker.is_open(now);
        let (hello_part, trailing) = split_client_hello(&original);
        if !skip
            && let Some(identity) = &r.identity
            && let Ok(sealed) = identity.mask(hello_part, host, port, &r.public)
        {
            upstream.write_all(&sealed.record).await?;
            let (response, kind) = read_probe_server_hello(&mut upstream, PROBE).await;
            // The server may answer a TLS 1.2 or retrying origin with its own
            // ServerHello and continue as REALITY on this connection.
            let first = response
                .get(3..5)
                .map_or(0, |len| 5 + u16::from_be_bytes([len[0], len[1]]) as usize);
            if kind == guard::Kind::Tls13
                && response.len() >= first
                && sealed.upgrade.matches(&response[..first])
            {
                let id = sealed.upgrade.vision;
                let conn = RealityClientConnection::in_place(
                    &sealed.record,
                    sealed.ephemeral,
                    sealed.upgrade,
                )?;
                let stream = timeout(
                    HANDSHAKE,
                    Connection::Client(conn).resume(upstream, &response),
                )
                .await;
                return match stream {
                    Ok(Ok(stream)) => {
                        tracing::debug!("dirtls upgraded in place to REALITY");
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                        // The origin already has the ClientHello; forward any prefetched trailing bytes.
                        vless::upgraded(stream, app, id, r.seed.clone(), true, trailing).await
                    }
                    // Like the fork: start over with a plain REALITY
                    // connection and the original ClientHello.
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = timeout(DIAL, self.dial()).await??;
                        let stream = timeout(
                            HANDSHAKE,
                            self.fallback_reality(r, upstream, Some(&flow)),
                        )
                        .await??;
                        vless::relay(
                            stream,
                            app,
                            self.id,
                            r.seed.clone(),
                            true,
                            direct,
                            &original,
                        )
                        .await
                    }
                };
            }
            if kind == guard::Kind::Tls13 {
                tracing::debug!("dirtls splice negotiated");
                app.write_all(&response).await?;
                return self.spliced(r, app, upstream, host, port, trailing).await;
            }
            match kind {
                guard::Kind::Other => guards.legacy.mark(host, port, Instant::now()),
                // A retry or an alert says nothing about the next attempt.
                guard::Kind::Retry | guard::Kind::Alert => {}
                _ => guards
                    .skip
                    .mark_backoff(host, port, Instant::now(), response.is_empty()),
            }
            tracing::debug!(?kind, "dirtls splice refused, using REALITY");
            drop(upstream);
            upstream = timeout(DIAL, self.dial()).await??;
        }
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = timeout(HANDSHAKE, self.fallback_reality(r, upstream, Some(&flow))).await??;
        tracing::debug!("dirtls REALITY fallback negotiated");
        if stream.is_0rtt() {
            let mut tracked = RetryableApp::new(&mut app);
            match vless::relay(
                stream,
                &mut tracked,
                self.id,
                r.seed.clone(),
                true,
                direct,
                &original,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err)
                    if !tracked.delivered_down
                        && tracked.retryable
                        && encryption::is_new_handshake_needed(&err) =>
                {
                    tracing::debug!("VLESS 0-RTT rejected, retrying with 1-RTT");
                    let mut replay = original;
                    replay.extend_from_slice(&tracked.sent);
                    let upstream = timeout(DIAL, self.dial()).await??;
                    let stream =
                        timeout(HANDSHAKE, self.fallback_reality(r, upstream, Some(&flow)))
                            .await??;
                    return vless::relay(
                        stream,
                        app,
                        self.id,
                        r.seed.clone(),
                        true,
                        direct,
                        &replay,
                    )
                    .await;
                }
                Err(err) => return Err(err),
            }
        }
        vless::relay(
            stream,
            app,
            self.id,
            r.seed.clone(),
            true,
            direct,
            &original,
        )
        .await
    }
}
#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        match &self.mode {
            OutboundMode::Reality(_) => {
                let upstream = self.dial().await?;
                let (app, transport) = duplex(32768);
                let node = self.clone();
                tokio::spawn(async move {
                    if let Err(error) = node.relay(transport, upstream, flow).await {
                        tracing::debug!(%error, "dirtls outbound ended");
                    }
                });
                Ok(Box::new(app))
            }
            OutboundMode::Standard(std) => {
                let defer = std.ws.as_ref().is_some_and(|w| w.max_early_data > 0);
                let (stream, pending_write, is_0rtt) = timeout(
                    HANDSHAKE,
                    self.open_standard_raw(std, Some(&flow), defer),
                )
                .await??;
                let retry: Option<vless::StandardRetryFn> = if is_0rtt {
                    let node = self.clone();
                    let std_cloned = std.clone();
                    let flow_cloned = flow.clone();
                    Some(Box::new(move || {
                        Box::pin(async move {
                            let (stream, _, _) = timeout(
                                HANDSHAKE,
                                node.open_standard_raw(&std_cloned, Some(&flow_cloned), false),
                            )
                            .await??;
                            Ok(stream)
                        })
                    }))
                } else {
                    None
                };
                Ok(Box::new(vless::StandardClientStream::with_options(
                    stream,
                    pending_write,
                    retry,
                )))
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp(
        &self,
        mut client: TcpStream,
        flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        if let Some(rest) = self
            .relay_direct_tcp(client, flow.clone(), &[], reply, None)
            .await?
        {
            client = rest;
            let (mut upstream, close) = match self.open_tcp(flow).await {
                Ok(session) => session,
                Err(error) => {
                    if !reply.err.is_empty() {
                        let _ = client.write_all(reply.err).await;
                    }
                    return Err(error);
                }
            };
            if !reply.ok.is_empty() {
                client.write_all(reply.ok).await?;
            }
            close
                .run_until_cancelled(copy_bidirectional_half_close(
                    &mut client,
                    &mut upstream,
                    65536,
                ))
                .await
                .transpose()?;
        }
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        mut client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<TcpStream>> {
        let OutboundMode::Reality(r) = &self.mode else {
            return Ok(Some(client));
        };
        if self.dialer.is_some() {
            return Ok(Some(client));
        }
        let _ = client.set_nodelay(true);
        tracing::debug!("dirtls client raw TCP relay");
        // The engine cannot bound this dial without also bounding the relay.
        let dialed = timeout(DIAL, self.dial_tcp())
            .await
            .map_err(anyhow::Error::from)
            .and_then(|socket| socket);
        let upstream = match dialed {
            Ok(socket) => socket,
            Err(error) => {
                if !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        if !reply.ok.is_empty() {
            client.write_all(reply.ok).await?;
        }
        self.relay_tcp_direct(r, client, upstream, flow, prefix, meter)
            .await?;
        Ok(None)
    }
    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        ensure!(
            self.udp && (self.udp443 || flow.port != 443),
            "VLESS UDP disabled"
        );
        Ok(Some(self.tunnels.associate(self, flow).await?))
    }
    fn on_network_changed(&self) {
        self.tunnels.evict_all();
    }
}

pub struct Server {
    users: HashMap<Id, (usize, Seed)>,
    decryption: Option<Arc<encryption::ServerInstance>>,
    udp: bool,
    tfo: bool,
    mode: ServerMode,
}

enum ServerMode {
    Reality(Box<RealityServer>),
    Standard(Box<StandardServer>),
}

struct RealityServer {
    tcp_cc: Option<calibox_transport::net::TcpCongestion>,
    cc_scope: u64,
    covers: Vec<String>,
    identity: Option<Identity>,
    private: StaticSecret,
    recent: Mutex<HashMap<[u8; 32], Instant>>,
    tags: HashMap<[u8; 2], usize>,
    reality: RealityServerConfig,
    target: fallback::TargetAddr,
    xver: u8,
    fallbacks: Vec<fallback::FallbackRule>,
    target_templates: TargetTemplateCache,
}

impl RealityServer {
    fn matched_cover(&self, ext: &[u8]) -> Option<&str> {
        crate::splice::matched_cover_in(&self.covers, ext)
    }
}

struct StandardServer {
    tls: Option<tls::TlsAcceptorWrap>,
    ws: Option<ws::WsOptions>,
    adtp: Option<calibox_adtp::ServerConfig>,
    xhttp: Option<Arc<xhttp::Server>>,
}

pub enum BoundListener {
    Tcp(TcpListener),
    Adtp(calibox_adtp::Listener),
}

impl BoundListener {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            Self::Adtp(listener) => Ok(listener.local_addr()),
        }
    }
}

impl From<TcpListener> for BoundListener {
    fn from(listener: TcpListener) -> Self {
        Self::Tcp(listener)
    }
}

impl From<calibox_adtp::Listener> for BoundListener {
    fn from(listener: calibox_adtp::Listener) -> Self {
        Self::Adtp(listener)
    }
}

struct InitialRead {
    /// Exact bytes read from the client wire (preserved verbatim for fallback).
    raw: Vec<u8>,
    /// Canonical single-record TLS ClientHello (`[22, 3, minor, len_hi, len_lo, 1, ...]`),
    /// reassembled across multiple TLS handshake records when fragmented.
    client_hello: Option<Vec<u8>>,
}

/// Read the initial client bytes while preserving every byte read verbatim for
/// transparent fallback, and reassemble a fragmented multi-record TLS ClientHello
/// into a canonical single-record buffer for inspection and authentication.
async fn read_initial_from(input: &mut (impl AsyncRead + Unpin)) -> Result<InitialRead> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE;
    let mut raw = Vec::with_capacity(512);
    let mut header = [0u8; 5];
    let first = match tokio::time::timeout_at(deadline, input.read(&mut header)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
    };
    if first == 0 {
        return Ok(InitialRead {
            raw,
            client_hello: None,
        });
    }
    raw.extend_from_slice(&header[..first]);
    // Non-TLS traffic (plaintext HTTP, SSH, raw probes) falls back immediately.
    if raw[0] != 22 {
        return Ok(InitialRead {
            raw,
            client_hello: None,
        });
    }

    let mut offset = 0usize;
    let mut first_version = [0u8; 2];
    let mut handshake = Vec::new();
    let mut record_count = 0usize;

    loop {
        while raw.len() < offset + 5 {
            let mut tmp = [0u8; 5];
            let want = offset + 5 - raw.len();
            match tokio::time::timeout_at(deadline, input.read(&mut tmp[..want])).await {
                Ok(Ok(0)) | Err(_) => {
                    return Ok(InitialRead {
                        raw,
                        client_hello: None,
                    });
                }
                Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                Ok(Err(err)) => return Err(err.into()),
            }
        }

        let rec_type = raw[offset];
        let major = raw[offset + 1];
        let minor = raw[offset + 2];
        let rec_len = u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]) as usize;
        if rec_type != 22
            || major != 3
            || !(1..=4).contains(&minor)
            || !(1..=16384).contains(&rec_len)
            || handshake.len() + rec_len > 16384
        {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }

        if record_count == 0 {
            first_version = [major, minor];
        }

        let rec_end = offset + 5 + rec_len;
        raw.reserve(rec_end.saturating_sub(raw.len()));
        while raw.len() < rec_end {
            let mut tmp = [0u8; 4096];
            let want = (rec_end - raw.len()).min(tmp.len());
            match tokio::time::timeout_at(deadline, input.read(&mut tmp[..want])).await {
                Ok(Ok(0)) | Err(_) => {
                    return Ok(InitialRead {
                        raw,
                        client_hello: None,
                    });
                }
                Ok(Ok(read)) => raw.extend_from_slice(&tmp[..read]),
                Ok(Err(err)) => return Err(err.into()),
            }
        }

        handshake.extend_from_slice(&raw[offset + 5..rec_end]);
        offset = rec_end;
        record_count += 1;

        if handshake[0] != 1 {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
        if handshake.len() < 4 {
            continue;
        }
        let hs_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        if hs_len == 0 || 4 + hs_len > 16384 {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
        if handshake.len() < 4 + hs_len {
            continue;
        }
        if handshake.len() > 4 + hs_len {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }

        let client_hello = if record_count == 1 {
            raw.clone()
        } else {
            let mut canonical = Vec::with_capacity(5 + handshake.len());
            canonical.extend_from_slice(&[22, first_version[0], first_version[1]]);
            canonical.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
            canonical.extend_from_slice(&handshake);
            canonical
        };
        return Ok(InitialRead {
            raw,
            client_hello: Some(client_hello),
        });
    }
}

async fn read_initial(input: &mut TcpStream) -> Result<InitialRead> {
    read_initial_from(input).await
}

impl Server {
    #[cfg(test)]
    pub(crate) fn identity(&self) -> &Identity {
        match &self.mode {
            ServerMode::Reality(r) => r
                .identity
                .as_ref()
                .expect("expected dirtls-reality-vision server"),
            ServerMode::Standard(_) => panic!("expected dirtls-reality-vision server"),
        }
    }

    #[cfg(test)]
    pub(crate) fn reality(&self) -> &RealityServerConfig {
        match &self.mode {
            ServerMode::Reality(r) => &r.reality,
            ServerMode::Standard(_) => panic!("expected dirtls-reality-vision server"),
        }
    }

    #[cfg(test)]
    pub(crate) async fn probe_target_template_for_test(
        &self,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<bytes::Bytes>> {
        match &self.mode {
            ServerMode::Reality(r) => Self::probe_target_template(r, sni, source, local).await,
            ServerMode::Standard(_) => anyhow::bail!("expected dirtls-reality-vision server"),
        }
    }

    #[cfg(test)]
    pub(crate) fn validate_reality(&self, bytes: &[u8]) -> Result<(RealityServerConnection, String)> {
        match &self.mode {
            ServerMode::Reality(r) => Self::validate_reality_with(r, bytes),
            ServerMode::Standard(_) => anyhow::bail!("expected dirtls-reality-vision server"),
        }
    }

    pub(crate) fn fallbacks(&self) -> &[fallback::FallbackRule] {
        match &self.mode {
            ServerMode::Reality(r) => &r.fallbacks,
            ServerMode::Standard(_) => &[],
        }
    }

    pub async fn bind(&self, address: SocketAddr) -> Result<BoundListener> {
        self.bind_with_interface(address, None).await
    }

    pub async fn bind_with_interface(
        &self,
        address: SocketAddr,
        interface: Option<&str>,
    ) -> Result<BoundListener> {
        if let ServerMode::Standard(std) = &self.mode
            && let Some(cfg) = &std.adtp
        {
            let mut cfg = cfg.clone();
            cfg.listen_addr = address;
            if let Some(iface) = interface {
                ensure!(
                    cfg.carrier == calibox_adtp::CarrierKind::Udp,
                    "VLESS ADTP Fake-TCP transport uses ebpf-iface or tun-name instead of interface-name"
                );
                let std_udp =
                    calibox_transport::net::std_udp_listener_with_interface(address, false, Some(iface))?;
                calibox_transport::net::tune_udp_socket(&std_udp, 2 * 1024 * 1024);
                let udp = tokio::net::UdpSocket::from_std(std_udp)?;
                let carrier = Arc::new(calibox_adtp::carrier::udp::UdpCarrier::from_socket(udp));
                return Ok(BoundListener::Adtp(calibox_adtp::Listener::with_carrier(
                    cfg, carrier,
                )?));
            }
            return Ok(BoundListener::Adtp(calibox_adtp::Listener::bind(cfg).await?));
        }
        if self.tfo || interface.is_some() {
            return Ok(BoundListener::Tcp(
                calibox_transport::net::listen_tcp_with_interface(address, self.tfo, interface)?,
            ));
        }
        Ok(BoundListener::Tcp(TcpListener::bind(address).await?))
    }

    fn remember(r: &RealityServer, nonce: [u8; 32]) -> Result<()> {
        let mut recent = r.recent.lock().unwrap();
        let window = Duration::from_millis(r.reality.max_time_diff.unwrap_or_default())
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(2))
            .max(Duration::from_secs(122));
        if recent.len() >= 65536 {
            recent.retain(|_, instant| instant.elapsed() < window);
        }
        ensure!(
            recent.len() < 65536 && recent.get(&nonce).is_none_or(|t| t.elapsed() >= window),
            "replayed or full"
        );
        recent.insert(nonce, Instant::now());
        Ok(())
    }

    fn validate_reality_with(
        r: &RealityServer,
        bytes: &[u8],
    ) -> Result<(RealityServerConnection, String)> {
        let hello = hello::Hello::parse(bytes)?;
        let matched_sni = hello
            .extensions
            .iter()
            .filter(|(kind, _)| *kind == hello::SNI)
            .find_map(|(_, data)| r.matched_cover(data))
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("unexpected REALITY SNI"))?;
        let mut config = r.reality.clone();
        config.dest = matched_sni.clone();
        let mut conn = RealityServerConnection::new(config)?;
        conn.validate_client_hello(bytes)?;
        Self::remember(r, bytes[11..43].try_into()?)?;
        Ok((conn, matched_sni))
    }

    async fn probe_target_template(
        r: &RealityServer,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<bytes::Bytes>> {
        let probe_hello = calibox_reality::probe_client_hello(sni)?;
        let mut target = timeout(
            TARGET_PROBE_TIMEOUT,
            fallback::connect_target(&r.target, r.xver, source, local),
        )
        .await??;
        timeout(TARGET_PROBE_TIMEOUT, target.write_all(&probe_hello)).await??;
        let sh = timeout(TARGET_PROBE_TIMEOUT, server_hello(&mut target)).await??;
        let mut records: Vec<bytes::Bytes> = vec![sh.into()];
        let mut saw_ccs = false;
        let mut encrypted_count = 0usize;
        for _ in 0..6 {
            let wait = if encrypted_count == 0 {
                TARGET_PROBE_TIMEOUT
            } else {
                TARGET_SEPARATE_RECORD_IDLE
            };
            let mut hdr = [0u8; 5];
            match timeout(wait, target.read_exact(&mut hdr)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err))
                    if encrypted_count > 0
                        || matches!(
                            err.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) =>
                {
                    break;
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
            let rec_type = hdr[0];
            let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if !((1..=16640).contains(&n) && matches!(rec_type, 20 | 23)) {
                if encrypted_count > 0 {
                    break;
                }
                anyhow::bail!("invalid target TLS record type {rec_type} len {n}");
            }
            let mut body = vec![0u8; 5 + n];
            body[..5].copy_from_slice(&hdr);
            match timeout(TARGET_PROBE_TIMEOUT, target.read_exact(&mut body[5..])).await {
                Ok(Ok(_)) => {}
                Ok(Err(_err)) if encrypted_count > 0 => break,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) if encrypted_count > 0 => break,
                Err(err) => return Err(err.into()),
            }
            if rec_type == 20 {
                if !saw_ccs && encrypted_count == 0 {
                    saw_ccs = true;
                    records.push(body.into());
                }
                continue;
            }
            if !saw_ccs && encrypted_count == 0 {
                // Align dest_records[2..] in RealityServerConnection::build_server_response.
                records.push(bytes::Bytes::from_static(&[20, 3, 3, 0, 1, 1]));
                saw_ccs = true;
            }
            let record_len = body.len();
            records.push(body.into());
            encrypted_count += 1;
            if encrypted_count == 1 && record_len > 512 {
                // Combined mode only inspects the first encrypted record.
                break;
            }
            if encrypted_count >= 4 {
                // Separate mode needs at most 4 handshake records (EE, Cert, CV, Finished).
                break;
            }
        }
        ensure!(
            encrypted_count > 0,
            "target sent no encrypted handshake records"
        );
        drop(target);
        Ok(records)
    }

    async fn cached_target_template(
        r: &RealityServer,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Vec<bytes::Bytes> {
        let now = Instant::now();
        {
            let entries = r.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let _refresh = r.target_templates.refresh.lock().await;
        let now = Instant::now();
        {
            let entries = r.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let (records, ttl) = match Self::probe_target_template(r, sni, source, local).await {
            Ok(records) => (records, TARGET_CACHE_TTL),
            Err(error) => {
                tracing::debug!(
                    %error,
                    sni,
                    "REALITY target template probe failed; using default framing"
                );
                (Vec::new(), TARGET_CACHE_ERROR_TTL)
            }
        };
        let now = Instant::now();
        let mut entries = r.target_templates.entries.lock().unwrap();
        if entries.len() >= TARGET_CACHE_MAX_ENTRIES {
            entries.retain(|_, entry| entry.expires_at > now);
            if entries.len() >= TARGET_CACHE_MAX_ENTRIES
                && let Some(evict) = entries.keys().next().cloned()
            {
                entries.remove(&evict);
            }
        }
        entries.insert(
            sni.to_owned(),
            CachedTemplate {
                records: records.clone(),
                expires_at: now + ttl,
            },
        );
        records
    }

    async fn finish_reality(
        r: &RealityServer,
        mut conn: RealityServerConnection,
        matched_sni: &str,
        client: TcpStream,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<transport::Transport> {
        let records = Self::cached_target_template(r, matched_sni, source, local).await;
        conn.build_server_response(records)?;
        Connection::Server(conn)
            .handshake(client)
            .await
            .map_err(Into::into)
    }

    async fn accept_standard(
        &self,
        std: &StandardServer,
        mut stream: Stream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        if let Some(tls) = &std.tls {
            stream = Box::new(timeout(HANDSHAKE, tls.accept(stream)).await??);
        }
        if let Some(ws_opts) = &std.ws {
            stream = timeout(HANDSHAKE, ws::accept_ws(stream, ws_opts)).await??;
        }
        ensure!(
            std.xhttp.is_none(),
            "xhttp inbound must be served through Server::serve"
        );
        self.serve_standard_stream(stream, source, inbound, handler)
            .await
    }

    /// One TCP/TLS connection carrying XHTTP requests; every XHTTP stream is
    /// served as its own VLESS connection.
    async fn accept_xhttp(
        self: Arc<Self>,
        client: TcpStream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let ServerMode::Standard(std) = &self.mode else {
            anyhow::bail!("xhttp requires standard VLESS server");
        };
        let Some(xhttp) = &std.xhttp else {
            anyhow::bail!("xhttp is not configured");
        };
        client.set_nodelay(true)?;
        let mut stream: Stream = Box::new(client);
        if let Some(tls) = &std.tls {
            stream = Box::new(timeout(HANDSHAKE, tls.accept(stream)).await??);
        }
        let server = self.clone();
        let on_stream: xhttp::OnStream = Arc::new(move |stream, source| {
            let (server, inbound, handler) = (server.clone(), inbound.clone(), handler.clone());
            tokio::spawn(async move {
                if let Err(error) = server
                    .serve_standard_stream(stream, source, inbound, handler)
                    .await
                {
                    tracing::debug!(%error, "dirtls xhttp inbound stream ended");
                }
            });
        });
        xhttp.serve(stream, source, on_stream).await
    }

    async fn serve_standard_stream(
        &self,
        mut stream: Stream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        if let Some(dec) = &self.decryption {
            stream = Box::new(timeout(HANDSHAKE, dec.handshake(stream, None)).await??);
        }
        let mut vstream = vless::VlessStream::raw(stream);
        let (user, cmd) = timeout(
            HANDSHAKE,
            vless::accept_standard(self, &mut vstream, source, inbound.clone()),
        )
        .await??;
        match cmd {
            vless::StandardCommand::Tcp(flow) => {
                let (mut upstream, close) = handler.open_tcp(flow).await?;
                let mut client_stream = vstream.into_raw()?;
                close
                    .run_until_cancelled(copy_bidirectional_half_close(
                        &mut client_stream,
                        &mut upstream,
                        65536,
                    ))
                    .await
                    .transpose()?;
                Ok(())
            }
            vless::StandardCommand::Udp(flow) => {
                vless::serve_udp_stream(vstream.into_raw()?, flow, handler).await
            }
            vless::StandardCommand::Mux => {
                vless::Xudp::new_raw(vstream, false)
                    .serve(source, inbound, handler, user)
                    .await
            }
        }
    }

    async fn accept(
        &self,
        client: TcpStream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        match &self.mode {
            ServerMode::Reality(r) => {
                self.accept_reality(r, client, source, inbound, handler)
                    .await
            }
            ServerMode::Standard(std) => {
                client.set_nodelay(true)?;
                self.accept_standard(std, Box::new(client), source, inbound, handler)
                    .await
            }
        }
    }

    async fn accept_reality(
        &self,
        r: &RealityServer,
        mut client: TcpStream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        client.set_nodelay(true)?;
        let local = client
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 443)));
        let initial = read_initial(&mut client).await?;
        if initial.raw.is_empty() {
            return Ok(());
        }
        if let Some(hello_bytes) = initial.client_hello.as_deref() {
            let client_alpns = hello::extract_alpns(hello_bytes);
            if self.decryption.is_none()
                && let Some(identity) = &r.identity
                && let Ok(opened) = identity.open(hello_bytes, &r.private, &r.tags)
                && Self::remember(r, opened.ephemeral).is_ok()
            {
                let (mut stream, close) = handler
                    .open_tcp(Flow {
                        user: Some(opened.user),
                        source,
                        inbound,
                        host: opened.host,
                        port: opened.port,
                    })
                    .await?;
                let seed = self
                    .users
                    .values()
                    .find(|(user, _)| *user == opened.user)
                    .map(|(_, seed)| seed.clone());
                return close
                    .run_until_cancelled(async {
                        let (Some(keys), Some(seed)) = (opened.upgrade, seed) else {
                            stream.write_all(&opened.original).await?;
                            let response =
                                timeout(Duration::from_secs(6), server_hello(&mut stream))
                                    .await??;
                            client.write_all(&response).await?;
                            return relay_tls(&mut client, &mut stream, handler.as_ref()).await;
                        };
                        stream.write_all(&opened.original).await?;
                        let (mut response, kind) =
                            read_probe_server_hello(&mut stream, Duration::from_secs(6)).await;
                        match kind {
                            guard::Kind::Tls13 => {
                                finish_server_flight1(&mut stream, &mut response).await;
                                client.write_all(&response).await?;
                                relay_tls(&mut client, &mut stream, handler.as_ref()).await
                            }
                            // The origin connection and its first bytes are kept:
                            // the client reads them through REALITY and Vision.
                            guard::Kind::Retry | guard::Kind::Other => {
                                let id = keys.vision;
                                let conn = RealityServerConnection::in_place(
                                    hello_bytes,
                                    opened.ephemeral,
                                    keys,
                                )?;
                                let transport =
                                    timeout(HANDSHAKE, Connection::Server(conn).handshake(client))
                                        .await??;
                                tracing::debug!("dirtls upgraded in place to REALITY");
                                vless::upgraded(transport, stream, id, seed, false, &response).await
                            }
                            _ => anyhow::bail!("origin sent no usable ServerHello"),
                        }
                    })
                    .await
                    .unwrap_or(Ok(()));
            }

            match Self::validate_reality_with(r, hello_bytes) {
                Ok((conn, matched_sni)) => {
                    let stream = timeout(
                        HANDSHAKE,
                        Self::finish_reality(r, conn, &matched_sni, client, source, local),
                    )
                    .await??;
                    let mut stream = if let Some(dec) = &self.decryption {
                        let enc = timeout(HANDSHAKE, dec.handshake(stream, None)).await??;
                        vless::VlessStream::Encrypted(Box::new(enc))
                    } else {
                        vless::VlessStream::plain(stream)
                    };
                    return match timeout(
                        HANDSHAKE,
                        vless::accept(self, &mut stream, source, inbound.clone()),
                    )
                    .await??
                    {
                        vless::AcceptOutcome::Vless(id, _user, seed, Some(flow)) => {
                            let seed = *seed;
                            let (upstream, close) = handler.open_tcp(flow).await?;
                            close
                                .run_until_cancelled(async {
                                    match stream {
                                        vless::VlessStream::Plain(plain) => {
                                            #[cfg(any(target_os = "linux", target_os = "android"))]
                                            let mut upstream = upstream;
                                            #[cfg(any(target_os = "linux", target_os = "android"))]
                                            if let Some(path) = handler.direct_tcp(&mut upstream)
                                                && let Ok(output) = plain.duplicate_socket()
                                            {
                                                return vless::relay_direct(
                                                    *plain, output, path, id, seed,
                                                )
                                                .await;
                                            }
                                            vless::relay(
                                                vless::VlessStream::Plain(plain),
                                                upstream,
                                                id,
                                                seed,
                                                false,
                                                true,
                                                &[],
                                            )
                                            .await
                                        }
                                        encrypted @ (vless::VlessStream::Encrypted(_)
                                        | vless::VlessStream::Raw(_)) => {
                                            vless::relay(
                                                encrypted,
                                                upstream,
                                                id,
                                                seed,
                                                false,
                                                true,
                                                &[],
                                            )
                                            .await
                                        }
                                    }
                                })
                                .await
                                .unwrap_or(Ok(()))
                        }
                        vless::AcceptOutcome::Vless(id, user, seed, None) => {
                            vless::Xudp::new(stream, id, *seed, false)
                                .serve(source, inbound, handler, user)
                                .await
                        }
                        vless::AcceptOutcome::Fallback(initial) => {
                            let Some(rule) = fallback::select_vless_fallback(
                                &r.fallbacks,
                                Some(&matched_sni),
                                &client_alpns,
                                &initial,
                            ) else {
                                anyhow::bail!("no matching VLESS fallback");
                            };
                            fallback::relay(
                                stream,
                                &rule.dest,
                                rule.xver,
                                source,
                                local,
                                &initial,
                                rule.rxcap,
                                rule.txcap,
                            )
                            .await
                        }
                    };
                }
                Err(error) => {
                    tracing::debug!(%error, "REALITY authentication failed, falling back");
                }
            }
        }

        let sni = hello::extract_sni(initial.client_hello.as_deref().unwrap_or(&initial.raw));
        let is_tls = initial.client_hello.is_some();
        let (dest, xver, rxcap, txcap) =
            fallback::select_tls_target(&r.fallbacks, sni.as_deref(), is_tls, &r.target, r.xver);
        fallback::relay(
            client,
            dest,
            xver,
            source,
            local,
            &initial.raw,
            rxcap,
            txcap,
        )
        .await
    }
    pub async fn serve(
        self,
        listener: impl Into<BoundListener>,
        name: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        match listener.into() {
            BoundListener::Tcp(listener) => {
                let server = Arc::new(self);
                let limit = Arc::new(tokio::sync::Semaphore::new(1024));
                loop {
                    let permit = limit.clone().acquire_owned().await?;
                    let (client, source) = calibox_transport::net::accept(&listener).await?;
                    let _ = client.set_nodelay(true);
                    if let ServerMode::Reality(r) = &server.mode
                        && let Some(cc) = &r.tcp_cc
                    {
                        calibox_transport::net::apply_tcp_congestion(&client, cc, r.cc_scope);
                    }
                    let server = server.clone();
                    let handler = handler.clone();
                    let name = name.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let xhttp = matches!(&server.mode, ServerMode::Standard(std) if std.xhttp.is_some());
                        let result = if xhttp {
                            server.accept_xhttp(client, source, name, handler).await
                        } else {
                            server.accept(client, source, name, handler).await
                        };
                        if let Err(error) = result {
                            tracing::debug!(%error, "dirtls inbound ended");
                        }
                    });
                }
            }
            BoundListener::Adtp(listener) => {
                let ServerMode::Standard(_) = &self.mode else {
                    anyhow::bail!("ADTP listener requires standard VLESS server");
                };
                let server = Arc::new(self);
                let limit = Arc::new(tokio::sync::Semaphore::new(1024));
                let mut conn_tasks = tokio::task::JoinSet::new();
                let (stream_tx, mut stream_rx) =
                    tokio::sync::mpsc::channel::<(calibox_adtp::AdtpStream, SocketAddr)>(256);
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let conn = accepted?;
                            let peer = conn.peer_addr();
                            let tx = stream_tx.clone();
                            conn_tasks.spawn(async move {
                                loop {
                                    match conn.accept_stream().await {
                                        Ok(stream) => {
                                            if tx.send((stream, peer)).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(error) => {
                                            tracing::debug!(%error, %peer, "dirtls ADTP connection closed");
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                        Some((stream, source)) = stream_rx.recv() => {
                            let permit = limit.clone().acquire_owned().await?;
                            let server = server.clone();
                            let handler = handler.clone();
                            let name = name.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let ServerMode::Standard(std) = &server.mode else {
                                    return;
                                };
                                if let Err(error) = server
                                    .accept_standard(std, Box::new(stream), source, name, handler)
                                    .await
                                {
                                    tracing::debug!(%error, "dirtls ADTP inbound stream ended");
                                }
                            });
                        }
                        Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> Result<(RealityClientConnection, RealityServerConfig)> {
        let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let name = "test.example".to_string();
        let short_id = rand::random();
        let client = RealityClientConnection::new(RealityClientConfig {
            public_key: PublicKey::from(&private).to_bytes(),
            server_name: name.clone(),
            short_id,
            cipher_suites: vec![],
            mldsa65_verify: None,
            client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
        })?;
        Ok((
            client,
            RealityServerConfig {
                private_key: private.to_bytes(),
                short_ids: vec![short_id],
                dest: name,
                max_time_diff: Some(60000),
                min_client_version: None,
                max_client_version: None,
                cipher_suites: vec![],
                mldsa65_seed: None,
            },
        ))
    }

    #[test]
    fn dirtls_restores_hello_and_rejects_modification() -> Result<()> {
        let (mut client, server) = pair()?;
        let private = StaticSecret::from(server.private_key);
        let mut original = vec![];
        client.write_tls(&mut original)?;
        let identity = Identity::new(
            "relay.example".into(),
            uuid::Uuid::from_bytes(rand::random()).to_string(),
            uuid::Uuid::from_bytes(rand::random()).to_string(),
        )?;
        let tags = HashMap::from([(identity.user, 0)]);
        let mut sealed =
            identity.seal(&original, "test.example", 8443, &PublicKey::from(&private))?;
        let opened = identity.open(&sealed, &private, &tags)?;
        assert!(opened.original == original);
        assert_eq!((opened.host.as_str(), opened.port), ("test.example", 8443));
        assert!(identity.open(&sealed, &private, &HashMap::new()).is_err());
        sealed[12] ^= 1;
        assert!(identity.open(&sealed, &private, &tags).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reality_records_and_vision_survive_fragmented_streams() -> Result<()> {
        let (client, config) = pair()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let socket = TcpStream::connect(listener.local_addr()?).await?;
        let (mut peer, _) = listener.accept().await?;
        let id: Id = rand::random();
        let serve = async {
            let hello = record(&mut peer).await?;
            let mut wrong = config.clone();
            wrong.short_ids[0][0] ^= 1;
            assert!(
                RealityServerConnection::new(wrong)?
                    .validate_client_hello(&hello)
                    .is_err()
            );
            let mut server = RealityServerConnection::new(config)?;
            server.validate_client_hello(&hello)?;
            server.build_server_response(vec![])?;
            let stream = Connection::Server(server).handshake(peer).await?;
            let mut reader = vision::Reader::new(stream, id, false);
            let mut data = Vec::new();
            while let Some(chunk) = reader.read().await? {
                data.extend(chunk);
            }
            Ok::<_, anyhow::Error>(data)
        };
        let payload = vec![42; 131072];
        let send = async {
            let stream = Connection::Client(client).handshake(socket).await?;
            let mut writer = vision::Writer::new(stream, id, Seed::standard());
            writer.send(&payload).await?;
            writer.shutdown().await
        };
        let (received, ()) = timeout(HANDSHAKE, async { tokio::try_join!(serve, send) }).await??;
        assert!(received == payload);
        Ok(())
    }
    #[tokio::test]
    async fn fragmented_server_hello_requires_tls13() -> Result<()> {
        let mut handshake = vec![2, 0, 0, 46, 3, 3];
        handshake.extend([0; 32]);
        handshake.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut records = Vec::new();
        for part in handshake.chunks(3) {
            records.extend([22, 3, 3, 0, part.len() as u8]);
            records.extend_from_slice(part);
        }
        assert_eq!(server_hello(&mut records.as_slice()).await?, records);
        records.pop();
        assert!(server_hello(&mut records.as_slice()).await.is_err());
        records.push(3);
        assert!(server_hello(&mut records.as_slice()).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn read_initial_reassembles_fragmented_client_hello() -> Result<()> {
        let (mut client, _) = pair()?;
        let mut original = Vec::new();
        client.write_tls(&mut original)?;
        let handshake = &original[5..];

        // 1. Split the ClientHello into two TLS handshake records.
        let split = handshake.len() / 2;
        let mut wire = Vec::new();
        wire.extend_from_slice(&[22, 3, 1]);
        wire.extend_from_slice(&(split as u16).to_be_bytes());
        wire.extend_from_slice(&handshake[..split]);
        wire.extend_from_slice(&[22, 3, 3]);
        wire.extend_from_slice(&((handshake.len() - split) as u16).to_be_bytes());
        wire.extend_from_slice(&handshake[split..]);

        let parsed = read_initial_from(&mut wire.as_slice()).await?;
        assert_eq!(parsed.raw, wire);
        assert_eq!(parsed.client_hello.as_deref(), Some(original.as_slice()));

        // 2. Split inside the 4-byte TLS handshake header (after byte 2).
        let mut split_hdr = Vec::new();
        split_hdr.extend_from_slice(&[22, 3, 1, 0, 2]);
        split_hdr.extend_from_slice(&handshake[..2]);
        split_hdr.extend_from_slice(&[22, 3, 3]);
        split_hdr.extend_from_slice(&((handshake.len() - 2) as u16).to_be_bytes());
        split_hdr.extend_from_slice(&handshake[2..]);

        let parsed_hdr = read_initial_from(&mut split_hdr.as_slice()).await?;
        assert_eq!(parsed_hdr.raw, split_hdr);
        assert_eq!(
            parsed_hdr.client_hello.as_deref(),
            Some(original.as_slice())
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_initial_preserves_raw_on_truncated_or_plaintext() -> Result<()> {
        let (mut client, _) = pair()?;
        let mut original = Vec::new();
        client.write_tls(&mut original)?;
        let handshake = &original[5..];
        let first_len = handshake.len() / 2;
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&[22, 3, 1]);
        truncated.extend_from_slice(&(first_len as u16).to_be_bytes());
        truncated.extend_from_slice(&handshake[..first_len]);

        let parsed_truncated = read_initial_from(&mut truncated.as_slice()).await?;
        assert_eq!(parsed_truncated.raw, truncated);
        assert!(parsed_truncated.client_hello.is_none());

        let http = b"GET / HTTP/1.1\r\n";
        let parsed_http = read_initial_from(&mut http.as_slice()).await?;
        assert_eq!(parsed_http.raw, &http[..5]);
        assert!(parsed_http.client_hello.is_none());
        Ok(())
    }

    #[test]
    fn split_client_hello_slices_leading_record_and_trailing_bytes() -> Result<()> {
        let (mut client, _) = pair()?;
        let mut hello = Vec::new();
        client.write_tls(&mut hello)?;

        // Exact single record
        assert_eq!(split_client_hello(&hello), (hello.as_slice(), &[][..]));

        // Single record + trailing CCS and application data
        let trailing = [20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 4, 1, 2, 3, 4];
        let mut combined = hello.clone();
        combined.extend_from_slice(&trailing);
        assert_eq!(
            split_client_hello(&combined),
            (hello.as_slice(), trailing.as_slice())
        );

        // Truncated record -> not sliced
        let truncated = &hello[..hello.len() - 1];
        assert_eq!(split_client_hello(truncated), (truncated, &[][..]));

        // Non-TLS or oversized record -> not sliced
        let non_tls = b"GET / HTTP/1.1\r\n";
        assert_eq!(split_client_hello(non_tls), (non_tls.as_slice(), &[][..]));
        let mut oversized = vec![22, 3, 3, 0x40, 0x01]; // 16385 > 16384
        oversized.extend(vec![0u8; 16390]);
        assert_eq!(
            split_client_hello(&oversized),
            (oversized.as_slice(), &[][..])
        );
        Ok(())
    }

    #[test]
    fn server_flight1_complete_boundaries() {
        let mut sh = vec![22, 3, 3];
        sh.extend_from_slice(&1210u16.to_be_bytes());
        sh.extend(vec![2; 1210]);
        assert!(!server_flight1_complete(&sh));

        let mut with_partial_app = sh.clone();
        with_partial_app.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        with_partial_app.extend_from_slice(&[23, 3, 3]);
        with_partial_app.extend_from_slice(&4129u16.to_be_bytes());
        with_partial_app.extend(vec![0xaa; 2974]);
        assert!(!server_flight1_complete(&with_partial_app));

        let mut complete = with_partial_app;
        complete.extend(vec![0xaa; 4129 - 2974]);
        assert!(server_flight1_complete(&complete));

        let mut invalid = sh;
        invalid.extend_from_slice(&[99, 3, 3, 0, 1, 1]);
        assert!(server_flight1_complete(&invalid));
    }

    #[tokio::test]
    async fn probe_and_coalesce_large_server_flight1() -> Result<()> {
        let (mut writer, mut reader) = duplex(32768);
        let mut flight1 = Vec::with_capacity(5355);
        // 1215B ServerHello (5 + 1210; body: type=2 + len=1206 + TLS1.2 ver + random + sid(0) + cs + comp + exts(supported_versions 0x0304))
        let mut sh_body = vec![3, 3];
        sh_body.extend_from_slice(&[0x11; 32]);
        sh_body.push(0); // sid len = 0
        sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
        sh_body.push(0); // compression
        // Extensions totaling 1166 bytes -> body = 2+32+1+2+1+2+1166 = 1206 bytes
        let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let ks_len = 1166 - exts.len() - 4;
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(ks_len as u16).to_be_bytes());
        exts.resize(1166, 0);
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);
        assert_eq!(sh_body.len(), 1206);
        flight1.extend_from_slice(&[22, 3, 3]);
        flight1.extend_from_slice(&1210u16.to_be_bytes());
        flight1.push(2);
        flight1.extend_from_slice(&1206u32.to_be_bytes()[1..]);
        flight1.extend_from_slice(&sh_body);
        // 6B CCS
        flight1.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        // 4134B ct=23 (5 + 4129)
        flight1.extend_from_slice(&[23, 3, 3]);
        flight1.extend_from_slice(&4129u16.to_be_bytes());
        flight1.extend(vec![0x5a; 4129]);
        assert_eq!(flight1.len(), 5355);

        let expected = flight1.clone();
        tokio::spawn(async move {
            writer.write_all(&flight1[..4200]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
            writer.write_all(&flight1[4200..]).await.unwrap();
        });

        let (mut got, kind) = read_probe_server_hello(&mut reader, Duration::from_secs(2)).await;
        assert_eq!(kind, guard::Kind::Tls13);
        finish_server_flight1(&mut reader, &mut got).await;
        assert_eq!(got.len(), 5355);
        assert_eq!(got, expected);
        Ok(())
    }
}
