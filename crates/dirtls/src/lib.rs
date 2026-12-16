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
mod tokens;
mod transport;
#[cfg(test)]
mod upgrade_tests;
mod vision;
mod vless;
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
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, copy_bidirectional, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone)]
pub struct Outbound {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
    server: String,
    port: u16,
    public: PublicKey,
    identity: Arc<Identity>,
    id: Id,
    reality: RealityClientConfig,
    seed: Seed,
    udp: bool,
    tfo: bool,
    udp443: bool,
    hybrid: bool,
    fingerprint: Fingerprint,
    encryption: Option<Arc<encryption::ClientInstance>>,
    guards: Arc<Guards>,
    tunnels: Arc<xudp::Pool>,
}
const HANDSHAKE: Duration = Duration::from_secs(8);
const PROBE: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const DIAL: Duration = Duration::from_secs(15);
const TARGET_CACHE_TTL: Duration = Duration::from_secs(300);
const TARGET_CACHE_ERROR_TTL: Duration = Duration::from_secs(30);
const TARGET_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const TARGET_SEPARATE_RECORD_IDLE: Duration = Duration::from_millis(150);
const TARGET_CACHE_MAX_ENTRIES: usize = 64;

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

async fn relay_tls(
    client: &mut TcpStream,
    upstream: &mut Stream,
    _handler: &dyn Handler,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(path) = _handler.direct_tcp(upstream)
        && let Ok(up) = calibox_transport::splice::Pipe::new()
        && let Ok(down) = calibox_transport::splice::Pipe::new()
    {
        tracing::debug!("dirtls TCP splice");
        tokio::try_join!(
            up.copy(client, path.socket, |n| path.meter.upload(n)),
            down.copy(path.socket, client, |n| path.meter.download(n))
        )?;
        return Ok(());
    }
    copy_bidirectional(client, upstream).await?;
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

fn observe_splice_verdict(
    guards: &Guards,
    tracker: &mut guard::Tracker,
    host: &str,
    port: u16,
    data: &[u8],
) -> bool {
    match tracker.feed(data) {
        guard::Verdict::Healthy => {
            guards.breaker.success();
            guards.skip.clear(host, port);
            true
        }
        guard::Verdict::Failed => {
            let now = Instant::now();
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
            false
        }
        guard::Verdict::Open => false,
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct MeteredTcp<'a> {
    inner: TcpStream,
    meter: Option<&'a dyn calibox_transport::splice::Meter>,
}

#[cfg(target_os = "linux")]
impl<'a> MeteredTcp<'a> {
    fn new(inner: TcpStream, meter: Option<&'a dyn calibox_transport::splice::Meter>) -> Self {
        Self { inner, meter }
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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
    /// Raw relay after a spliced TLS 1.3 ServerHello. The client's first
    /// records tell whether the splice produced a working session.
    async fn spliced(
        &self,
        app: tokio::io::DuplexStream,
        upstream: Stream,
        host: &str,
        port: u16,
        trailing: &[u8],
    ) -> Result<()> {
        let guards = &self.guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let (mut app_read, mut app_write) = tokio::io::split(app);
        let (mut up_read, mut up_write) = tokio::io::split(upstream);
        let uplink = async {
            if !trailing.is_empty() {
                observe_splice_verdict(guards, &mut tracker, host, port, trailing);
                up_write.write_all(trailing).await?;
            }
            let mut data = vec![0; 16384];
            loop {
                let n = app_read.read(&mut data).await?;
                if n == 0 {
                    break;
                }
                observe_splice_verdict(guards, &mut tracker, host, port, &data[..n]);
                up_write.write_all(&data[..n]).await?;
            }
            up_write.shutdown().await
        };
        let downlink = async {
            tokio::io::copy(&mut up_read, &mut app_write).await?;
            app_write.shutdown().await
        };
        let result = tokio::try_join!(uplink, downlink);
        if tracker.early_close(Instant::now()) {
            guards.skip.mark_early_close(host, port, Instant::now());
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

    async fn dial_tcp(&self) -> Result<TcpStream> {
        let addresses =
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?;
        let socket =
            calibox_transport::net::connect_with_tfo(addresses.as_slice(), self.tfo).await?;
        socket.set_nodelay(true)?;
        Ok(socket)
    }

    /// Two-phase Linux zero-copy relay after a spliced TLS 1.3 ServerHello:
    /// - Downlink switches immediately to kernel `splice(2)`.
    /// - Uplink observes the first records with `guard::Tracker` in userspace,
    ///   then switches immediately to kernel `splice(2)` once `Verdict::Healthy`.
    #[cfg(target_os = "linux")]
    async fn spliced_tcp(
        &self,
        client: TcpStream,
        upstream: TcpStream,
        host: &str,
        port: u16,
        trailing: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<()> {
        let guards = &self.guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let uplink = async {
            let mut data = vec![0u8; 16384];
            let mut healthy = false;
            if !trailing.is_empty() {
                healthy = observe_splice_verdict(guards, &mut tracker, host, port, trailing);
                write_all_tcp_ref(&upstream, trailing, |written| {
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await?;
            }
            while !healthy {
                let n = read_tcp_ref(&client, &mut data).await?;
                if n == 0 {
                    return calibox_transport::splice::shutdown_write(&upstream);
                }
                healthy = observe_splice_verdict(guards, &mut tracker, host, port, &data[..n]);
                write_all_tcp_ref(&upstream, &data[..n], |written| {
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await?;
            }
            if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client uplink TCP splice");
                pipe.copy(&client, &upstream, |n| {
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            } else {
                copy_tcp_ref(&client, &upstream, |n| {
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            }
        };
        let downlink = async {
            if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client downlink TCP splice");
                pipe.copy(&upstream, &client, |n| {
                    if let Some(m) = meter {
                        m.download(n);
                    }
                })
                .await
            } else {
                copy_tcp_ref(&upstream, &client, |n| {
                    if let Some(m) = meter {
                        m.download(n);
                    }
                })
                .await
            }
        };
        let result = tokio::try_join!(uplink, downlink);
        if tracker.early_close(Instant::now()) {
            guards.skip.mark_early_close(host, port, Instant::now());
        }
        result?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn relay_tcp_direct(
        &self,
        mut client: TcpStream,
        mut upstream: TcpStream,
        flow: Flow,
        initial: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<()> {
        let mut original = initial.to_vec();
        // Server-first, plaintext, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.port)
            || self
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
        let guards = &self.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip = self.encryption.is_some()
            || legacy
            || guards.skip.lookup(host, port, now).is_some()
            || guards.breaker.is_open(now);
        let (hello_part, trailing) = split_client_hello(&original);
        if !skip && let Ok(sealed) = self.identity.mask(hello_part, host, port, &self.public) {
            upstream.write_all(&sealed.record).await?;
            let mut response = Vec::new();
            let kind = timeout(PROBE, async {
                let mut data = [0; 4096];
                loop {
                    let kind = guard::classify(&response);
                    if kind != guard::Kind::Incomplete || response.len() > 16389 {
                        return kind;
                    }
                    match upstream.read(&mut data).await {
                        Ok(n) if n > 0 => response.extend_from_slice(&data[..n]),
                        _ => return guard::Kind::Incomplete,
                    }
                }
            })
            .await
            .unwrap_or(guard::Kind::Incomplete);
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
                            self.seed.clone(),
                            true,
                            trailing,
                        )
                        .await
                    }
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = self.dial().await?;
                        let stream =
                            timeout(HANDSHAKE, self.fallback(upstream, Some(&flow))).await??;
                        if let Some(m) = meter
                            && !original.is_empty()
                        {
                            m.upload(original.len());
                        }
                        vless::relay(
                            stream,
                            MeteredTcp::new(client, meter),
                            self.id,
                            self.seed.clone(),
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
            upstream = self.dial_tcp().await?;
        }
        let direct =
            self.encryption.is_none() && guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = timeout(HANDSHAKE, self.fallback(Box::new(upstream), Some(&flow))).await??;
        tracing::debug!("dirtls REALITY fallback negotiated");
        if let Some(m) = meter
            && !original.is_empty()
        {
            m.upload(original.len());
        }
        vless::relay(
            stream,
            MeteredTcp::new(client, meter),
            self.id,
            self.seed.clone(),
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
    async fn fallback(&self, socket: Stream, tcp: Option<&Flow>) -> Result<vless::VlessStream> {
        let conn = Connection::Client(RealityClientConnection::with_fingerprint(
            self.reality.clone(),
            self.hybrid,
            self.fingerprint,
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
        let mut original = Vec::new();
        // Server-first, plaintext, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.port)
            || self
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
        let guards = &self.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip = self.encryption.is_some()
            || legacy
            || guards.skip.lookup(host, port, now).is_some()
            || guards.breaker.is_open(now);
        let (hello_part, trailing) = split_client_hello(&original);
        if !skip && let Ok(sealed) = self.identity.mask(hello_part, host, port, &self.public) {
            upstream.write_all(&sealed.record).await?;
            let mut response = Vec::new();
            let kind = timeout(PROBE, async {
                let mut data = [0; 4096];
                loop {
                    let kind = guard::classify(&response);
                    if kind != guard::Kind::Incomplete || response.len() > 16389 {
                        return kind;
                    }
                    match upstream.read(&mut data).await {
                        Ok(n) if n > 0 => response.extend_from_slice(&data[..n]),
                        _ => return guard::Kind::Incomplete,
                    }
                }
            })
            .await
            .unwrap_or(guard::Kind::Incomplete);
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
                        vless::upgraded(stream, app, id, self.seed, true, trailing).await
                    }
                    // Like the fork: start over with a plain REALITY
                    // connection and the original ClientHello.
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = self.dial().await?;
                        let stream =
                            timeout(HANDSHAKE, self.fallback(upstream, Some(&flow))).await??;
                        vless::relay(stream, app, self.id, self.seed, true, direct, &original).await
                    }
                };
            }
            if kind == guard::Kind::Tls13 {
                tracing::debug!("dirtls splice negotiated");
                app.write_all(&response).await?;
                return self.spliced(app, upstream, host, port, trailing).await;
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
            upstream = self.dial().await?;
        }
        let direct =
            self.encryption.is_none() && guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = timeout(HANDSHAKE, self.fallback(upstream, Some(&flow))).await??;
        tracing::debug!("dirtls REALITY fallback negotiated");
        vless::relay(stream, app, self.id, self.seed, true, direct, &original).await
    }
}
#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let upstream = self.dial().await?;
        let (app, transport) = duplex(32768);
        let node = self.clone();
        tokio::spawn(async move {
            if let Err(error) = node.relay(transport, upstream, flow).await {
                tracing::debug!(%error,"dirtls outbound ended");
            }
        });
        Ok(Box::new(app))
    }
    #[cfg(target_os = "linux")]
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
                .run_until_cancelled(copy_bidirectional(&mut client, &mut upstream))
                .await
                .transpose()?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    async fn relay_direct_tcp(
        &self,
        mut client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<TcpStream>> {
        if self.dialer.is_some() {
            return Ok(Some(client));
        }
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
        self.relay_tcp_direct(client, upstream, flow, prefix, meter)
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
}

pub struct Server {
    identity: Identity,
    private: StaticSecret,
    recent: Mutex<HashMap<[u8; 32], Instant>>,
    tags: HashMap<[u8; 2], usize>,
    users: HashMap<Id, (usize, Seed)>,
    reality: RealityServerConfig,
    target: fallback::TargetAddr,
    xver: u8,
    fallbacks: Vec<fallback::FallbackRule>,
    limit_fallback_upload: Option<fallback::RateLimit>,
    limit_fallback_download: Option<fallback::RateLimit>,
    decryption: Option<Arc<encryption::ServerInstance>>,
    udp: bool,
    tfo: bool,
    target_templates: TargetTemplateCache,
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
    pub async fn bind(&self, address: SocketAddr) -> Result<TcpListener> {
        if self.tfo {
            return Ok(calibox_transport::net::listen_tfo(address)?);
        }
        Ok(TcpListener::bind(address).await?)
    }

    fn remember(&self, nonce: [u8; 32]) -> Result<()> {
        let mut recent = self.recent.lock().unwrap();
        let window = Duration::from_millis(self.reality.max_time_diff.unwrap_or_default())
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

    fn validate_reality(&self, bytes: &[u8]) -> Result<(RealityServerConnection, String)> {
        let hello = hello::Hello::parse(bytes)?;
        let matched_sni = hello
            .extensions
            .iter()
            .filter(|(kind, _)| *kind == hello::SNI)
            .find_map(|(_, data)| self.identity.matched_cover(data))
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("unexpected REALITY SNI"))?;
        let mut config = self.reality.clone();
        config.dest = matched_sni.clone();
        let mut conn = RealityServerConnection::new(config)?;
        conn.validate_client_hello(bytes)?;
        self.remember(bytes[11..43].try_into()?)?;
        Ok((conn, matched_sni))
    }

    async fn probe_target_template(
        &self,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<bytes::Bytes>> {
        let probe_hello = calibox_reality::probe_client_hello(sni)?;
        let mut target = timeout(
            TARGET_PROBE_TIMEOUT,
            fallback::connect_target(&self.target, self.xver, source, local),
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
        &self,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Vec<bytes::Bytes> {
        let now = Instant::now();
        {
            let entries = self.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let _refresh = self.target_templates.refresh.lock().await;
        let now = Instant::now();
        {
            let entries = self.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let (records, ttl) = match self.probe_target_template(sni, source, local).await {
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
        let mut entries = self.target_templates.entries.lock().unwrap();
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
        &self,
        mut conn: RealityServerConnection,
        matched_sni: &str,
        client: TcpStream,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<transport::Transport> {
        let records = self
            .cached_target_template(matched_sni, source, local)
            .await;
        conn.build_server_response(records)?;
        Connection::Server(conn)
            .handshake(client)
            .await
            .map_err(Into::into)
    }

    async fn accept(
        &self,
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
            if self.decryption.is_none()
                && let Ok(opened) = self.identity.open(hello_bytes, &self.private, &self.tags)
                && self.remember(opened.ephemeral).is_ok()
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
                        let mut response = Vec::new();
                        let kind = timeout(Duration::from_secs(6), async {
                            let mut data = [0; 4096];
                            loop {
                                let kind = guard::classify(&response);
                                if kind != guard::Kind::Incomplete || response.len() > 16389 {
                                    return kind;
                                }
                                match stream.read(&mut data).await {
                                    Ok(n) if n > 0 => response.extend_from_slice(&data[..n]),
                                    _ => return guard::Kind::Incomplete,
                                }
                            }
                        })
                        .await
                        .unwrap_or(guard::Kind::Incomplete);
                        match kind {
                            guard::Kind::Tls13 => {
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

            match self.validate_reality(hello_bytes) {
                Ok((conn, matched_sni)) => {
                    let stream = timeout(
                        HANDSHAKE,
                        self.finish_reality(conn, &matched_sni, client, source, local),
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
                                            #[cfg(target_os = "linux")]
                                            let mut upstream = upstream;
                                            #[cfg(target_os = "linux")]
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
                                        encrypted @ vless::VlessStream::Encrypted(_) => {
                                            vless::relay(
                                                encrypted,
                                                upstream,
                                                id,
                                                seed,
                                                false,
                                                false,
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
                            let Some((dest, xver)) = fallback::select_vless_fallback(
                                &self.fallbacks,
                                Some(&matched_sni),
                                None,
                                &initial,
                            ) else {
                                anyhow::bail!("no matching VLESS fallback");
                            };
                            fallback::relay(
                                stream,
                                dest,
                                xver,
                                source,
                                local,
                                &initial,
                                self.limit_fallback_upload,
                                self.limit_fallback_download,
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
        let (dest, xver) =
            fallback::select_tls_target(&self.fallbacks, sni.as_deref(), &self.target, self.xver);
        fallback::relay(
            client,
            dest,
            xver,
            source,
            local,
            &initial.raw,
            self.limit_fallback_upload,
            self.limit_fallback_download,
        )
        .await
    }
    pub async fn serve(
        self,
        listener: TcpListener,
        name: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let server = Arc::new(self);
        let limit = Arc::new(tokio::sync::Semaphore::new(1024));
        loop {
            let permit = limit.clone().acquire_owned().await?;
            let (client, source) = calibox_transport::net::accept(&listener).await?;
            let server = server.clone();
            let handler = handler.clone();
            let name = name.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = server.accept(client, source, name, handler).await {
                    tracing::debug!(%error,"dirtls inbound ended");
                }
            });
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
}
