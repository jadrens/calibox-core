//! Transparent fallback target dialing, route selection, and rate-limited relay.

use crate::proxy_protocol;
use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TargetAddr {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl TargetAddr {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        ensure!(!trimmed.is_empty(), "empty fallback target");
        #[cfg(unix)]
        if trimmed.starts_with('/') {
            return Ok(Self::Unix(PathBuf::from(trimmed)));
        }
        if let Ok(port) = trimmed.parse::<u16>() {
            ensure!(port > 0, "invalid fallback target port");
            return Ok(Self::Tcp(format!("127.0.0.1:{port}")));
        }
        let (host, port) = trimmed
            .rsplit_once(':')
            .context("expected fallback target host:port, port, or unix socket path")?;
        ensure!(
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0),
            "invalid fallback target"
        );
        Ok(Self::Tcp(trimmed.to_string()))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RateLimit {
    pub(crate) after_bytes: u64,
    pub(crate) bytes_per_sec: u64,
    pub(crate) burst_bytes_per_sec: u64,
}

impl RateLimit {
    pub(crate) fn effective(self) -> Option<Self> {
        if self.bytes_per_sec == 0 {
            return None;
        }
        Some(Self {
            after_bytes: self.after_bytes,
            bytes_per_sec: self.bytes_per_sec,
            burst_bytes_per_sec: if self.burst_bytes_per_sec == 0 {
                self.bytes_per_sec
            } else {
                self.burst_bytes_per_sec
            },
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FallbackRule {
    pub(crate) name: Option<String>,
    pub(crate) alpn: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) dest: TargetAddr,
    pub(crate) xver: u8,
}

pub(crate) enum TargetStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for TargetStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TargetStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn connect_target(
    target: &TargetAddr,
    xver: u8,
    source: SocketAddr,
    local: SocketAddr,
) -> Result<TargetStream> {
    let mut stream = match target {
        TargetAddr::Tcp(addr) => {
            let tcp = calibox_transport::net::connect(addr.as_str()).await?;
            let _ = tcp.set_nodelay(true);
            TargetStream::Tcp(tcp)
        }
        #[cfg(unix)]
        TargetAddr::Unix(path) => TargetStream::Unix(tokio::net::UnixStream::connect(path).await?),
    };
    if xver > 0 {
        let header = proxy_protocol::encode(xver, source, local)?;
        stream.write_all(&header).await?;
    }
    Ok(stream)
}

/// Select a TLS/REALITY-layer fallback target.
///
/// If a fallback rule explicitly matches the client's SNI (with no ALPN/path
/// restriction), that rule overrides the default REALITY `target` and `xver`.
/// Otherwise, unauthorized traffic transparently falls back to `default_target`
/// with `default_xver`.
pub(crate) fn select_tls_target<'a>(
    fallbacks: &'a [FallbackRule],
    sni: Option<&str>,
    default_target: &'a TargetAddr,
    default_xver: u8,
) -> (&'a TargetAddr, u8) {
    if let Some(sni) = sni {
        let sni = sni.to_ascii_lowercase();
        if let Some(rule) = fallbacks.iter().find(|r| {
            r.alpn.is_none() && r.path.is_none() && r.name.as_deref() == Some(sni.as_str())
        }) {
            return (&rule.dest, rule.xver);
        }
    }
    (default_target, default_xver)
}

/// Extract HTTP/1.x request path from the first bytes of a plaintext stream.
pub(crate) fn extract_http_path(data: &[u8]) -> Option<&str> {
    let line_end = data.iter().position(|&b| b == b'\r' || b == b'\n')?;
    let line = std::str::from_utf8(&data[..line_end]).ok()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !path.starts_with('/')
        || !version.starts_with("HTTP/")
    {
        return None;
    }
    Some(path)
}

/// Select a VLESS-layer fallback rule by `(name, alpn, path)` specificity.
pub(crate) fn select_vless_fallback<'a>(
    fallbacks: &'a [FallbackRule],
    sni: Option<&str>,
    alpn: Option<&str>,
    first_bytes: &[u8],
) -> Option<(&'a TargetAddr, u8)> {
    let sni_lower = sni.map(|s| s.to_ascii_lowercase());
    let path = extract_http_path(first_bytes);
    let mut best: Option<((u8, u8, usize), &'a FallbackRule)> = None;

    for rule in fallbacks {
        let name_rank = match (&rule.name, sni_lower.as_deref()) {
            (Some(want), Some(got)) if want == got => 1u8,
            (None, _) => 0u8,
            _ => continue,
        };
        let alpn_rank = match (&rule.alpn, alpn) {
            (Some(want), Some(got)) if want == got => 1u8,
            (None, _) => 0u8,
            _ => continue,
        };
        let path_rank = match (&rule.path, path) {
            (Some(prefix), Some(got)) if got.starts_with(prefix.as_str()) => prefix.len(),
            (None, _) => 0usize,
            _ => continue,
        };
        let rank = (name_rank, alpn_rank, path_rank);
        if best.is_none_or(|(prev, _)| rank > prev) {
            best = Some((rank, rule));
        }
    }

    best.map(|(_, rule)| (&rule.dest, rule.xver))
}

async fn copy_limited(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    limit: Option<RateLimit>,
    already_sent: u64,
) -> io::Result<u64> {
    let Some(limit) = limit.and_then(RateLimit::effective) else {
        let n = tokio::io::copy(reader, writer).await?;
        let _ = writer.shutdown().await;
        return Ok(n);
    };

    let rate = limit.bytes_per_sec as f64;
    let burst = limit.burst_bytes_per_sec as f64;
    let chunk_cap = (limit.burst_bytes_per_sec.clamp(1024, 16384)) as usize;
    let mut buf = vec![0u8; chunk_cap];
    let mut total = already_sent;
    let mut copied = 0u64;
    let mut tokens = burst;
    let mut last = Instant::now();
    let mut limiting = total >= limit.after_bytes;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(copied);
        }

        let prev_total = total;
        total = total.saturating_add(n as u64);
        copied += n as u64;

        let chargeable = if total <= limit.after_bytes {
            0u64
        } else if !limiting {
            limiting = true;
            last = Instant::now();
            tokens = burst;
            total - limit.after_bytes.max(prev_total)
        } else {
            n as u64
        };

        if chargeable > 0 {
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            tokens = (tokens + elapsed * rate).min(burst);
            last = now;

            let cost = chargeable as f64;
            if cost > tokens {
                let wait_secs = (cost - tokens) / rate;
                tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
                tokens = 0.0;
                last = Instant::now();
            } else {
                tokens -= cost;
            }
        }

        writer.write_all(&buf[..n]).await?;
    }
}

/// Transparently forward an unauthorized or fallback connection to `target`,
/// prepending any configured PROXY protocol header and replaying `initial` bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay(
    client: impl AsyncRead + AsyncWrite + Unpin,
    target: &TargetAddr,
    xver: u8,
    source: SocketAddr,
    local: SocketAddr,
    initial: &[u8],
    upload_limit: Option<RateLimit>,
    download_limit: Option<RateLimit>,
) -> Result<()> {
    let mut upstream = connect_target(target, xver, source, local).await?;
    if !initial.is_empty() {
        upstream.write_all(initial).await?;
        upstream.flush().await?;
    }
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut up_read, mut up_write) = tokio::io::split(upstream);

    let up = copy_limited(
        &mut client_read,
        &mut up_write,
        upload_limit,
        initial.len() as u64,
    );
    let down = copy_limited(&mut up_read, &mut client_write, download_limit, 0);
    let _ = tokio::try_join!(up, down)?;
    Ok(())
}
