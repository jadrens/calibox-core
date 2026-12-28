//! Transparent fallback target dialing, route selection, and rate-limited relay.

use crate::proxy_protocol;
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use std::path::PathBuf;
use std::{
    io,
    net::SocketAddr,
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
    pub(crate) rxcap: Option<RateLimit>,
    pub(crate) txcap: Option<RateLimit>,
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
            calibox_transport::net::apply_tcp_stream_options(&tcp);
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
/// Only rules with an explicit `name` (with no ALPN/path restriction) override
/// the default REALITY `target` and `xver` for unauthenticated TLS ClientHellos.
/// For non-TLS plaintext probes (`!is_tls`), a wildcard rule (`name/alpn/path`
/// all `None`) may still intercept traffic before `default_target`.
pub(crate) fn select_tls_target<'a>(
    fallbacks: &'a [FallbackRule],
    sni: Option<&str>,
    is_tls: bool,
    default_target: &'a TargetAddr,
    default_xver: u8,
) -> (&'a TargetAddr, u8, Option<RateLimit>, Option<RateLimit>) {
    match select_tls_rule(fallbacks, sni, is_tls) {
        Some(rule) => (&rule.dest, rule.xver, rule.rxcap, rule.txcap),
        None => (default_target, default_xver, None, None),
    }
}

/// The rule of [`select_tls_target`] that overrides the default target, if any.
pub(crate) fn select_tls_rule<'a>(
    fallbacks: &'a [FallbackRule],
    sni: Option<&str>,
    is_tls: bool,
) -> Option<&'a FallbackRule> {
    if let Some(sni) = sni {
        let sni = sni.to_ascii_lowercase();
        if let Some(rule) = fallbacks.iter().find(|r| {
            r.alpn.is_none() && r.path.is_none() && r.name.as_deref() == Some(sni.as_str())
        }) {
            return Some(rule);
        }
    }
    if !is_tls {
        return fallbacks
            .iter()
            .find(|r| r.name.is_none() && r.alpn.is_none() && r.path.is_none());
    }
    None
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
    alpns: &[String],
    first_bytes: &[u8],
) -> Option<&'a FallbackRule> {
    let sni_lower = sni.map(|s| s.to_ascii_lowercase());
    let path = extract_http_path(first_bytes);
    let mut best: Option<((u8, u8, usize), &'a FallbackRule)> = None;

    for rule in fallbacks {
        let name_rank = match (&rule.name, sni_lower.as_deref()) {
            (Some(want), Some(got)) if want == got => 1u8,
            (None, _) => 0u8,
            _ => continue,
        };
        let alpn_rank = match &rule.alpn {
            Some(want) if alpns.iter().any(|got| got == want) => 1u8,
            None => 0u8,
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

    best.map(|(_, rule)| rule)
}

async fn copy_limited(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    limit: Option<RateLimit>,
    already_sent: u64,
    activity: &crate::HalfCloseActivity,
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
        activity.touch();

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
    let activity = crate::HalfCloseActivity::new();
    let (mut client_read, mut client_write) =
        tokio::io::split(crate::ActivityIo::new(client, activity.clone()));
    let (mut up_read, mut up_write) =
        tokio::io::split(crate::ActivityIo::new(upstream, activity.clone()));

    let up_activity = activity.clone();
    let down_activity = activity.clone();
    let up = copy_limited(
        &mut client_read,
        &mut up_write,
        upload_limit,
        initial.len() as u64,
        &up_activity,
    );
    let down = copy_limited(
        &mut up_read,
        &mut client_write,
        download_limit,
        0,
        &down_activity,
    );
    crate::join_half_close(up, down, activity).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        name: Option<&str>,
        alpn: Option<&str>,
        path: Option<&str>,
        dest: &str,
    ) -> FallbackRule {
        FallbackRule {
            name: name.map(str::to_owned),
            alpn: alpn.map(str::to_owned),
            path: path.map(str::to_owned),
            dest: TargetAddr::Tcp(dest.to_owned()),
            xver: 0,
            rxcap: None,
            txcap: None,
        }
    }

    #[test]
    fn wildcard_fallback_does_not_preempt_reality_default_target() {
        let default = TargetAddr::Tcp("127.0.0.1:443".into());
        let rules = vec![
            rule(None, None, None, "127.0.0.1:8080"),
            rule(Some("alt.example"), None, None, "127.0.0.1:8443"),
        ];

        let (unknown, _, _, _) =
            select_tls_target(&rules, Some("probe.example"), true, &default, 2);
        assert_eq!(unknown, &default);

        let (matched, _, _, _) = select_tls_target(&rules, Some("alt.example"), true, &default, 2);
        assert_eq!(matched, &TargetAddr::Tcp("127.0.0.1:8443".into()));

        let (plaintext, _, _, _) = select_tls_target(&rules, None, false, &default, 2);
        assert_eq!(plaintext, &TargetAddr::Tcp("127.0.0.1:8080".into()));
    }

    #[test]
    fn vless_fallback_matches_alpn_and_path_specificity() {
        let rules = vec![
            rule(None, None, None, "127.0.0.1:80"),
            rule(None, Some("h2"), None, "127.0.0.1:8002"),
            rule(
                Some("a.example"),
                Some("http/1.1"),
                Some("/ws"),
                "127.0.0.1:8003",
            ),
        ];
        let matched = select_vless_fallback(
            &rules,
            Some("a.example"),
            &["h2".into(), "http/1.1".into()],
            b"GET /ws/chat HTTP/1.1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(matched.dest, TargetAddr::Tcp("127.0.0.1:8003".into()));

        let matched_h2 = select_vless_fallback(
            &rules,
            Some("other.example"),
            &["h2".into()],
            b"PRI * HTTP/2.0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(matched_h2.dest, TargetAddr::Tcp("127.0.0.1:8002".into()));
    }
}
