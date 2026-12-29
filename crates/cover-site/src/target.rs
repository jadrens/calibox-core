//! HTTP origin and fallback target parsing and dialing (`host:port`, loopback port, or Unix socket).

use crate::proxy_protocol;
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use std::path::PathBuf;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl TargetAddr {
    pub fn parse(raw: &str) -> Result<Self> {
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
        let inner = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        if let Some(v6) = inner {
            ensure!(
                v6.parse::<std::net::Ipv6Addr>().is_ok(),
                "invalid fallback target"
            );
        } else {
            ensure!(
                !host.is_empty() && !host.contains([':', '[', ']', ' ']),
                "invalid fallback target"
            );
        }
        ensure!(
            port.parse::<u16>().is_ok_and(|p| p > 0),
            "invalid fallback target"
        );
        Ok(Self::Tcp(trimmed.to_string()))
    }
}

pub enum TargetStream {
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

pub async fn connect_target(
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
