use crate::{guard, probe::Guards};
use anyhow::Result;
use calibox_transport::{Handler, Stream};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, copy_buf},
    net::TcpStream,
    time::timeout,
};

pub(crate) const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DRAIN_LIMIT: usize = 256 * 1024;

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

/// Drops the first bytes written to it.
pub(crate) struct SkipStart<S> {
    inner: S,
    left: usize,
}

impl<S> SkipStart<S> {
    pub(crate) fn new(inner: S, left: usize) -> Self {
        Self { inner, left }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SkipStart<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SkipStart<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let skipped = self.left.min(data.len());
        if skipped > 0 {
            self.left -= skipped;
            return Poll::Ready(Ok(skipped));
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Ends a connection that will not be relayed. Dropping it while the peer is
/// still sending makes the kernel answer with a bare RST, so what arrives
/// after our FIN is read and discarded, up to a fixed time and size.
pub(crate) async fn close_gracefully(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    let _ = timeout(DRAIN_TIMEOUT, async {
        stream.shutdown().await?;
        let mut data = vec![0; 8192];
        let mut left = DRAIN_LIMIT;
        while left > 0 {
            let n = stream.read(&mut data).await?;
            if n == 0 {
                break;
            }
            left = left.saturating_sub(n);
        }
        std::io::Result::Ok(())
    })
    .await;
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

pub(crate) async fn relay_tls(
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
pub(crate) async fn prefix(input: &mut (impl AsyncRead + Unpin), data: &mut Vec<u8>) -> Result<()> {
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
pub(crate) fn split_client_hello(original: &[u8]) -> (&[u8], &[u8]) {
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

pub(crate) fn is_upstream_reset_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

pub(crate) fn observe_splice_verdict(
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
pub(crate) async fn read_tcp_ref(socket: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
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
pub(crate) async fn write_all_tcp_ref(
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
pub(crate) async fn copy_tcp_ref(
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
pub(crate) struct MeteredTcp<'a> {
    inner: TcpStream,
    meter: Option<&'a dyn calibox_transport::splice::Meter>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a> MeteredTcp<'a> {
    pub(crate) fn new(
        inner: TcpStream,
        meter: Option<&'a dyn calibox_transport::splice::Meter>,
    ) -> Self {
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
impl AsyncWrite for MeteredTcp<'_> {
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
