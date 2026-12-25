use super::{ConnChainsHandle, Meter, TCP_FLUSH_INTERVAL, UDP_FLUSH_INTERVAL};
use calibox_transport::{
    Stream,
    udp::{Association, Datagram},
};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub fn attach_tcp_guard(
    mut stream: Stream,
    guard: Option<Box<dyn Send + Sync>>,
) -> (Stream, ConnChainsHandle) {
    use std::any::Any;
    if let Some(tracked) = (stream.as_mut() as &mut dyn Any).downcast_mut::<Tracked>() {
        let handle = tracked.meter.chains_handle();
        tracked.guard = guard;
        return (stream, handle);
    }
    if let Some(passthrough) = (stream.as_mut() as &mut dyn Any).downcast_mut::<DirectPassthrough>()
    {
        passthrough.1 = guard;
        return (stream, ConnChainsHandle::default());
    }
    match guard {
        Some(guard) => (
            Box::new(GuardedStream {
                _guard: guard,
                stream,
            }),
            ConnChainsHandle::default(),
        ),
        None => (stream, ConnChainsHandle::default()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct NoopSpliceMeter;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl calibox_transport::splice::Meter for NoopSpliceMeter {
    #[inline(always)]
    fn upload(&self, _bytes: usize) {}
    #[inline(always)]
    fn download(&self, _bytes: usize) {}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static NOOP_SPLICE_METER: NoopSpliceMeter = NoopSpliceMeter;

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
pub(super) fn direct_tcp(stream: &mut Stream) -> Option<calibox_transport::splice::Direct<'_>> {
    direct_tcp_if(stream, |name| name == "DIRECT")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn direct_tcp_if<F>(
    stream: &mut Stream,
    is_direct: F,
) -> Option<calibox_transport::splice::Direct<'_>>
where
    F: FnOnce(&str) -> bool,
{
    use std::any::Any;
    if (stream.as_ref() as &dyn Any).is::<DirectPassthrough>() {
        let passthrough = (stream.as_mut() as &mut dyn Any).downcast_mut::<DirectPassthrough>()?;
        return Some(calibox_transport::splice::Direct {
            socket: &mut passthrough.0,
            meter: &NOOP_SPLICE_METER,
        });
    }
    let tracked = (stream.as_mut() as &mut dyn Any).downcast_mut::<Tracked>()?;
    if !tracked.meter.matches_outbound(is_direct) {
        return None;
    }
    tracked.flush_up();
    tracked.flush_down();
    // An accounting wrapper must observe and limit every byte. Never unwrap it.
    let socket =
        (tracked.stream.as_mut() as &mut dyn Any).downcast_mut::<tokio::net::TcpStream>()?;
    Some(calibox_transport::splice::Direct {
        socket,
        meter: &tracked.meter,
    })
}

pub(super) struct DirectPassthrough(
    pub(super) tokio::net::TcpStream,
    pub(super) Option<Box<dyn Send + Sync>>,
);

impl AsyncRead for DirectPassthrough {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for DirectPassthrough {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    #[inline(always)]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct GuardedStream {
    _guard: Box<dyn Send + Sync>,
    pub(super) stream: Stream,
}

impl AsyncRead for GuardedStream {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    #[inline(always)]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(super) struct Tracked {
    pub(super) meter: Meter,
    pub(super) stream: Stream,
    pub(super) guard: Option<Box<dyn Send + Sync>>,
    pub(super) flush_bytes: u64,
    pub(super) flush_ops: u16,
    pub(super) pending_up: u64,
    pub(super) pending_down: u64,
    pub(super) pending_up_ops: u16,
    pub(super) pending_down_ops: u16,
    pub(super) last_flush: Instant,
}

impl Tracked {
    #[inline]
    fn flush_up(&mut self) {
        if self.pending_up > 0 {
            let mut rem = self.pending_up;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.upload(chunk);
                rem -= chunk as u64;
            }
            self.pending_up = 0;
        }
        self.pending_up_ops = 0;
        if self.pending_down == 0 {
            self.last_flush = Instant::now();
        }
    }

    #[inline]
    fn flush_down(&mut self) {
        if self.pending_down > 0 {
            let mut rem = self.pending_down;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.download(chunk);
                rem -= chunk as u64;
            }
            self.pending_down = 0;
        }
        self.pending_down_ops = 0;
        if self.pending_up == 0 {
            self.last_flush = Instant::now();
        }
    }

    #[inline]
    fn maybe_flush_interval(&mut self) {
        if (self.pending_up > 0 || self.pending_down > 0)
            && self.last_flush.elapsed() >= TCP_FLUSH_INTERVAL
        {
            self.flush_up();
            self.flush_down();
            self.last_flush = Instant::now();
        }
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.flush_up();
        self.flush_down();
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let old = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                let added = buf.filled().len() - old;
                if added > 0 {
                    self.pending_down = self.pending_down.saturating_add(added as u64);
                    self.pending_down_ops = self.pending_down_ops.saturating_add(1);
                    if self.pending_down >= self.flush_bytes
                        || self.pending_down_ops >= self.flush_ops
                    {
                        self.flush_down();
                    }
                    self.maybe_flush_interval();
                } else {
                    self.flush_down();
                    self.maybe_flush_interval();
                }
            }
            Poll::Pending => {
                self.flush_down();
                self.maybe_flush_interval();
            }
            Poll::Ready(Err(_)) => {
                self.flush_up();
                self.flush_down();
            }
        }
        result
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        match &result {
            Poll::Ready(Ok(n)) => {
                if *n > 0 {
                    self.pending_up = self.pending_up.saturating_add(*n as u64);
                    self.pending_up_ops = self.pending_up_ops.saturating_add(1);
                    if self.pending_up >= self.flush_bytes || self.pending_up_ops >= self.flush_ops
                    {
                        self.flush_up();
                    }
                    self.maybe_flush_interval();
                } else {
                    self.flush_up();
                    self.maybe_flush_interval();
                }
            }
            Poll::Pending => {
                self.flush_up();
                self.maybe_flush_interval();
            }
            Poll::Ready(Err(_)) => {
                self.flush_up();
                self.flush_down();
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_up();
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_up();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(super) struct MeteredUdp {
    session: Association,
    pub(super) meter: Meter,
    pub(super) flush_bytes: u64,
    pub(super) flush_ops: u16,
    pub(super) pending_up: u64,
    pub(super) pending_down: u64,
    pending_ops: u16,
    last_flush: Instant,
}

impl MeteredUdp {
    pub(super) fn new(session: Association, meter: Meter) -> Self {
        let tuning = meter.tuning();
        Self {
            session,
            meter,
            flush_bytes: tuning.udp_flush_bytes,
            flush_ops: tuning.udp_flush_ops,
            pending_up: 0,
            pending_down: 0,
            pending_ops: 0,
            last_flush: Instant::now(),
        }
    }

    #[inline]
    fn flush_pending(&mut self) {
        if self.pending_up == 0 && self.pending_down == 0 && self.pending_ops == 0 {
            return;
        }
        if self.pending_up > 0 {
            let mut rem = self.pending_up;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.upload(chunk);
                rem -= chunk as u64;
            }
            self.pending_up = 0;
        }
        if self.pending_down > 0 {
            let mut rem = self.pending_down;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.download(chunk);
                rem -= chunk as u64;
            }
            self.pending_down = 0;
        }
        self.pending_ops = 0;
        self.last_flush = Instant::now();
    }

    #[inline]
    fn maybe_flush(&mut self) {
        if self.pending_up >= self.flush_bytes
            || self.pending_down >= self.flush_bytes
            || self.pending_ops >= self.flush_ops
            || (self.pending_ops > 0 && self.last_flush.elapsed() >= UDP_FLUSH_INTERVAL)
        {
            self.flush_pending();
        }
    }
}

impl Drop for MeteredUdp {
    fn drop(&mut self) {
        self.flush_pending();
    }
}

#[async_trait::async_trait]
impl Datagram for MeteredUdp {
    fn reply_peer(&self) -> Option<std::net::SocketAddr> {
        self.session.reply_peer()
    }
    async fn send(&mut self, packet: Vec<u8>) -> Result<(), anyhow::Error> {
        let len = packet.len();
        let result = tokio::select! {
            biased;
            _ = self.meter.cancelled() => Err(anyhow::anyhow!("UDP session closed")),
            result = self.session.send(packet) => result,
        };
        if let Err(err) = result {
            self.flush_pending();
            return Err(err);
        }
        self.pending_up = self.pending_up.saturating_add(len as u64);
        self.pending_ops = self.pending_ops.saturating_add(1);
        self.maybe_flush();
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>, anyhow::Error> {
        let result = tokio::select! {
            biased;
            _ = self.meter.cancelled() => Err(anyhow::anyhow!("UDP session closed")),
            result = self.session.recv() => result,
        };
        let packet = match result {
            Ok(packet) => packet,
            Err(err) => {
                self.flush_pending();
                return Err(err);
            }
        };
        self.pending_down = self.pending_down.saturating_add(packet.len() as u64);
        self.pending_ops = self.pending_ops.saturating_add(1);
        self.maybe_flush();
        Ok(packet)
    }
}
