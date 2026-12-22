use tokio::io::{AsyncRead, AsyncWrite};

pub(crate) struct RetryableApp<'a, S> {
    inner: &'a mut S,
    pub(crate) sent: Vec<u8>,
    pub(crate) delivered_down: bool,
    pub(crate) retryable: bool,
}

impl<'a, S> RetryableApp<'a, S> {
    pub(crate) fn new(inner: &'a mut S) -> Self {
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
pub(crate) struct NoopMeter;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl calibox_transport::splice::Meter for NoopMeter {
    fn upload(&self, _bytes: usize) {}
    fn download(&self, _bytes: usize) {}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) static NOOP_METER: NoopMeter = NoopMeter;
