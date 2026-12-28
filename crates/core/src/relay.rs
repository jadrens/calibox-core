//! Fair, low-allocation bidirectional stream relay with AEAD-aligned thread-local buffer reuse.
use std::{
    cell::RefCell,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const AEAD_MAX_PACKET: usize = 0x3FFF;
pub const DEFAULT_RELAY_BUF: usize = AEAD_MAX_PACKET * 8;

const POOL_BUF_CAP: usize = DEFAULT_RELAY_BUF;
const LOCAL_POOL_MAX: usize = 8;
const MAX_BATCHES_PER_TURN: usize = 8;
const ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

thread_local! {
    static RELAY_BUF_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
pub fn aligned_relay_size(requested: usize) -> usize {
    if requested >= 64 * 1024 {
        DEFAULT_RELAY_BUF
    } else if requested >= AEAD_MAX_PACKET {
        (requested / AEAD_MAX_PACKET) * AEAD_MAX_PACKET
    } else {
        requested.max(1024)
    }
}

#[inline]
pub(crate) fn checkout_buf(limit: usize) -> Box<[u8]> {
    if let Some(buf) = RELAY_BUF_POOL
        .try_with(|pool| {
            let mut pool = pool.borrow_mut();
            let idx = pool.iter().rposition(|b| b.len() >= limit)?;
            Some(pool.swap_remove(idx))
        })
        .ok()
        .flatten()
    {
        return buf;
    }
    let alloc_len = if limit > 32 * 1024 {
        POOL_BUF_CAP.max(limit)
    } else {
        limit
    };
    vec![0u8; alloc_len].into_boxed_slice()
}

#[inline]
pub(crate) fn checkin_buf(buf: Box<[u8]>) {
    if buf.len() >= 1024 {
        let _ = RELAY_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < LOCAL_POOL_MAX {
                pool.push(buf);
            } else if let Some(idx) = pool.iter().position(|b| b.len() < buf.len()) {
                pool[idx] = buf;
            }
        });
    }
}

struct Direction {
    buf: Option<Box<[u8]>>,
    pos: usize,
    cap: usize,
    limit: usize,
    need_flush: bool,
    pending_read_err: Option<io::Error>,
    read_eof: bool,
    done: bool,
    transferred: u64,
}

impl Direction {
    fn new(requested_size: usize) -> Self {
        Self {
            buf: None,
            pos: 0,
            cap: 0,
            limit: aligned_relay_size(requested_size),
            need_flush: false,
            pending_read_err: None,
            read_eof: false,
            done: false,
            transferred: 0,
        }
    }

    #[inline]
    fn has_buffered_output(&self) -> bool {
        self.pos < self.cap || self.need_flush
    }

    fn poll_drain_buffered<W>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin + ?Sized,
    {
        while self.pos < self.cap {
            let slice = &self.buf.as_ref().expect("buffer present")[self.pos..self.cap];
            match Pin::new(&mut *writer).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pos += n;
                    self.transferred += n as u64;
                    self.need_flush = true;
                }
            }
        }
        if self.cap > 0 {
            self.pos = 0;
            self.cap = 0;
            if let Some(buf) = self.buf.take() {
                checkin_buf(buf);
            }
        }
        if self.need_flush {
            ready!(Pin::new(&mut *writer).poll_flush(cx))?;
            self.need_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<bool>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        if self.done {
            return Poll::Ready(Ok(true));
        }

        let mut batches = 0usize;
        loop {
            while self.pos < self.cap {
                let slice = &self.buf.as_ref().expect("buffer present")[self.pos..self.cap];
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.transferred += n as u64;
                        self.need_flush = true;
                    }
                }
            }

            if self.pending_read_err.is_some() {
                if let Some(buf) = self.buf.take() {
                    checkin_buf(buf);
                }
                if self.need_flush {
                    ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                    self.need_flush = false;
                }
                return Poll::Ready(Err(self
                    .pending_read_err
                    .take()
                    .expect("pending_read_err checked")));
            }

            if self.cap > 0 {
                self.pos = 0;
                self.cap = 0;
                batches += 1;
                if batches >= MAX_BATCHES_PER_TURN {
                    if let Some(buf) = self.buf.take() {
                        checkin_buf(buf);
                    }
                    if self.need_flush {
                        ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                        self.need_flush = false;
                    }
                    return Poll::Ready(Ok(false));
                }
            }

            if self.read_eof {
                if let Some(buf) = self.buf.take() {
                    checkin_buf(buf);
                }
                if self.need_flush {
                    ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                    self.need_flush = false;
                }
                ready!(Pin::new(&mut *writer).poll_shutdown(cx))?;
                self.done = true;
                return Poll::Ready(Ok(true));
            }

            let mut buf = match self.buf.take() {
                Some(existing) => existing,
                None => checkout_buf(self.limit),
            };
            let mut rbuf = ReadBuf::new(&mut buf[..self.limit]);
            match Pin::new(&mut *reader).poll_read(cx, &mut rbuf) {
                Poll::Pending => {
                    checkin_buf(buf);
                    if self.need_flush {
                        ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                        self.need_flush = false;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    self.buf = Some(buf);
                    continue;
                }
                Poll::Ready(Err(err)) => {
                    checkin_buf(buf);
                    if self.need_flush {
                        self.pending_read_err = Some(err);
                        ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                        self.need_flush = false;
                        return Poll::Ready(Err(self
                            .pending_read_err
                            .take()
                            .expect("pending_read_err set")));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        checkin_buf(buf);
                        self.read_eof = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        self.buf = Some(buf);
                    }
                }
            }
        }
    }
}

impl Drop for Direction {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            checkin_buf(buf);
        }
    }
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: Direction,
    b_to_a: Direction,
    a_first: bool,
    pending_err: Option<(bool, io::Error, Pin<Box<tokio::time::Sleep>>)>,
}

impl<A, B> Future for CopyBidirectional<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<(u64, u64)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if let Some((a_failed, _, deadline)) = &mut this.pending_err {
            let drain = if *a_failed {
                this.b_to_a.poll_drain_buffered(cx, this.a)
            } else {
                this.a_to_b.poll_drain_buffered(cx, this.b)
            };
            if drain.is_pending() && deadline.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            return Poll::Ready(Err(this.pending_err.take().expect("checked").1));
        }

        this.a_first = !this.a_first;
        let mut capped = false;

        if this.a_first {
            match this.a_to_b.poll_transfer(cx, this.a, this.b) {
                Poll::Ready(Ok(false)) => capped = true,
                Poll::Ready(Err(err)) => {
                    if this.b_to_a.has_buffered_output()
                        && this.b_to_a.poll_drain_buffered(cx, this.a).is_pending()
                    {
                        let mut deadline = Box::pin(tokio::time::sleep(ERROR_DRAIN_TIMEOUT));
                        if deadline.as_mut().poll(cx).is_pending() {
                            this.pending_err = Some((true, err, deadline));
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(true)) | Poll::Pending => {}
            }
            match this.b_to_a.poll_transfer(cx, this.b, this.a) {
                Poll::Ready(Ok(false)) => capped = true,
                Poll::Ready(Err(err)) => {
                    if this.a_to_b.has_buffered_output()
                        && this.a_to_b.poll_drain_buffered(cx, this.b).is_pending()
                    {
                        let mut deadline = Box::pin(tokio::time::sleep(ERROR_DRAIN_TIMEOUT));
                        if deadline.as_mut().poll(cx).is_pending() {
                            this.pending_err = Some((false, err, deadline));
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(true)) | Poll::Pending => {}
            }
        } else {
            match this.b_to_a.poll_transfer(cx, this.b, this.a) {
                Poll::Ready(Ok(false)) => capped = true,
                Poll::Ready(Err(err)) => {
                    if this.a_to_b.has_buffered_output()
                        && this.a_to_b.poll_drain_buffered(cx, this.b).is_pending()
                    {
                        let mut deadline = Box::pin(tokio::time::sleep(ERROR_DRAIN_TIMEOUT));
                        if deadline.as_mut().poll(cx).is_pending() {
                            this.pending_err = Some((false, err, deadline));
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(true)) | Poll::Pending => {}
            }
            match this.a_to_b.poll_transfer(cx, this.a, this.b) {
                Poll::Ready(Ok(false)) => capped = true,
                Poll::Ready(Err(err)) => {
                    if this.b_to_a.has_buffered_output()
                        && this.b_to_a.poll_drain_buffered(cx, this.a).is_pending()
                    {
                        let mut deadline = Box::pin(tokio::time::sleep(ERROR_DRAIN_TIMEOUT));
                        if deadline.as_mut().poll(cx).is_pending() {
                            this.pending_err = Some((true, err, deadline));
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(true)) | Poll::Pending => {}
            }
        }

        if this.a_to_b.done && this.b_to_a.done {
            return Poll::Ready(Ok((this.a_to_b.transferred, this.b_to_a.transferred)));
        }
        if capped {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

pub async fn copy_bidirectional_with_sizes<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b_buf_size: usize,
    b_to_a_buf_size: usize,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectional {
        a,
        b,
        a_to_b: Direction::new(a_to_b_buf_size),
        b_to_a: Direction::new(b_to_a_buf_size),
        a_first: false,
        pending_err: None,
    }
    .await
}

pub struct PrefixedStream<S> {
    inner: S,
    prefix: Box<[u8]>,
    pos: usize,
}

pub type PrefixedTcpStream = PrefixedStream<tokio::net::TcpStream>;

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: impl Into<Box<[u8]>>) -> Self {
        Self {
            inner,
            prefix: prefix.into(),
            pos: 0,
        }
    }

    pub fn boxed(inner: S, prefix: &[u8]) -> crate::Stream
    where
        S: crate::Io,
    {
        if prefix.is_empty() {
            Box::new(inner)
        } else {
            Box::new(Self::new(inner, prefix.to_vec().into_boxed_slice()))
        }
    }

    #[inline]
    pub fn pending(&self) -> &[u8] {
        &self.prefix[self.pos..]
    }

    #[inline]
    pub fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.prefix.len());
        if self.pos >= self.prefix.len() {
            self.prefix = Box::default();
            self.pos = 0;
        }
    }

    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn into_parts(self) -> (S, Vec<u8>) {
        (self.inner, self.prefix[self.pos..].to_vec())
    }
}

impl PrefixedStream<crate::Stream> {
    pub fn wrap_stream(stream: crate::Stream, prefix: &[u8]) -> crate::Stream {
        if prefix.is_empty() {
            stream
        } else {
            Box::new(Self::new(stream, prefix.to_vec().into_boxed_slice()))
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rem = &this.prefix[this.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            this.consume(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn take_as<T: crate::Io>(stream: crate::Stream) -> Result<T, crate::Stream> {
    if (stream.as_ref() as &dyn std::any::Any).is::<T>() {
        Ok(*(stream as Box<dyn std::any::Any>)
            .downcast::<T>()
            .expect("checked type"))
    } else {
        Err(stream)
    }
}

pub fn take_raw_tcp(
    stream: crate::Stream,
) -> Result<(tokio::net::TcpStream, Vec<u8>), crate::Stream> {
    let stream = match take_as::<tokio::net::TcpStream>(stream) {
        Ok(tcp) => return Ok((tcp, Vec::new())),
        Err(stream) => stream,
    };
    take_as::<PrefixedTcpStream>(stream).map(PrefixedTcpStream::into_parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ShortWriteStream {
        inner: tokio::io::DuplexStream,
        max_write: usize,
        block_every_other: bool,
        toggle: bool,
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl AsyncRead for ShortWriteStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ShortWriteStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block_every_other {
                self.toggle = !self.toggle;
                if self.toggle {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
            let cap = buf.len().min(self.max_write);
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..cap]))?;
            self.writes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn handles_short_writes_and_half_close() {
        let (mut client, proxy_a) = tokio::io::duplex(256 * 1024);
        let (proxy_b, mut server) = tokio::io::duplex(256 * 1024);
        let writes = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));

        let mut a = ShortWriteStream {
            inner: proxy_a,
            max_write: 137,
            block_every_other: true,
            toggle: false,
            writes: writes.clone(),
            flushes: flushes.clone(),
        };
        let mut b = proxy_b;

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_sizes(&mut a, &mut b, 65536, 65536).await
        });

        let req: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let resp: Vec<u8> = (0..40_000).map(|i| ((i * 7) % 253) as u8).collect();
        let expected_req = req.clone();
        let resp_to_send = resp.clone();

        let srv_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_req);
            server.write_all(&resp_to_send).await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.write_all(&req).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got_resp = Vec::new();
        client.read_to_end(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, resp);

        srv_task.await.unwrap();
        let (up, down) = relay_task.await.unwrap().unwrap();
        assert_eq!(up, req.len() as u64);
        assert_eq!(down, resp.len() as u64);
        assert!(writes.load(Ordering::Relaxed) >= resp.len() / 137);
        assert!(flushes.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test]
    async fn writes_immediately_without_waiting_when_no_more_data() {
        let (mut client, mut proxy_a) = tokio::io::duplex(64 * 1024);
        let (mut proxy_b, mut server) = tokio::io::duplex(64 * 1024);

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_sizes(&mut proxy_a, &mut proxy_b, 65536, 65536).await
        });

        // Send 5 bytes and keep the stream open (no EOF); server must receive all 5 bytes immediately.
        client.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            server.read_exact(&mut got),
        )
        .await
        .expect("relay waited instead of flushing available bytes immediately")
        .unwrap();
        assert_eq!(&got, b"hello");

        server.write_all(b"world").await.unwrap();
        let mut reply = [0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            client.read_exact(&mut reply),
        )
        .await
        .expect("reverse direction waited instead of flushing immediately")
        .unwrap();
        assert_eq!(&reply, b"world");

        drop(client);
        drop(server);
        let _ = relay_task.await;
    }

    struct InfiniteUploadAndControl {
        stop: Arc<AtomicBool>,
        control_tx: tokio::io::DuplexStream,
    }

    impl AsyncRead for InfiniteUploadAndControl {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stop.load(Ordering::Relaxed) {
                return Poll::Ready(Ok(()));
            }
            let n = buf.remaining().min(65536);
            buf.initialize_unfilled_to(n).fill(0xaa);
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for InfiniteUploadAndControl {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.control_tx).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.control_tx).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.control_tx).poll_shutdown(cx)
        }
    }

    struct InfiniteSinkWithProgress {
        progress_rx: tokio::io::DuplexStream,
        sink_bytes: Arc<AtomicUsize>,
    }

    impl AsyncRead for InfiniteSinkWithProgress {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.progress_rx).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for InfiniteSinkWithProgress {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.sink_bytes.fetch_add(buf.len(), Ordering::Relaxed);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn saturated_upload_never_starves_reverse_progress_packets() {
        // Reproduces the strace `ss / up` starvation scenario: `a -> b` never returns
        // Poll::Pending on either read or write, while `b -> a` carries 16-byte progress frames.
        let stop = Arc::new(AtomicBool::new(false));
        let sink_bytes = Arc::new(AtomicUsize::new(0));
        let (ctrl_tx, mut client_ctrl_rx) = tokio::io::duplex(4096);
        let (mut origin_prog_tx, prog_rx) = tokio::io::duplex(4096);

        let mut a = InfiniteUploadAndControl {
            stop: stop.clone(),
            control_tx: ctrl_tx,
        };
        let mut b = InfiniteSinkWithProgress {
            progress_rx: prog_rx,
            sink_bytes: sink_bytes.clone(),
        };

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_sizes(&mut a, &mut b, 65536, 65536).await
        });

        for seq in 1u64..=8 {
            let mut pkt = [0u8; 16];
            pkt[..8].copy_from_slice(&seq.to_le_bytes());
            origin_prog_tx.write_all(&pkt).await.unwrap();
            let mut got = [0u8; 16];
            tokio::time::timeout(
                std::time::Duration::from_millis(250),
                client_ctrl_rx.read_exact(&mut got),
            )
            .await
            .expect("reverse progress packet starved by saturated upload")
            .unwrap();
            assert_eq!(got, pkt);
        }

        stop.store(true, Ordering::Relaxed);
        drop(origin_prog_tx);
        let (up, down) = tokio::time::timeout(std::time::Duration::from_secs(1), relay_task)
            .await
            .expect("relay did not terminate after EOF")
            .unwrap()
            .unwrap();
        assert!(up > 0);
        assert_eq!(down, 8 * 16);
    }

    struct BufferedFlushWriter {
        inner: tokio::io::DuplexStream,
        staged: Vec<u8>,
        stall_first_flush: bool,
    }

    impl AsyncRead for BufferedFlushWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BufferedFlushWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.staged.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.stall_first_flush {
                this.stall_first_flush = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            while !this.staged.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.staged))?;
                this.staged.drain(..n);
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct TailThenResetPeer {
        payload: Vec<u8>,
        sent: bool,
        write_err_on_upload: bool,
    }

    impl AsyncRead for TailThenResetPeer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.sent {
                self.sent = true;
                buf.put_slice(&self.payload);
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "peer reset right after tail packet",
            )))
        }
    }

    impl AsyncWrite for TailThenResetPeer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_err_on_upload {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "upstream closed after sending error reply",
                )));
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn flushes_buffered_writer_before_returning_same_turn_read_reset() {
        let (mut client_rx, proxy_client) = tokio::io::duplex(64 * 1024);
        let mut a = BufferedFlushWriter {
            inner: proxy_client,
            staged: Vec::new(),
            stall_first_flush: true,
        };
        let expected = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nTAIL".to_vec();
        let mut b = TailThenResetPeer {
            payload: expected.clone(),
            sent: false,
            write_err_on_upload: false,
        };

        let err = copy_bidirectional_with_sizes(&mut a, &mut b, 65536, 65536)
            .await
            .expect_err("reset must still surface after flushing tail bytes");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        drop(a);

        let mut got = Vec::new();
        client_rx.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn drains_reverse_buffered_reply_when_upload_fails() {
        let (mut client_side, proxy_client) = tokio::io::duplex(64 * 1024);
        client_side
            .write_all(b"POST /large HTTP/1.1\r\n")
            .await
            .unwrap();

        let mut a = BufferedFlushWriter {
            inner: proxy_client,
            staged: Vec::new(),
            stall_first_flush: true,
        };
        let expected = b"HTTP/1.1 413 Payload Too Large\r\n\r\n".to_vec();
        let mut b = TailThenResetPeer {
            payload: expected.clone(),
            sent: false,
            write_err_on_upload: true,
        };

        a.a_first_seed(&mut b).await;
        drop(a);

        let mut got = vec![0u8; expected.len()];
        client_side.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }

    impl BufferedFlushWriter {
        async fn a_first_seed(&mut self, peer: &mut TailThenResetPeer) {
            let err = CopyBidirectional {
                a: self,
                b: peer,
                a_to_b: Direction::new(65536),
                b_to_a: Direction::new(65536),
                a_first: true,
                pending_err: None,
            }
            .await
            .expect_err("broken pipe must surface after reverse reply drains");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[test]
    fn pools_sub_64k_relay_buffers_for_low_mem_and_lite_profiles() {
        RELAY_BUF_POOL.with(|pool| pool.borrow_mut().clear());

        for req_kb in [16usize, 32usize] {
            let limit = aligned_relay_size(req_kb * 1024);
            let b1 = checkout_buf(limit);
            let ptr1 = b1.as_ptr();
            assert_eq!(b1.len(), limit);
            checkin_buf(b1);

            let b2 = checkout_buf(limit);
            assert_eq!(
                b2.as_ptr(),
                ptr1,
                "buffer for {req_kb} KiB profile was not pooled"
            );
            checkin_buf(b2);
            RELAY_BUF_POOL.with(|pool| pool.borrow_mut().clear());
        }
    }

    struct PermanentlyStalledFlushWriter {
        inner: tokio::io::DuplexStream,
    }

    impl AsyncRead for PermanentlyStalledFlushWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for PermanentlyStalledFlushWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn stalled_reverse_peer_on_error_times_out_instead_of_hanging() {
        let (mut client_side, proxy_client) = tokio::io::duplex(4096);
        client_side.write_all(b"POST /upload").await.unwrap();

        let mut a = PermanentlyStalledFlushWriter {
            inner: proxy_client,
        };
        let mut b = TailThenResetPeer {
            payload: b"HTTP/1.1 413 Payload Too Large\r\n\r\n".to_vec(),
            sent: false,
            write_err_on_upload: true,
        };

        let fut = CopyBidirectional {
            a: &mut a,
            b: &mut b,
            a_to_b: Direction::new(65536),
            b_to_a: Direction::new(65536),
            a_first: true,
            pending_err: None,
        };
        let err = tokio::time::timeout(Duration::from_millis(500), fut)
            .await
            .expect("error-path reverse drain must time out instead of hanging forever")
            .expect_err("original write error must be returned");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
