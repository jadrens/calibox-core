//! Metered Linux TCP relay. Only the engine may opt an unwrapped TCP stream in.
use std::{
    cell::RefCell,
    future::Future,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{io::Interest, net::TcpStream};

const MIN_USABLE_PIPE_BYTES: usize = 32 * 1024;
const MAX_POOLED_PIPES: usize = 8;
const MAX_POOLED_PIPE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SPLICE_BATCHES_PER_TURN: usize = 16;

static PIPE_POOL: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());
static POOLED_PIPE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
static FAIL_NEXT_PIPE_ACQUIRE: AtomicUsize = AtomicUsize::new(0);

struct LocalPipeSlot(Option<Pipe>);

impl Drop for LocalPipeSlot {
    fn drop(&mut self) {
        if let Some(pipe) = self.0.take() {
            POOLED_PIPE_BYTES.fetch_sub(pipe.chunk_size, Ordering::Relaxed);
        }
    }
}

thread_local! {
    static LOCAL_PIPE: RefCell<LocalPipeSlot> = const { RefCell::new(LocalPipeSlot(None)) };
}

#[inline]
fn try_reserve_pool_bytes(bytes: usize) -> bool {
    POOLED_PIPE_BYTES
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let next = cur.checked_add(bytes)?;
            (next <= MAX_POOLED_PIPE_BYTES).then_some(next)
        })
        .is_ok()
}

pub trait Meter: Sync {
    fn upload(&self, bytes: usize);
    fn download(&self, bytes: usize);
}

pub struct Direct<'a> {
    pub socket: &'a mut TcpStream,
    pub meter: &'a dyn Meter,
}

pub struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    chunk_size: usize,
    poolable: bool,
}

impl Pipe {
    pub fn new() -> io::Result<Self> {
        Self::with_capacity(65536)
    }

    pub fn with_capacity(capacity_bytes: usize) -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 initializes two separate descriptors on success.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let cap = capacity_bytes.clamp(4096, i32::MAX as usize) as libc::c_int;
        // SAFETY: fds[1] is a valid newly opened pipe descriptor.
        let set_rc = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, cap) };
        let (chunk_size, poolable) = if set_rc >= 4096 {
            (set_rc as usize, true)
        } else {
            // SAFETY: fds[1] is a valid newly opened pipe descriptor.
            let get_rc = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
            let actual = if get_rc >= 4096 {
                get_rc as usize
            } else {
                65536
            };
            (actual, actual >= capacity_bytes)
        };
        // SAFETY: each newly created descriptor gets exactly one owner.
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
                chunk_size,
                poolable,
            }
        })
    }

    /// Drain each batch completely, so EAGAIN always belongs to the TCP end.
    pub async fn copy(
        self,
        from: &TcpStream,
        to: &TcpStream,
        delivered: impl Fn(usize),
    ) -> io::Result<()> {
        loop {
            let mut pending = from
                .async_io(Interest::READABLE, || {
                    transfer(from, &self.write, self.chunk_size)
                })
                .await?;
            if pending == 0 {
                return shutdown_write(to);
            }
            while pending > 0 {
                let n = to
                    .async_io(Interest::WRITABLE, || transfer(&self.read, to, pending))
                    .await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                delivered(n);
                pending -= n;
            }
        }
    }
}

struct PooledPipe {
    pipe: Option<Pipe>,
    dirty: bool,
    reserved: usize,
}

impl PooledPipe {
    /// `need_large` refuses a pipe that is slower than copying, while the caller still can copy.
    fn acquire(capacity_bytes: usize, need_large: bool) -> io::Result<Self> {
        #[cfg(test)]
        if FAIL_NEXT_PIPE_ACQUIRE
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }

        let target = capacity_bytes.clamp(4096, i32::MAX as usize);
        let cached = LOCAL_PIPE
            .try_with(|slot| slot.borrow_mut().0.take())
            .ok()
            .flatten()
            .or_else(|| PIPE_POOL.lock().unwrap().pop());
        if let Some(mut pipe) = cached {
            let prev_reserved = pipe.chunk_size;
            if pipe.chunk_size >= target {
                return Ok(Self {
                    pipe: Some(pipe),
                    dirty: false,
                    reserved: prev_reserved,
                });
            }
            POOLED_PIPE_BYTES.fetch_sub(prev_reserved, Ordering::Relaxed);
            // SAFETY: pipe.write is a valid pipe descriptor.
            let set_rc = unsafe {
                libc::fcntl(
                    pipe.write.as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    target as libc::c_int,
                )
            };
            if set_rc >= 4096 {
                pipe.chunk_size = set_rc as usize;
                pipe.poolable = true;
            }
            if !need_large || pipe.chunk_size >= MIN_USABLE_PIPE_BYTES {
                return Ok(Self {
                    pipe: Some(pipe),
                    dirty: false,
                    reserved: 0,
                });
            }
        }

        let pipe = Pipe::with_capacity(target)?;
        if need_large && pipe.chunk_size < MIN_USABLE_PIPE_BYTES {
            return Err(io::Error::other("pipe buffer below splice minimum"));
        }
        Ok(Self {
            pipe: Some(pipe),
            dirty: false,
            reserved: 0,
        })
    }
}

impl Drop for PooledPipe {
    fn drop(&mut self) {
        let reserved = std::mem::take(&mut self.reserved);
        let Some(pipe) = self.pipe.take() else {
            if reserved > 0 {
                POOLED_PIPE_BYTES.fetch_sub(reserved, Ordering::Relaxed);
            }
            return;
        };
        if self.dirty || !pipe.poolable {
            if reserved > 0 {
                POOLED_PIPE_BYTES.fetch_sub(reserved, Ordering::Relaxed);
            }
            return;
        }
        let has_reservation = if reserved == pipe.chunk_size {
            true
        } else {
            if reserved > 0 {
                POOLED_PIPE_BYTES.fetch_sub(reserved, Ordering::Relaxed);
            }
            try_reserve_pool_bytes(pipe.chunk_size)
        };
        if !has_reservation {
            return;
        }
        let pipe_size = pipe.chunk_size;
        let leftover = match LOCAL_PIPE.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.0.is_none() {
                slot.0 = Some(pipe);
                None
            } else {
                Some(pipe)
            }
        }) {
            Ok(leftover) => leftover,
            Err(_) => {
                POOLED_PIPE_BYTES.fetch_sub(pipe_size, Ordering::Relaxed);
                return;
            }
        };
        let Some(pipe) = leftover else {
            return;
        };
        let mut pool = PIPE_POOL.lock().unwrap();
        if pool.len() < MAX_POOLED_PIPES {
            pool.push(pipe);
        } else {
            drop(pool);
            POOLED_PIPE_BYTES.fetch_sub(pipe.chunk_size, Ordering::Relaxed);
        }
    }
}

enum DirPoll {
    Done,
    YieldTurn,
    Fallback,
}

struct SpliceDir {
    pipe: Option<PooledPipe>,
    user_buf: Option<Box<[u8]>>,
    user_pos: usize,
    user_cap: usize,
    want_fallback: bool,
    target_cap: usize,
    pending: usize,
    done: bool,
    transferred: u64,
}

impl Drop for SpliceDir {
    fn drop(&mut self) {
        if let Some(buf) = self.user_buf.take() {
            crate::relay::checkin_buf(buf);
        }
    }
}

impl SpliceDir {
    fn new(target_cap: usize) -> Self {
        Self {
            pipe: None,
            user_buf: None,
            user_pos: 0,
            user_cap: 0,
            want_fallback: false,
            target_cap,
            pending: 0,
            done: false,
            transferred: 0,
        }
    }

    #[inline]
    fn has_in_flight(&self) -> bool {
        self.pending > 0 || self.user_pos < self.user_cap
    }

    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
        other_in_flight: bool,
        mut delivered: impl FnMut(usize),
    ) -> Poll<io::Result<DirPoll>> {
        if self.done {
            return Poll::Ready(Ok(DirPoll::Done));
        }

        let mut batches = 0usize;
        loop {
            while self.pending == 0 && self.user_pos == self.user_cap {
                if self.want_fallback && !other_in_flight {
                    if let Some(buf) = self.user_buf.take() {
                        crate::relay::checkin_buf(buf);
                    }
                    return Poll::Ready(Ok(DirPoll::Fallback));
                }
                ready!(from.poll_read_ready(cx))?;
                if self.pipe.is_none() && self.user_buf.is_none() {
                    match PooledPipe::acquire(self.target_cap, true) {
                        Ok(p) => self.pipe = Some(p),
                        Err(_) => {
                            self.want_fallback = true;
                            if !other_in_flight {
                                return Poll::Ready(Ok(DirPoll::Fallback));
                            }
                            self.user_buf = Some(crate::relay::checkout_buf(65536));
                        }
                    }
                }
                if let Some(pooled) = self.pipe.as_mut() {
                    let pipe = pooled.pipe.as_ref().expect("pipe live");
                    match from.try_io(Interest::READABLE, || {
                        transfer(from, &pipe.write, pipe.chunk_size)
                    }) {
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            // Idle connections do not hold pipes, whose memory is limited per user.
                            self.pipe = None;
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                        Ok(0) => {
                            drop(self.pipe.take());
                            shutdown_write(to)?;
                            self.done = true;
                            return Poll::Ready(Ok(DirPoll::Done));
                        }
                        Ok(n) => {
                            self.pending = n;
                            pooled.dirty = true;
                        }
                    }
                } else {
                    let buf = self.user_buf.as_mut().expect("fallback buffer live");
                    match from.try_io(Interest::READABLE, || read_socket(from, buf)) {
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            if let Some(b) = self.user_buf.take() {
                                crate::relay::checkin_buf(b);
                            }
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                        Ok(0) => {
                            if let Some(b) = self.user_buf.take() {
                                crate::relay::checkin_buf(b);
                            }
                            shutdown_write(to)?;
                            self.done = true;
                            return Poll::Ready(Ok(DirPoll::Done));
                        }
                        Ok(n) => {
                            self.user_pos = 0;
                            self.user_cap = n;
                        }
                    }
                }
            }

            while self.pending > 0 {
                ready!(to.poll_write_ready(cx))?;
                let pooled = self.pipe.as_mut().expect("pipe acquired");
                let pipe = pooled.pipe.as_ref().expect("pipe live");
                let rem = self.pending;
                match to.try_io(Interest::WRITABLE, || transfer(&pipe.read, to, rem)) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Poll::Ready(Err(err)),
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.pending -= n;
                        self.transferred += n as u64;
                        if self.pending == 0 {
                            pooled.dirty = false;
                        }
                        delivered(n);
                    }
                }
            }

            while self.user_pos < self.user_cap {
                ready!(to.poll_write_ready(cx))?;
                let slice = &self.user_buf.as_ref().expect("fallback buffer live")
                    [self.user_pos..self.user_cap];
                match to.try_io(Interest::WRITABLE, || write_socket(to, slice)) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Poll::Ready(Err(err)),
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.user_pos += n;
                        self.transferred += n as u64;
                        delivered(n);
                    }
                }
            }
            if self.user_cap > 0 {
                self.user_pos = 0;
                self.user_cap = 0;
                if !other_in_flight {
                    if let Some(buf) = self.user_buf.take() {
                        crate::relay::checkin_buf(buf);
                    }
                    return Poll::Ready(Ok(DirPoll::Fallback));
                }
            }

            batches += 1;
            if batches >= MAX_SPLICE_BATCHES_PER_TURN {
                return Poll::Ready(Ok(DirPoll::YieldTurn));
            }
        }
    }
}

struct SpliceBidirectional<'a, U, D> {
    a: &'a TcpStream,
    b: &'a TcpStream,
    a_to_b: SpliceDir,
    b_to_a: SpliceDir,
    on_up: U,
    on_down: D,
    a_first: bool,
}

impl<U, D> Future for SpliceBidirectional<'_, U, D>
where
    U: FnMut(usize) + Unpin,
    D: FnMut(usize) + Unpin,
{
    type Output = io::Result<Option<(u64, u64)>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if (this.a_to_b.want_fallback || this.b_to_a.want_fallback)
            && !this.a_to_b.has_in_flight()
            && !this.b_to_a.has_in_flight()
        {
            return Poll::Ready(Ok(None));
        }

        this.a_first = !this.a_first;
        let mut capped = false;

        if this.a_first {
            let other_busy = this.b_to_a.has_in_flight();
            match this
                .a_to_b
                .poll_step(cx, this.a, this.b, other_busy, &mut this.on_up)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
            let other_busy = this.a_to_b.has_in_flight();
            match this
                .b_to_a
                .poll_step(cx, this.b, this.a, other_busy, &mut this.on_down)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
        } else {
            let other_busy = this.a_to_b.has_in_flight();
            match this
                .b_to_a
                .poll_step(cx, this.b, this.a, other_busy, &mut this.on_down)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
            let other_busy = this.b_to_a.has_in_flight();
            match this
                .a_to_b
                .poll_step(cx, this.a, this.b, other_busy, &mut this.on_up)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
        }

        if (this.a_to_b.want_fallback || this.b_to_a.want_fallback)
            && !this.a_to_b.has_in_flight()
            && !this.b_to_a.has_in_flight()
        {
            return Poll::Ready(Ok(None));
        }

        if this.a_to_b.done && this.b_to_a.done {
            return Poll::Ready(Ok(Some((this.a_to_b.transferred, this.b_to_a.transferred))));
        }
        if capped {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// Zero-copy bidirectional TCP splice with lazy pooled pipes.
/// Returns `Ok(None)` if pipe acquisition fails or degrades while no bytes are stranded in a pipe,
/// allowing the caller to continue seamlessly via user-space copy.
pub async fn copy_bidirectional(
    client: &TcpStream,
    upstream: &TcpStream,
    capacity_bytes: usize,
    on_upload: impl FnMut(usize) + Unpin,
    on_download: impl FnMut(usize) + Unpin,
) -> io::Result<Option<(u64, u64)>> {
    SpliceBidirectional {
        a: client,
        b: upstream,
        a_to_b: SpliceDir::new(capacity_bytes),
        b_to_a: SpliceDir::new(capacity_bytes),
        on_up: on_upload,
        on_down: on_download,
        a_first: false,
    }
    .await
}

/// Half-close the write side of a TCP socket while sharing `&TcpStream`.
pub fn shutdown_write(socket: &TcpStream) -> io::Result<()> {
    match socket2::SockRef::from(socket).shutdown(std::net::Shutdown::Write) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
        Err(err) => Err(err),
    }
}

/// A second handle of the same socket, to watch it while the first one is in use elsewhere.
pub fn duplicate(socket: &TcpStream) -> io::Result<TcpStream> {
    TcpStream::from_std(socket2::SockRef::from(socket).try_clone()?.into())
}

/// Resolves once `client` aborts during an outbound dial: any EOF/error before the
/// inbound handshake reply is sent, or a socket reset (`RST`) afterwards.
pub async fn wait_client_abort(client: &TcpStream, before_reply: bool) {
    let mut buf = [0u8; 1];
    match client.peek(&mut buf).await {
        Ok(0) if before_reply => return,
        Err(_) => return,
        Ok(_) => {}
    }
    if matches!(client.ready(Interest::ERROR).await, Ok(r) if r.is_error())
        && !matches!(client.take_error(), Ok(None))
    {
        return;
    }
    std::future::pending::<()>().await
}

fn transfer(from: &impl AsRawFd, to: &impl AsRawFd, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: both ends remain borrowed, one end is a pipe, offsets are unused.
        let n = unsafe {
            libc::splice(
                from.as_raw_fd(),
                ptr::null_mut(),
                to.as_raw_fd(),
                ptr::null_mut(),
                len,
                libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn read_socket(from: &impl AsRawFd, dst: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `from` is a valid non-blocking socket fd and `dst` is writable for `dst.len()`.
        let n = unsafe { libc::read(from.as_raw_fd(), dst.as_mut_ptr().cast(), dst.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn write_socket(to: &impl AsRawFd, src: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `to` is a valid non-blocking socket fd and `src` is readable for `src.len()`.
        let n = unsafe {
            libc::send(
                to.as_raw_fd(),
                src.as_ptr().cast(),
                src.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn mid_transfer_pipe_reacquire_failure_falls_back_without_dropping_connection() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();

        let uploaded = Arc::new(AtomicU64::new(0));
        let downloaded = Arc::new(AtomicU64::new(0));
        let up_c = uploaded.clone();
        let down_c = downloaded.clone();

        let relay_task = tokio::spawn(async move {
            let (mut client_side, _) = proxy_listener.accept().await.unwrap();
            let mut upstream_side = TcpStream::connect(origin_addr).await.unwrap();
            let spliced = copy_bidirectional(
                &client_side,
                &upstream_side,
                256 * 1024,
                |n| {
                    up_c.fetch_add(n as u64, Ordering::Relaxed);
                },
                |n| {
                    down_c.fetch_add(n as u64, Ordering::Relaxed);
                },
            )
            .await
            .unwrap();
            assert!(
                spliced.is_none(),
                "mid-connection EMFILE must return Ok(None) fallback instead of dropping or completing early"
            );
            let (rest_up, rest_down) = crate::relay::copy_bidirectional_with_sizes(
                &mut client_side,
                &mut upstream_side,
                65536,
                65536,
            )
            .await
            .unwrap();
            up_c.fetch_add(rest_up, Ordering::Relaxed);
            down_c.fetch_add(rest_down, Ordering::Relaxed);
        });

        let mut app = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut origin, _) = origin_listener.accept().await.unwrap();

        // Phase 1: transfer initial burst in both directions via splice, then go idle so pipes release.
        let req1 = vec![0x41u8; 32 * 1024];
        let resp1 = vec![0x52u8; 32 * 1024];
        app.write_all(&req1).await.unwrap();
        let mut got_req1 = vec![0u8; req1.len()];
        origin.read_exact(&mut got_req1).await.unwrap();
        assert_eq!(got_req1, req1);

        origin.write_all(&resp1).await.unwrap();
        let mut got_resp1 = vec![0u8; resp1.len()];
        app.read_exact(&mut got_resp1).await.unwrap();
        assert_eq!(got_resp1, resp1);

        // Inject EMFILE on the next pipe re-acquisition after `transferred > 0` and client half-close.
        app.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        FAIL_NEXT_PIPE_ACQUIRE.store(1, Ordering::SeqCst);

        let resp2 = vec![0x63u8; 48 * 1024];
        origin.write_all(&resp2).await.unwrap();
        origin.shutdown().await.unwrap();

        let mut got_resp2 = Vec::new();
        app.read_to_end(&mut got_resp2).await.unwrap();
        assert_eq!(got_resp2, resp2);

        relay_task.await.unwrap();
        assert_eq!(uploaded.load(Ordering::Relaxed), req1.len() as u64);
        assert_eq!(
            downloaded.load(Ordering::Relaxed),
            (resp1.len() + resp2.len()) as u64
        );
    }

    #[test]
    fn pipe_pool_bounds_resident_bytes_and_reuses_thread_local_pipe() {
        LOCAL_PIPE.with(|slot| {
            slot.borrow_mut().0 = None;
        });
        {
            let mut pool = PIPE_POOL.lock().unwrap();
            for p in pool.drain(..) {
                POOLED_PIPE_BYTES.fetch_sub(p.chunk_size, Ordering::Relaxed);
            }
        }

        let p1 = PooledPipe::acquire(256 * 1024, false).unwrap();
        let fd1 = p1.pipe.as_ref().unwrap().read.as_raw_fd();
        drop(p1);

        // Immediate re-acquire hits thread-local slot without touching global PIPE_POOL.
        assert!(PIPE_POOL.lock().unwrap().is_empty());
        let p2 = PooledPipe::acquire(256 * 1024, false).unwrap();
        let fd2 = p2.pipe.as_ref().unwrap().read.as_raw_fd();
        assert_eq!(fd1, fd2);
        drop(p2);

        // Acquire 20 pipes concurrently and drop them all; resident pooled bytes never exceed 4 MiB.
        let held: Vec<_> = (0..20)
            .filter_map(|_| PooledPipe::acquire(512 * 1024, false).ok())
            .collect();
        drop(held);
        assert!(POOLED_PIPE_BYTES.load(Ordering::Relaxed) <= MAX_POOLED_PIPE_BYTES);
    }

    #[test]
    fn dirty_pipe_is_not_returned_to_pool_on_drop() {
        LOCAL_PIPE.with(|slot| {
            slot.borrow_mut().0 = None;
        });
        {
            let mut pool = PIPE_POOL.lock().unwrap();
            for p in pool.drain(..) {
                POOLED_PIPE_BYTES.fetch_sub(p.chunk_size, Ordering::Relaxed);
            }
        }

        let mut p1 = PooledPipe::acquire(256 * 1024, false).unwrap();
        let dirty_write_fd = p1.pipe.as_ref().unwrap().write.as_raw_fd();
        let payload = b"secret-residual-bytes";
        // SAFETY: dirty_write_fd is a valid pipe write end.
        let written =
            unsafe { libc::write(dirty_write_fd, payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, payload.len() as isize);
        p1.dirty = true;
        drop(p1);

        assert!(LOCAL_PIPE.with(|slot| slot.borrow().0.is_none()));
        assert!(PIPE_POOL.lock().unwrap().is_empty());

        let p2 = PooledPipe::acquire(256 * 1024, false).unwrap();
        let mut probe = [0u8; 32];
        // SAFETY: p2.pipe.read is a valid non-blocking pipe read end.
        let n = unsafe {
            libc::read(
                p2.pipe.as_ref().unwrap().read.as_raw_fd(),
                probe.as_mut_ptr().cast(),
                probe.len(),
            )
        };
        assert_eq!(n, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EAGAIN)
        );
    }
}
