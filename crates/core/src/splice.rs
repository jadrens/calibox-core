//! Metered Linux TCP relay. Only the engine may opt an unwrapped TCP stream in.
use std::{
    future::Future,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    ptr,
    sync::Mutex,
    task::{Context, Poll, ready},
};
use tokio::{io::Interest, net::TcpStream};

const MIN_USABLE_PIPE_BYTES: usize = 32 * 1024;
const MAX_POOLED_PIPES: usize = 32;
const MAX_SPLICE_BATCHES_PER_TURN: usize = 16;

static PIPE_POOL: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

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
}

impl PooledPipe {
    /// `need_large` refuses a pipe that is slower than copying, while the caller still can copy.
    fn acquire(capacity_bytes: usize, need_large: bool) -> io::Result<Self> {
        let target = capacity_bytes.clamp(4096, i32::MAX as usize);
        let cached = PIPE_POOL.lock().unwrap().pop();
        if let Some(mut pipe) = cached {
            if pipe.chunk_size >= target {
                return Ok(Self {
                    pipe: Some(pipe),
                    dirty: false,
                });
            }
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
            if pipe.chunk_size >= MIN_USABLE_PIPE_BYTES {
                return Ok(Self {
                    pipe: Some(pipe),
                    dirty: false,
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
        })
    }
}

impl Drop for PooledPipe {
    fn drop(&mut self) {
        if let Some(pipe) = self.pipe.take()
            && !self.dirty
            && pipe.poolable
        {
            let mut pool = PIPE_POOL.lock().unwrap();
            if pool.len() < MAX_POOLED_PIPES {
                pool.push(pipe);
            }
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
    target_cap: usize,
    pending: usize,
    done: bool,
    transferred: u64,
}

impl SpliceDir {
    fn new(target_cap: usize) -> Self {
        Self {
            pipe: None,
            target_cap,
            pending: 0,
            done: false,
            transferred: 0,
        }
    }

    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
        can_fallback: bool,
        mut delivered: impl FnMut(usize),
    ) -> Poll<io::Result<DirPoll>> {
        if self.done {
            return Poll::Ready(Ok(DirPoll::Done));
        }

        let mut batches = 0usize;
        loop {
            while self.pending == 0 {
                ready!(from.poll_read_ready(cx))?;
                if self.pipe.is_none() {
                    let can_copy = can_fallback && self.transferred == 0;
                    match PooledPipe::acquire(self.target_cap, can_copy) {
                        Ok(p) => self.pipe = Some(p),
                        Err(_) if can_copy => {
                            return Poll::Ready(Ok(DirPoll::Fallback));
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                let pooled = self.pipe.as_mut().expect("pipe acquired");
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
        this.a_first = !this.a_first;
        let mut capped = false;

        if this.a_first {
            let can_fb =
                this.b_to_a.transferred == 0 && this.b_to_a.pending == 0 && !this.b_to_a.done;
            match this
                .a_to_b
                .poll_step(cx, this.a, this.b, can_fb, &mut this.on_up)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
            let can_fb =
                this.a_to_b.transferred == 0 && this.a_to_b.pending == 0 && !this.a_to_b.done;
            match this
                .b_to_a
                .poll_step(cx, this.b, this.a, can_fb, &mut this.on_down)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
        } else {
            let can_fb =
                this.a_to_b.transferred == 0 && this.a_to_b.pending == 0 && !this.a_to_b.done;
            match this
                .b_to_a
                .poll_step(cx, this.b, this.a, can_fb, &mut this.on_down)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
            let can_fb =
                this.b_to_a.transferred == 0 && this.b_to_a.pending == 0 && !this.b_to_a.done;
            match this
                .a_to_b
                .poll_step(cx, this.a, this.b, can_fb, &mut this.on_up)?
            {
                Poll::Ready(DirPoll::Fallback) => return Poll::Ready(Ok(None)),
                Poll::Ready(DirPoll::YieldTurn) => capped = true,
                Poll::Ready(DirPoll::Done) | Poll::Pending => {}
            }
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
/// Returns `Ok(None)` if pipe allocation degrades below `MIN_USABLE_PIPE_BYTES` before transfer starts,
/// allowing the caller to fall back cleanly to user-space copy.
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
