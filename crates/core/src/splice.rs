//! Metered Linux TCP relay. Only the engine may opt an unwrapped TCP stream in.
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};
use tokio::{io::Interest, net::TcpStream};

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
        // Best-effort pipe buffer resize; ignore EPERM/EINVAL when exceeding pipe-max-size.
        let cap = capacity_bytes.clamp(4096, i32::MAX as usize) as libc::c_int;
        // SAFETY: fds[1] is a valid newly opened pipe descriptor.
        let _ = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, cap) };
        // SAFETY: each newly created descriptor gets exactly one owner.
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
                chunk_size: capacity_bytes.max(4096),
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
            tokio::task::consume_budget().await;
        }
    }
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
