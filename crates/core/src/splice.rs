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
}

impl Pipe {
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 initializes two separate descriptors on success.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: each newly created descriptor gets exactly one owner.
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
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
                .async_io(Interest::READABLE, || transfer(from, &self.write, 65536))
                .await?;
            if pending == 0 {
                return socket2::SockRef::from(to).shutdown(std::net::Shutdown::Write);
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
    socket2::SockRef::from(socket).shutdown(std::net::Shutdown::Write)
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
                libc::SPLICE_F_NONBLOCK,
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
