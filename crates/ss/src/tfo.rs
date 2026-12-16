use std::{io, net::SocketAddr};

use tokio::net::{TcpListener, TcpSocket, TcpStream, lookup_host};

/// Connect to a TCP address, optionally enabling TCP Fast Open (`TCP_FASTOPEN_CONNECT` on Linux/Android).
pub(crate) async fn connect(host: &str, port: u16, tfo: bool) -> io::Result<TcpStream> {
    if !tfo {
        return calibox_transport::net::connect((host, port)).await;
    }
    calibox_transport::net::check_capacity()?;
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");
    for address in lookup_host((host, port)).await? {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        };
        let socket = match socket {
            Ok(socket) => socket,
            Err(error) => {
                last = error;
                continue;
            }
        };
        calibox_transport::net::mark(&socket)?;
        enable_tfo_connect(&socket);
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Bind a TCP listener, optionally enabling TCP Fast Open (`TCP_FASTOPEN` on Linux/Android).
pub(crate) async fn bind_listener(listen: SocketAddr, tfo: bool) -> io::Result<TcpListener> {
    if !tfo {
        return TcpListener::bind(listen).await;
    }
    let socket = if listen.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(listen)?;
    enable_tfo_listen(&socket);
    socket.listen(1024)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_tfo_connect(socket: &TcpSocket) {
    use std::os::fd::AsRawFd;
    const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
    let enable: libc::c_int = 1;
    // SAFETY: `socket` is a valid TCP file descriptor and `enable` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_FASTOPEN_CONNECT,
            (&raw const enable).cast(),
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        tracing::debug!(%err, "TCP_FASTOPEN_CONNECT unavailable, falling back to normal connect");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable_tfo_connect(_socket: &TcpSocket) {
    tracing::debug!("TCP Fast Open client connect is not enabled on this platform");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_tfo_listen(socket: &TcpSocket) {
    use std::os::fd::AsRawFd;
    const TCP_FASTOPEN: libc::c_int = 23;
    let qlen: libc::c_int = 128;
    // SAFETY: `socket` is a valid TCP file descriptor and `qlen` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_FASTOPEN,
            (&raw const qlen).cast(),
            std::mem::size_of_val(&qlen) as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        tracing::debug!(%err, "TCP_FASTOPEN unavailable on listener, continuing without TFO");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable_tfo_listen(_socket: &TcpSocket) {
    tracing::debug!("TCP Fast Open listener is not enabled on this platform");
}
