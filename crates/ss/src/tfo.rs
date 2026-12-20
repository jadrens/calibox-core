use std::{io, net::SocketAddr};

use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// Connect to a TCP address, optionally enabling TCP Fast Open (`TCP_FASTOPEN_CONNECT` on Linux/Android).
pub(crate) async fn connect(
    host: &str,
    port: u16,
    tfo: bool,
    resolver: Option<&calibox_transport::net::HostResolver>,
    bind: &calibox_transport::net::BindOptions,
) -> io::Result<TcpStream> {
    let addresses = calibox_transport::net::resolve_host(host, port, resolver).await?;
    calibox_transport::net::connect_addresses_with_bind(&addresses, tfo, None, bind).await
}

/// Bind a TCP listener, optionally enabling TCP Fast Open (`TCP_FASTOPEN` on Linux/Android).
pub(crate) async fn bind_listener(
    listen: SocketAddr,
    tfo: bool,
    interface: Option<&str>,
) -> io::Result<TcpListener> {
    if !tfo && interface.is_none() {
        return TcpListener::bind(listen).await;
    }
    let socket = if listen.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    if let Some(iface) = interface {
        calibox_transport::net::bind_interface(&socket, iface)?;
    }
    socket.bind(listen)?;
    if tfo {
        enable_tfo_listen(&socket);
    }
    socket.listen(1024)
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
