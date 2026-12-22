use std::{io, net::SocketAddr};

use tokio::net::{TcpListener, TcpStream};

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

fn is_tfo_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    ) {
        return true;
    }
    false
}

/// Bind a TCP listener, optionally enabling TCP Fast Open (`TCP_FASTOPEN` on Linux/Android).
pub(crate) async fn bind_listener(
    listen: SocketAddr,
    tfo: bool,
    interface: Option<&str>,
) -> io::Result<TcpListener> {
    match calibox_transport::net::listen_tcp_with_interface(listen, tfo, interface) {
        Ok(listener) => Ok(listener),
        Err(err) if tfo && is_tfo_unsupported(&err) => {
            tracing::warn!(
                %err,
                %listen,
                "TCP_FASTOPEN unavailable on listener, falling back to non-TFO"
            );
            calibox_transport::net::listen_tcp_with_interface(listen, false, interface)
        }
        Err(err) => Err(err),
    }
}
