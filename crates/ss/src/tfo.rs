use std::{io, net::SocketAddr};

use tokio::net::TcpListener;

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
