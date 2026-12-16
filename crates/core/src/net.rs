//! The binary sets its egress mark once, before constructing any node.
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
};
use tokio::net::{TcpSocket, TcpStream, ToSocketAddrs, lookup_host};

pub type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
pub type HostResolver = dyn Fn(String, u16) -> LookupFuture + Send + Sync;

static RESOLVER: RwLock<Option<Arc<HostResolver>>> = RwLock::new(None);

/// Installs or clears the process-wide host resolver used by outbound server dials.
/// Passing `None` falls back to the OS resolver.
pub fn set_resolver(resolver: Option<Arc<HostResolver>>) {
    *RESOLVER.write().unwrap() = resolver;
}

/// Resolves an outbound server hostname using the installed resolver hook when set,
/// falling back to the OS resolver otherwise. IP literals bypass DNS completely.
pub async fn resolve_host(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolver = RESOLVER.read().unwrap().clone();
    if let Some(resolver) = resolver {
        let addresses = resolver(host.to_owned(), port).await?;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no address resolved for {host}:{port}"),
            ));
        }
        return Ok(addresses);
    }
    Ok(lookup_host((host, port)).await?.collect())
}

static MARK: OnceLock<u32> = OnceLock::new();

pub fn set_routing_mark(mark: u32) -> io::Result<()> {
    MARK.set(mark)
        .map_err(|_| io::Error::other("routing mark already configured"))
}

pub fn routing_mark() -> u32 {
    MARK.get().copied().unwrap_or_default()
}

#[cfg(unix)]
mod vpn {
    use std::{
        io,
        os::fd::RawFd,
        sync::{Arc, RwLock},
    };
    type Protect = dyn Fn(RawFd) -> io::Result<()> + Send + Sync;
    static PROTECT: RwLock<Option<Arc<Protect>>> = RwLock::new(None);

    pub struct Protection {
        _private: (),
    }
    impl Drop for Protection {
        fn drop(&mut self) {
            let old = PROTECT.write().unwrap().take();
            drop(old);
        }
    }
    pub fn install_protection(callback: Arc<Protect>) -> io::Result<Protection> {
        let mut current = PROTECT.write().unwrap();
        if current.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "VPN already running",
            ));
        }
        *current = Some(callback);
        Ok(Protection { _private: () })
    }
    pub(super) fn protect(fd: RawFd) -> io::Result<()> {
        let callback = PROTECT.read().unwrap().clone();
        if let Some(callback) = callback {
            callback(fd)?;
        }
        Ok(())
    }
}
#[cfg(unix)]
pub use vpn::install_protection;

#[cfg(unix)]
pub fn mark(socket: &impl std::os::fd::AsFd) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    vpn::protect(socket.as_fd().as_raw_fd())?;
    #[cfg(target_os = "linux")]
    if routing_mark() != 0 {
        socket2::SockRef::from(socket).set_mark(routing_mark())?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn mark<T>(_: &T) -> io::Result<()> {
    Ok(())
}

// Keep the retry deadline outside the future. A busy UDP branch may repeatedly
// cancel a concurrent TCP accept in select!, even while the process is out of FDs.
#[cfg(unix)]
mod pressure {
    use std::{
        io,
        sync::{
            OnceLock,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    };

    static RETRY_MS: AtomicU64 = AtomicU64::new(0);
    const BACKOFF_MS: u64 = 250;

    fn now_ms() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    pub fn remaining() -> Option<Duration> {
        let deadline = RETRY_MS.load(Ordering::Relaxed);
        if deadline == 0 {
            return None;
        }
        let delay = deadline.saturating_sub(now_ms());
        if delay == 0 {
            let _ = RETRY_MS.compare_exchange(deadline, 0, Ordering::Relaxed, Ordering::Relaxed);
            return None;
        }
        Some(Duration::from_millis(delay))
    }

    pub fn record(error: &io::Error) -> bool {
        if !matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        ) {
            return false;
        }
        if RETRY_MS.fetch_max(now_ms() + BACKOFF_MS, Ordering::Relaxed) == 0 {
            tracing::warn!(%error, "socket resources exhausted, pausing accepts and dials");
        }
        true
    }
}

pub async fn accept(
    listener: &tokio::net::TcpListener,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    loop {
        #[cfg(unix)]
        if let Some(delay) = pressure::remaining() {
            tokio::time::sleep(delay).await;
            continue;
        }
        match listener.accept().await {
            #[cfg(unix)]
            Err(ref e) if pressure::record(e) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            result => return result,
        }
    }
}

pub fn check_capacity() -> io::Result<()> {
    #[cfg(unix)]
    if pressure::remaining().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "socket resources exhausted",
        ));
    }
    Ok(())
}

pub async fn connect(target: impl ToSocketAddrs) -> io::Result<TcpStream> {
    connect_with_tfo(target, false).await
}

pub async fn connect_with_tfo(target: impl ToSocketAddrs, tfo: bool) -> io::Result<TcpStream> {
    check_capacity()?;
    record_result(dial(target, tfo).await)
}

/// Fast open defers the SYN until the first write when a cookie is cached.
/// Use it only on client-first protocols.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fast_open(socket: &TcpSocket, listener: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (option, value): (_, libc::c_int) = if listener {
        (libc::TCP_FASTOPEN, 1024)
    } else {
        (libc::TCP_FASTOPEN_CONNECT, 1)
    };
    // SAFETY: the socket and integer option remain live for the syscall.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            std::ptr::from_ref(&value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn fast_open(_: &TcpSocket, _: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Fast Open requires Linux or Android",
    ))
}

pub fn listen_tfo(addr: std::net::SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    fast_open(&socket, true)?;
    socket.listen(1024)
}

fn record_result<T>(result: io::Result<T>) -> io::Result<T> {
    #[cfg(unix)]
    if let Err(ref e) = result {
        pressure::record(e);
    }
    result
}

async fn dial(target: impl ToSocketAddrs, tfo: bool) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");
    for address in lookup_host(target).await? {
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
        mark(&socket)?;
        if tfo {
            fast_open(&socket, false)?;
        }
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Create and protect an egress socket before connect or the first send.
pub fn udp_socket(bind: impl std::net::ToSocketAddrs) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let socket = record_result(std::net::UdpSocket::bind(bind))?;
    mark(&socket)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub async fn bind_udp(address: impl ToSocketAddrs) -> io::Result<tokio::net::UdpSocket> {
    check_capacity()?;
    record_result(tokio::net::UdpSocket::bind(address).await)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn backoff_recovers_and_preserves_other_errors() {
        let normal = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert!(!pressure::record(&normal));
        assert_eq!(
            record_result::<()>(Err(normal)).unwrap_err().raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(pressure::record(&io::Error::from_raw_os_error(code)));
            assert_eq!(
                check_capacity().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(270));
        check_capacity().unwrap();
    }

    #[tokio::test]
    async fn resolve_host_uses_installed_resolver_and_falls_back() {
        // IP literals bypass the custom resolver.
        set_resolver(Some(Arc::new(|host, port| {
            Box::pin(async move {
                if host == "custom.invalid" {
                    Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                } else {
                    Ok(Vec::new())
                }
            })
        })));
        assert_eq!(
            resolve_host("192.0.2.1", 443).await.unwrap(),
            vec![SocketAddr::from(([192, 0, 2, 1], 443))]
        );
        assert_eq!(
            resolve_host("custom.invalid", 8443).await.unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 8443))]
        );
        assert_eq!(
            resolve_host("empty.invalid", 443).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        set_resolver(None);
        let loopback = resolve_host("localhost", 80).await.unwrap();
        assert!(loopback.iter().any(|addr| addr.ip().is_loopback()));
    }
}
