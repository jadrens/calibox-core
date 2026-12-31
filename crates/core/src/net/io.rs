use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream, ToSocketAddrs, lookup_host},
    task::JoinSet,
};

#[cfg(any(unix, windows))]
use super::socket::{udp_recv_buffer_bytes, udp_send_buffer_bytes};
use super::{
    Congestion, Tfo,
    bind::{BindOptions, HappyEyeballs, interleave_addresses},
    socket::{
        apply_tcp_socket_buffers, apply_tcp_stream_options, bind_interface, mark, mark_with_bind,
        set_bind_address_no_port, tcp_listen_backlog,
    },
    tfo::Attempt,
};

// Keep the retry deadline outside the future. A busy UDP branch may repeatedly
// cancel a concurrent TCP accept in select!, even while the process is out of FDs.
#[cfg(any(unix, windows))]
pub(super) mod pressure {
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
        #[cfg(unix)]
        let exhausted = matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        );
        #[cfg(windows)]
        let exhausted = matches!(
            error.raw_os_error(),
            // WSAEMFILE | WSAENOBUFS
            Some(10024 | 10055)
        ) || error.kind() == io::ErrorKind::OutOfMemory;
        if !exhausted {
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
    accept_with(|| listener.accept()).await
}

pub async fn accept_with<F, Fut>(
    mut poll_accept: F,
) -> io::Result<(TcpStream, std::net::SocketAddr)>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<(TcpStream, std::net::SocketAddr)>>,
{
    loop {
        #[cfg(any(unix, windows))]
        if let Some(delay) = pressure::remaining() {
            tokio::time::sleep(delay).await;
            continue;
        }
        match poll_accept().await {
            #[cfg(any(unix, windows))]
            Err(ref e) if pressure::record(e) => continue,
            Ok((stream, addr)) => {
                apply_tcp_stream_options(&stream);
                return Ok((stream, addr));
            }
            Err(e) if accept_error_is_fatal(&e) => return Err(e),
            // accept(2) also reports errors of the connection being accepted
            // (ECONNABORTED, EPROTO, ENETDOWN, EHOSTUNREACH, ETIMEDOUT, ...);
            // the listener itself is still usable.
            Err(e) => {
                tracing::debug!(error = %e, "accept failed, retrying");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }
}

/// Errors that mean the listening socket itself is unusable.
pub(super) fn accept_error_is_fatal(error: &io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        return matches!(
            code,
            libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP | libc::EFAULT
        );
    }
    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        // WSAEBADF | WSAEFAULT | WSAEINVAL | WSAENOTSOCK | WSAEOPNOTSUPP
        return matches!(code, 10009 | 10014 | 10022 | 10038 | 10045);
    }
    matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
    )
}

pub fn check_capacity() -> io::Result<()> {
    #[cfg(any(unix, windows))]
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
    connect_with_tfo_and_bind(target, tfo, &BindOptions::default()).await
}

pub async fn connect_with_tfo_and_bind(
    target: impl ToSocketAddrs,
    tfo: bool,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    check_capacity()?;
    record_result(dial(target, tfo.into(), bind).await)
}

/// Fast open defers the SYN until the first write when a cookie is cached.
/// Use it only on client-first protocols.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fast_open(socket: &TcpSocket, listener: bool, backlog: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (option, value): (_, libc::c_int) = if listener {
        (libc::TCP_FASTOPEN, backlog.clamp(16, 65535) as libc::c_int)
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
fn fast_open(_: &TcpSocket, _: bool, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Fast Open requires Linux or Android",
    ))
}

pub fn listen_tfo(addr: std::net::SocketAddr) -> io::Result<tokio::net::TcpListener> {
    listen_tcp_with_interface(addr, true, None)
}

/// `[::]` stands for both families, so without IPv6 `0.0.0.0` is left of it.
pub(super) fn wildcard(addr: SocketAddr, ipv6_supported: impl FnOnce() -> bool) -> SocketAddr {
    if addr.ip() == Ipv6Addr::UNSPECIFIED && !ipv6_supported() {
        return (Ipv4Addr::UNSPECIFIED, addr.port()).into();
    }
    addr
}

/// Whether the kernel has IPv6 at all. `disable_ipv6` still allows sockets on `[::]`.
fn ipv6_supported() -> bool {
    #[cfg(any(unix, windows))]
    if let Err(error) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None) {
        #[cfg(unix)]
        let unsupported = libc::EAFNOSUPPORT;
        #[cfg(windows)]
        let unsupported = 10047; // WSAEAFNOSUPPORT
        return error.raw_os_error() != Some(unsupported);
    }
    true
}

/// On Windows, and on Linux with `bindv6only`, `[::]` would take only IPv6.
#[cfg(any(unix, windows))]
fn accept_both_families(socket: &socket2::Socket, addr: SocketAddr) -> io::Result<()> {
    if addr.ip() == Ipv6Addr::UNSPECIFIED {
        socket.set_only_v6(false)?;
    }
    Ok(())
}

pub fn listen_tcp_with_interface(
    addr: std::net::SocketAddr,
    tfo: bool,
    interface: Option<&str>,
) -> io::Result<tokio::net::TcpListener> {
    let addr = wildcard(addr, ipv6_supported);
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    #[cfg(any(unix, windows))]
    accept_both_families(&socket2::SockRef::from(&socket), addr)?;
    apply_tcp_socket_buffers(&socket);
    if let Some(iface) = interface {
        bind_interface(&socket, iface)?;
    }
    socket.bind(addr)?;
    let backlog = tcp_listen_backlog();
    if tfo {
        fast_open(&socket, true, backlog)?;
    }
    socket.listen(backlog)
}

pub(super) fn record_result<T>(result: io::Result<T>) -> io::Result<T> {
    #[cfg(any(unix, windows))]
    if let Err(ref e) = result {
        pressure::record(e);
    }
    result
}

pub async fn connect_addresses(
    addresses: &[SocketAddr],
    tfo: Tfo,
    happy_eyeballs: Option<&HappyEyeballs>,
) -> io::Result<TcpStream> {
    connect_addresses_with_bind(addresses, tfo, happy_eyeballs, &BindOptions::default()).await
}

pub async fn connect_addresses_with_bind(
    addresses: &[SocketAddr],
    tfo: Tfo,
    happy_eyeballs: Option<&HappyEyeballs>,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    connect_addresses_with_congestion(addresses, tfo, happy_eyeballs, bind, None).await
}

/// `congestion` still has to be applied to the socket that this returns.
pub async fn connect_addresses_with_congestion(
    addresses: &[SocketAddr],
    tfo: Tfo,
    happy_eyeballs: Option<&HappyEyeballs>,
    bind: &BindOptions,
    congestion: Option<&Congestion>,
) -> io::Result<TcpStream> {
    check_capacity()?;
    let filtered = bind.filter_addresses(addresses)?;
    let result = match happy_eyeballs {
        Some(he) if filtered.len() > 1 => {
            dial_happy_eyeballs(&filtered, tfo, he, bind, congestion).await
        }
        _ => dial_sequential(&filtered, tfo, bind, congestion).await,
    };
    record_result(result)
}

async fn dial_one(
    address: SocketAddr,
    tfo: Tfo,
    bind: &BindOptions,
    congestion: Option<&Congestion>,
) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply_tcp_socket_buffers(&socket);
    mark_with_bind(&socket, bind)?;
    if let Some(iface) = bind.interface.as_deref() {
        bind_interface(&socket, iface)?;
    }
    let local_ip = if address.is_ipv4() {
        bind.ipv4.map(IpAddr::V4)
    } else {
        bind.ipv6.map(IpAddr::V6)
    };
    if let Some(ip) = local_ip {
        if ip.is_ipv4() {
            set_bind_address_no_port(&socket);
        }
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let attempt = match tfo {
        Tfo::Auto => Attempt::start(address.ip()),
        _ => None,
    };
    if (tfo == Tfo::On || attempt.is_some())
        && let Err(err) = fast_open(&socket, false, 0)
    {
        #[cfg(unix)]
        let unsupported = matches!(
            err.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EPERM)
        ) || err.kind() == io::ErrorKind::Unsupported;
        #[cfg(not(unix))]
        let unsupported = err.kind() == io::ErrorKind::Unsupported;
        if unsupported {
            tracing::debug!(%err, %address, "TCP_FASTOPEN_CONNECT unavailable, falling back to normal connect");
        } else {
            return Err(err);
        }
    }
    if let Some(congestion) = congestion {
        congestion.prepare(&socket, address);
    }
    let stream = match (socket.connect(address).await, attempt) {
        (Ok(stream), Some(attempt)) => {
            attempt.connected(&stream);
            stream
        }
        (Err(error), Some(attempt)) => {
            attempt.failed();
            return Err(error);
        }
        (result, None) => result?,
    };
    apply_tcp_stream_options(&stream);
    Ok(stream)
}

async fn dial_sequential(
    addresses: &[SocketAddr],
    tfo: Tfo,
    bind: &BindOptions,
    congestion: Option<&Congestion>,
) -> io::Result<TcpStream> {
    // Linux TCP_FASTOPEN_CONNECT defers the SYN until the first write and makes
    // connect() return immediate success, breaking multi-address fallback.
    let use_tfo = if addresses.len() == 1 { tfo } else { Tfo::Off };
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");
    for &address in addresses {
        match dial_one(address, use_tfo, bind, congestion).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn dial_happy_eyeballs(
    addresses: &[SocketAddr],
    tfo: Tfo,
    he: &HappyEyeballs,
    bind: &BindOptions,
    congestion: Option<&Congestion>,
) -> io::Result<TcpStream> {
    let ordered = interleave_addresses(addresses, he.prioritize_ipv6, he.interleave);
    if ordered.len() <= 1 {
        return dial_sequential(&ordered, tfo, bind, congestion).await;
    }
    // Disable TCP_FASTOPEN_CONNECT while racing multiple addresses so connect()
    // genuinely verifies reachability before winning Happy Eyeballs.
    let max_concurrent = he.max_concurrent_try.max(1);
    let try_delay = if he.try_delay.is_zero() {
        Duration::from_millis(1)
    } else {
        he.try_delay
    };

    let mut queue = ordered.into_iter();
    let mut in_flight: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");

    if let Some(first) = queue.next() {
        let (bind, congestion) = (bind.clone(), congestion.cloned());
        in_flight.spawn(async move { dial_one(first, Tfo::Off, &bind, congestion.as_ref()).await });
    }
    let mut next_timer =
        (!in_flight.is_empty() && queue.len() > 0 && in_flight.len() < max_concurrent)
            .then(|| Box::pin(tokio::time::sleep(try_delay)));

    while !in_flight.is_empty() {
        tokio::select! {
            res = in_flight.join_next() => {
                match res {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(err))) => {
                        last = err;
                        if in_flight.len() < max_concurrent && let Some(next) = queue.next() {
                            let (bind, congestion) = (bind.clone(), congestion.cloned());
                            in_flight.spawn(async move { dial_one(next, Tfo::Off, &bind, congestion.as_ref()).await });
                            next_timer = (queue.len() > 0 && in_flight.len() < max_concurrent)
                                .then(|| Box::pin(tokio::time::sleep(try_delay)));
                        }
                    }
                    Some(Err(join_err)) => {
                        last = io::Error::other(join_err);
                    }
                    None => break,
                }
            }
            _ = async { next_timer.as_mut().unwrap().as_mut().await }, if next_timer.is_some() => {
                if in_flight.len() < max_concurrent && let Some(next) = queue.next() {
                    let (bind, congestion) = (bind.clone(), congestion.cloned());
                    in_flight.spawn(async move { dial_one(next, Tfo::Off, &bind, congestion.as_ref()).await });
                }
                next_timer = (queue.len() > 0 && in_flight.len() < max_concurrent)
                    .then(|| Box::pin(tokio::time::sleep(try_delay)));
            }
        }
    }
    Err(last)
}

async fn dial(target: impl ToSocketAddrs, tfo: Tfo, bind: &BindOptions) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = lookup_host(target).await?.collect();
    let filtered = bind.filter_addresses(&addresses)?;
    dial_sequential(&filtered, tfo, bind, None).await
}

/// The size for a socket that carries a whole tunnel, whose protocol asks for `preferred`. Only
/// a size that the user set (`fixed`) may be less: that of a profile is meant for the sockets of
/// single sessions, and a tunnel over a long path has more than that on its way.
pub(super) fn resolve_udp_buffer_size(configured: usize, fixed: bool, preferred: usize) -> usize {
    if fixed && configured > 0 {
        configured
    } else {
        configured.max(preferred)
    }
}

/// Best-effort SO_RCVBUF / SO_SNDBUF tuning for high-throughput UDP endpoints (e.g. QUIC/HY2).
#[cfg(not(any(unix, windows)))]
pub fn tune_udp_socket<S>(_socket: &S, _preferred: usize) {}

/// Sets a buffer size past `net.core.{r,w}mem_max`, which takes `CAP_NET_ADMIN`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn force_buffer(sock: &socket2::SockRef<'_>, option: libc::c_int, bytes: usize) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(size) = libc::c_int::try_from(bytes) else {
        return false;
    };
    // SAFETY: the socket is open for as long as `sock` borrows it, and `size` is a c_int.
    size > 0
        && unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                std::ptr::from_ref(&size).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } == 0
}

#[cfg(any(unix, windows))]
fn tune_udp_buffer_pair(sock: socket2::SockRef<'_>, recv_bytes: usize, send_bytes: usize) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (recv_bytes, send_bytes) = {
        let left = |bytes: usize, option| {
            if force_buffer(&sock, option, bytes) {
                0
            } else {
                bytes
            }
        };
        (
            left(recv_bytes, libc::SO_RCVBUFFORCE),
            left(send_bytes, libc::SO_SNDBUFFORCE),
        )
    };
    if recv_bytes > 0 {
        for &size in &[
            recv_bytes,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if size > recv_bytes {
                continue;
            }
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    if send_bytes > 0 {
        for &size in &[
            send_bytes,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if size > send_bytes {
                continue;
            }
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
    }
}

#[cfg(any(unix, windows))]
fn apply_default_udp_buffers(socket: &impl AsSockRef) {
    let sock = socket.as_sock_ref();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        super::socket::disable_udp_connreset(sock.as_raw_socket());
    }
    let rcv = udp_recv_buffer_bytes();
    let snd = udp_send_buffer_bytes();
    if rcv > 0 || snd > 0 {
        tune_udp_buffer_pair(sock, rcv, snd);
    }
}

#[cfg(not(any(unix, windows)))]
fn apply_default_udp_buffers<S>(_socket: &S) {}

#[cfg(unix)]
trait AsSockRef: std::os::fd::AsFd + Sized {
    fn as_sock_ref(&self) -> socket2::SockRef<'_> {
        socket2::SockRef::from(self)
    }
}
#[cfg(unix)]
impl<T: std::os::fd::AsFd> AsSockRef for T {}

#[cfg(windows)]
trait AsSockRef: std::os::windows::io::AsSocket + Sized {
    fn as_sock_ref(&self) -> socket2::SockRef<'_> {
        socket2::SockRef::from(self)
    }
}
#[cfg(windows)]
impl<T: std::os::windows::io::AsSocket> AsSockRef for T {}

/// Best-effort SO_RCVBUF / SO_SNDBUF tuning for high-throughput UDP endpoints (e.g. QUIC/HY2).
#[cfg(any(unix, windows))]
pub fn tune_udp_socket<'s>(socket: impl Into<socket2::SockRef<'s>>, preferred: usize) {
    let sock = socket.into();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        super::socket::disable_udp_connreset(sock.as_raw_socket());
    }
    let t = super::socket::socket_tuning();
    let rcv = resolve_udp_buffer_size(t.udp_recv_buffer_bytes, t.udp_recv_buffer_fixed, preferred);
    let snd = resolve_udp_buffer_size(t.udp_send_buffer_bytes, t.udp_send_buffer_fixed, preferred);
    tune_udp_buffer_pair(sock, rcv, snd);
}

/// Create and protect an egress socket before connect or the first send.
pub fn udp_socket(bind: impl std::net::ToSocketAddrs) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let socket = record_result(std::net::UdpSocket::bind(bind))?;
    mark(&socket)?;
    apply_default_udp_buffers(&socket);
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Create and protect an egress UDP socket applying interface and source IP `BindOptions`.
pub fn udp_socket_with_bind(is_ipv4: bool, bind: &BindOptions) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let local_addr = bind.local_udp_addr(is_ipv4)?;
    #[cfg(any(unix, windows))]
    {
        let domain = if is_ipv4 {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = record_result(socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ))?;
        mark_with_bind(&socket, bind)?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = bind.interface.as_deref() {
            record_result(bind_interface(&socket, iface))?;
        }
        record_result(socket.bind(&local_addr.into()))?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let socket = record_result(std::net::UdpSocket::bind(local_addr))?;
        mark_with_bind(&socket, bind)?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = bind.interface.as_deref() {
            record_result(bind_interface(&socket, iface))?;
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// Create an inbound UDP listener socket, optionally bound to a specific network interface.
pub fn std_udp_listener_with_interface(
    address: SocketAddr,
    reuse_addr: bool,
    interface: Option<&str>,
) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let address = wildcard(address, ipv6_supported);
    #[cfg(any(unix, windows))]
    {
        let domain = socket2::Domain::for_address(address);
        let socket = record_result(socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ))?;
        accept_both_families(&socket, address)?;
        if reuse_addr || interface.is_some() {
            socket.set_reuse_address(true)?;
        }
        apply_default_udp_buffers(&socket);
        if let Some(iface) = interface {
            record_result(bind_interface(&socket, iface))?;
        }
        record_result(socket.bind(&address.into()))?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = reuse_addr;
        let socket = record_result(std::net::UdpSocket::bind(address))?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = interface {
            record_result(bind_interface(&socket, iface))?;
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

pub async fn bind_udp(address: impl ToSocketAddrs) -> io::Result<tokio::net::UdpSocket> {
    check_capacity()?;
    let sock = record_result(tokio::net::UdpSocket::bind(address).await)?;
    apply_default_udp_buffers(&sock);
    Ok(sock)
}

pub fn bind_udp_with_interface(
    address: SocketAddr,
    interface: Option<&str>,
) -> io::Result<tokio::net::UdpSocket> {
    let std_sock = std_udp_listener_with_interface(address, false, interface)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

pub fn is_transient_udp_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::InvalidData
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(error.raw_os_error(), Some(90 | 105)) {
        // EMSGSIZE | ENOBUFS
        return true;
    }
    #[cfg(target_os = "macos")]
    if matches!(error.raw_os_error(), Some(40 | 55)) {
        // EMSGSIZE | ENOBUFS
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10040 | 10052 | 10054 | 10055)) {
        // WSAEMSGSIZE | WSAENETRESET | WSAECONNRESET | WSAENOBUFS
        return true;
    }
    false
}
