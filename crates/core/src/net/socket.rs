use std::{
    io,
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    time::Duration,
};
use tokio::net::{TcpSocket, TcpStream};

use super::bind::{BindOptions, validate_interface_name};

static MARK: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_IFINDEX_V4: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_IFINDEX_V6: AtomicU32 = AtomicU32::new(0);

static TCP_NODELAY: AtomicBool = AtomicBool::new(true);
static TCP_LISTEN_BACKLOG: AtomicU32 = AtomicU32::new(1024);
static TCP_KEEPALIVE_SECS: AtomicU32 = AtomicU32::new(0);
static TCP_RECV_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static TCP_SEND_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static UDP_RECV_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static UDP_SEND_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static UDP_RECV_BUFFER_FIXED: AtomicBool = AtomicBool::new(false);
static UDP_SEND_BUFFER_FIXED: AtomicBool = AtomicBool::new(false);

/// Process-wide kernel socket tuning parameters derived from top-level `perf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketTuning {
    pub tcp_nodelay: bool,
    pub tcp_listen_backlog: u32,
    pub tcp_keepalive_secs: u32,
    pub tcp_recv_buffer_bytes: usize,
    pub tcp_send_buffer_bytes: usize,
    pub udp_recv_buffer_bytes: usize,
    pub udp_send_buffer_bytes: usize,
    /// The size is the user's, so that a protocol that asks for more does not get it.
    pub udp_recv_buffer_fixed: bool,
    pub udp_send_buffer_fixed: bool,
}

impl Default for SocketTuning {
    fn default() -> Self {
        Self {
            tcp_nodelay: true,
            tcp_listen_backlog: 1024,
            tcp_keepalive_secs: 0,
            tcp_recv_buffer_bytes: 0,
            tcp_send_buffer_bytes: 0,
            udp_recv_buffer_bytes: 0,
            udp_send_buffer_bytes: 0,
            udp_recv_buffer_fixed: false,
            udp_send_buffer_fixed: false,
        }
    }
}

/// Atomically install process-wide kernel socket tuning parameters.
pub fn configure_socket_tuning(tuning: SocketTuning) {
    TCP_NODELAY.store(tuning.tcp_nodelay, Ordering::Relaxed);
    TCP_LISTEN_BACKLOG.store(
        tuning.tcp_listen_backlog.clamp(16, 65535),
        Ordering::Relaxed,
    );
    TCP_KEEPALIVE_SECS.store(tuning.tcp_keepalive_secs.min(7200), Ordering::Relaxed);
    TCP_RECV_BUFFER_BYTES.store(tuning.tcp_recv_buffer_bytes, Ordering::Relaxed);
    TCP_SEND_BUFFER_BYTES.store(tuning.tcp_send_buffer_bytes, Ordering::Relaxed);
    UDP_RECV_BUFFER_BYTES.store(tuning.udp_recv_buffer_bytes, Ordering::Relaxed);
    UDP_SEND_BUFFER_BYTES.store(tuning.udp_send_buffer_bytes, Ordering::Relaxed);
    UDP_RECV_BUFFER_FIXED.store(tuning.udp_recv_buffer_fixed, Ordering::Relaxed);
    UDP_SEND_BUFFER_FIXED.store(tuning.udp_send_buffer_fixed, Ordering::Relaxed);
}

/// Snapshot currently configured kernel socket tuning parameters.
pub fn socket_tuning() -> SocketTuning {
    SocketTuning {
        tcp_nodelay: TCP_NODELAY.load(Ordering::Relaxed),
        tcp_listen_backlog: TCP_LISTEN_BACKLOG.load(Ordering::Relaxed),
        tcp_keepalive_secs: TCP_KEEPALIVE_SECS.load(Ordering::Relaxed),
        tcp_recv_buffer_bytes: TCP_RECV_BUFFER_BYTES.load(Ordering::Relaxed),
        tcp_send_buffer_bytes: TCP_SEND_BUFFER_BYTES.load(Ordering::Relaxed),
        udp_recv_buffer_bytes: UDP_RECV_BUFFER_BYTES.load(Ordering::Relaxed),
        udp_send_buffer_bytes: UDP_SEND_BUFFER_BYTES.load(Ordering::Relaxed),
        udp_recv_buffer_fixed: UDP_RECV_BUFFER_FIXED.load(Ordering::Relaxed),
        udp_send_buffer_fixed: UDP_SEND_BUFFER_FIXED.load(Ordering::Relaxed),
    }
}

pub(super) fn tcp_listen_backlog() -> u32 {
    TCP_LISTEN_BACKLOG.load(Ordering::Relaxed).clamp(16, 65535)
}

#[cfg(any(unix, windows))]
pub(super) fn udp_recv_buffer_bytes() -> usize {
    UDP_RECV_BUFFER_BYTES.load(Ordering::Relaxed)
}

#[cfg(any(unix, windows))]
pub(super) fn udp_send_buffer_bytes() -> usize {
    UDP_SEND_BUFFER_BYTES.load(Ordering::Relaxed)
}

pub fn apply_tcp_socket_buffers(socket: &TcpSocket) {
    let rcv = TCP_RECV_BUFFER_BYTES.load(Ordering::Relaxed);
    if rcv > 0 {
        let _ = socket.set_recv_buffer_size(rcv.min(u32::MAX as usize) as u32);
    }
    let snd = TCP_SEND_BUFFER_BYTES.load(Ordering::Relaxed);
    if snd > 0 {
        let _ = socket.set_send_buffer_size(snd.min(u32::MAX as usize) as u32);
    }
}

/// Makes writes wait while more than `bytes` have not been sent yet. The queue then stays with the
/// program, which can drop old data. Has no effect where the system cannot do it.
pub fn limit_unsent(stream: &TcpStream, bytes: u32) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = socket2::SockRef::from(stream).set_tcp_notsent_lowat(bytes);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (stream, bytes);
}

pub fn apply_tcp_stream_options(stream: &TcpStream) {
    let _ = stream.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));
    let keepalive_secs = TCP_KEEPALIVE_SECS.load(Ordering::Relaxed);
    if keepalive_secs > 0 {
        #[cfg(any(unix, windows))]
        {
            let ka = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(u64::from(keepalive_secs)));
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                windows
            ))]
            let ka = ka.with_interval(Duration::from_secs(u64::from(
                (keepalive_secs / 3).clamp(5, 60),
            )));
            let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
        }
        #[cfg(not(any(unix, windows)))]
        let _ = Duration::from_secs(u64::from(keepalive_secs));
    }
}

/// Disable Windows `WSAECONNRESET` (10054) notifications on unconnected UDP sockets
/// triggered by ICMP Port Unreachable responses from closed peers.
#[cfg(windows)]
pub(super) fn disable_udp_connreset(raw_socket: std::os::windows::io::RawSocket) {
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    let raw = raw_socket as usize;
    // SAFETY: `raw` is a live Winsock UDP handle, `enable` and `bytes_returned` are valid stack
    // slots, and overlapped/completion pointers are null for synchronous SIO_UDP_CONNRESET.
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            std::ptr::from_ref(&enable).cast(),
            size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

/// Reserved bits left untouched by Android `netd` and OEM/MIUI iptables `mangle OUTPUT` rules:
/// - `0x001f_ffff` (bits 0..20): AOSP `netd` (`netId`, flags, permission, uidBillingDone)
/// - `0x0ce0_0000` (bits 21..23, 26..27): OEM policy routing (`0x4000000/0xce00000`, `0x8000000/0xce00000`)
/// - `0x6000_0000` (bits 29..30): MIUI/HyperOS `tc_wmm` (`MARK --set-xmark 0x0/0x60000000`)
/// - `0x8000_0000` (bit 31): AOSP `wakeupctrl` / signed-i32 sign bit
pub const ANDROID_FWMARK_MASK: u32 = 0x1300_0000;

/// Map a configured routing mark into Android's unused bits (`0x1300_0000`: bits 24, 25, 28),
/// avoiding AOSP `netd`, OEM policy routing, MIUI/HyperOS `tc_wmm`, and `wakeupctrl` bits so
/// `mangle OUTPUT` never clears the mark and re-routes outbound sockets back into the TUN.
pub fn android_fwmark(mark: u32) -> (u32, u32) {
    let val = if (mark & ANDROID_FWMARK_MASK) != 0 {
        mark & ANDROID_FWMARK_MASK
    } else {
        let slot = ((mark ^ (mark >> 3) ^ (mark >> 6)) % 7) + 1;
        ((slot & 0x3) << 24) | (((slot >> 2) & 0x1) << 28)
    };
    (val, ANDROID_FWMARK_MASK)
}

/// Bind outbound sockets on macOS (`IP_BOUND_IF` / `IPV6_BOUND_IF`) and Windows
/// (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) to the active physical interface index.
/// Passing `None` clears the binding for that address family.
pub fn set_outbound_interface(ifindex_v4: Option<u32>, ifindex_v6: Option<u32>) {
    OUTBOUND_IFINDEX_V4.store(ifindex_v4.unwrap_or(0), Ordering::Release);
    OUTBOUND_IFINDEX_V6.store(ifindex_v6.unwrap_or(0), Ordering::Release);
}

#[cfg(windows)]
pub(crate) fn outbound_interface_v4() -> Option<u32> {
    let idx = OUTBOUND_IFINDEX_V4.load(Ordering::Acquire);
    (idx != 0).then_some(idx)
}

#[cfg(windows)]
pub(crate) fn outbound_interface_v6() -> Option<u32> {
    let idx = OUTBOUND_IFINDEX_V6.load(Ordering::Acquire);
    (idx != 0).then_some(idx)
}

pub fn set_routing_mark(mark: u32) -> io::Result<()> {
    MARK.store(mark, Ordering::Release);
    Ok(())
}

pub fn routing_mark() -> u32 {
    MARK.load(Ordering::Acquire)
}

#[cfg(unix)]
mod vpn {
    use std::{
        io,
        os::fd::RawFd,
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
    };
    type Protect = dyn Fn(RawFd) -> io::Result<()> + Send + Sync;
    static PROTECT: RwLock<Option<Arc<Protect>>> = RwLock::new(None);
    static HAS_PROTECT: AtomicBool = AtomicBool::new(false);

    pub struct Protection {
        _private: (),
    }
    impl Drop for Protection {
        fn drop(&mut self) {
            let mut current = PROTECT.write().unwrap();
            let old = current.take();
            HAS_PROTECT.store(false, Ordering::Release);
            drop(current);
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
        HAS_PROTECT.store(true, Ordering::Release);
        Ok(Protection { _private: () })
    }
    pub(super) fn protect(fd: RawFd) -> io::Result<()> {
        if !HAS_PROTECT.load(Ordering::Acquire) {
            return Ok(());
        }
        let callback = PROTECT.read().unwrap().clone();
        if let Some(callback) = callback {
            callback(fd)?;
        }
        Ok(())
    }
}
#[cfg(unix)]
pub use vpn::install_protection;

/// socket2 has no `SockRef::domain` on macOS. getsockname reports the family even for an
/// unbound socket.
#[cfg(target_os = "macos")]
fn socket_is_ipv4(sock: &socket2::SockRef<'_>) -> io::Result<bool> {
    Ok(sock.local_addr()?.is_ipv4())
}

#[cfg(unix)]
pub fn mark(socket: &impl std::os::fd::AsFd) -> io::Result<()> {
    mark_with_bind(socket, &BindOptions::default())
}

#[cfg(unix)]
pub fn mark_with_bind(socket: &impl std::os::fd::AsFd, bind: &BindOptions) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    vpn::protect(socket.as_fd().as_raw_fd())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let effective = bind.routing_mark.unwrap_or_else(routing_mark);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = bind;
    #[cfg(target_os = "linux")]
    if effective != 0 {
        socket2::SockRef::from(socket).set_mark(effective)?;
    }
    #[cfg(target_os = "android")]
    if effective != 0 {
        let (val, _) = android_fwmark(effective);
        socket2::SockRef::from(socket).set_mark(val)?;
    }
    #[cfg(target_os = "macos")]
    {
        let sock = socket2::SockRef::from(socket);
        if let Ok(is_ipv4) = socket_is_ipv4(&sock) {
            if is_ipv4 {
                let idx = OUTBOUND_IFINDEX_V4.load(Ordering::Acquire);
                if idx != 0 {
                    let rc = unsafe {
                        libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IP,
                            libc::IP_BOUND_IF,
                            std::ptr::from_ref(&idx).cast(),
                            size_of::<u32>() as libc::socklen_t,
                        )
                    };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            } else if sock.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
                let idx = OUTBOUND_IFINDEX_V6.load(Ordering::Acquire);
                if idx != 0 {
                    let rc = unsafe {
                        libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IPV6,
                            libc::IPV6_BOUND_IF,
                            std::ptr::from_ref(&idx).cast(),
                            size_of::<u32>() as libc::socklen_t,
                        )
                    };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn socket_family(raw: std::os::windows::io::RawSocket) -> io::Result<u16> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_PROTOCOL_INFOW, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW, getsockopt,
    };
    let mut info = WSAPROTOCOL_INFOW::default();
    let mut len = size_of::<WSAPROTOCOL_INFOW>() as i32;
    // SAFETY: `info` is writable and `len` holds its size.
    let rc = unsafe {
        getsockopt(
            raw as usize,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(info.iAddressFamily as u16)
}

/// Sends the traffic of a socket through the interface with the index for its address family.
/// An IPv6 socket also gets the IPv4 one, which must work if the socket is dual-stack.
#[cfg(windows)]
pub(super) fn set_unicast_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    v4: Option<u32>,
    v6: Option<u32>,
) -> io::Result<()> {
    use std::os::windows::io::BorrowedSocket;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError,
        setsockopt,
    };

    if v4.is_none() && v6.is_none() {
        return Ok(());
    }
    let raw = socket.as_raw_socket();
    let set = |level, option, value: u32| {
        // SAFETY: `value` is a live 4-byte integer.
        let rc = unsafe {
            setsockopt(
                raw as usize,
                level,
                option,
                std::ptr::from_ref(&value).cast(),
                size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    };

    let is_ipv6 = socket_family(raw)? == AF_INET6;
    if is_ipv6 && let Some(index) = v6 {
        set(IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
    }
    if let Some(index) = v4
        && let Err(err) = set(IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    {
        // SAFETY: the caller keeps the socket open.
        let socket = unsafe { BorrowedSocket::borrow_raw(raw) };
        if !is_ipv6 || !socket2::SockRef::from(&socket).only_v6().unwrap_or(false) {
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn mark(socket: &impl std::os::windows::io::AsRawSocket) -> io::Result<()> {
    set_unicast_interface(socket, outbound_interface_v4(), outbound_interface_v6())
}

#[cfg(windows)]
pub fn mark_with_bind(
    socket: &impl std::os::windows::io::AsRawSocket,
    _bind: &BindOptions,
) -> io::Result<()> {
    mark(socket)
}

#[cfg(not(any(unix, windows)))]
pub fn mark<T>(_: &T) -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn mark_with_bind<T>(_: &T, _bind: &BindOptions) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn bind_interface(socket: &impl std::os::fd::AsFd, interface: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    validate_interface_name(interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut buf = [0u8; libc::IFNAMSIZ];
        buf[..interface.len()].copy_from_slice(interface.as_bytes());
        // SAFETY: socket is a live FD and buf is a NUL-terminated IFNAMSIZ buffer.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                buf.as_ptr().cast(),
                (interface.len() + 1) as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                err.kind(),
                format!("bind socket to interface '{interface}': {err}"),
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let c_name = std::ffi::CString::new(interface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid interface name '{interface}'"),
            )
        })?;
        // SAFETY: c_name is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown network interface '{interface}'"),
            ));
        }
        let sock = socket2::SockRef::from(socket);
        let (level, opt) = if socket_is_ipv4(&sock)? {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        };
        let rc = unsafe {
            libc::setsockopt(
                socket.as_fd().as_raw_fd(),
                level,
                opt,
                std::ptr::from_ref(&idx).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                err.kind(),
                format!("bind socket to interface '{interface}': {err}"),
            ));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = socket;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("interface-name '{interface}' is unsupported on this platform"),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn resolve_interface_index(interface: &str) -> io::Result<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn if_nametoindex(name: *const u8) -> u32;
    }

    validate_interface_name(interface)?;
    let wide: Vec<u16> = std::ffi::OsStr::new(interface)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    let mut idx: u32 = 0;

    // 1. Friendly alias (e.g. "WLAN", "Ethernet", "以太网").
    // SAFETY: `wide` is NUL-terminated UTF-16 and `luid`/`idx` are valid writable structs.
    if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } == 0
        && unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) } == 0
        && idx != 0
    {
        return Ok(idx);
    }
    // 2. NDIS canonical name (e.g. "ethernet_32768", "loopback_0").
    // SAFETY: `wide` is NUL-terminated UTF-16 and `luid`/`idx` are valid writable structs.
    if unsafe { ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) } == 0
        && unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) } == 0
        && idx != 0
    {
        return Ok(idx);
    }
    // 3. Legacy ANSI fallback (`if_nametoindex`).
    if let Ok(c_name) = std::ffi::CString::new(interface) {
        // SAFETY: `c_name` is a valid NUL-terminated C string.
        let legacy = unsafe { if_nametoindex(c_name.as_ptr().cast()) };
        if legacy != 0 {
            return Ok(legacy);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("unknown network interface '{interface}'"),
    ))
}

#[cfg(windows)]
pub fn bind_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    interface: &str,
) -> io::Result<()> {
    let index = Some(resolve_interface_index(interface)?);
    set_unicast_interface(socket, index, index)
}

/// Resolves the effective outbound interface index on Windows from `bind.interface` or the
/// active TUN bypass interface index (`None` when unbound).
#[cfg(windows)]
pub fn effective_outbound_ifindex(bind: &BindOptions, is_ipv4: bool) -> io::Result<Option<u32>> {
    if let Some(iface) = bind.interface.as_deref() {
        return resolve_interface_index(iface).map(Some);
    }
    Ok(if is_ipv4 {
        outbound_interface_v4()
    } else {
        outbound_interface_v6()
    })
}

#[cfg(not(any(unix, windows)))]
pub fn bind_interface<T>(_: &T, interface: &str) -> io::Result<()> {
    validate_interface_name(interface)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface binding is unsupported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn set_bind_address_no_port(socket: &TcpSocket) {
    use std::os::fd::AsRawFd;
    const IP_BIND_ADDRESS_NO_PORT: libc::c_int = 24;
    let val: libc::c_int = 1;
    // SAFETY: socket is a live FD and val is a valid c_int; best-effort optimization.
    unsafe {
        let _ = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            IP_BIND_ADDRESS_NO_PORT,
            std::ptr::from_ref(&val).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn set_bind_address_no_port(_: &TcpSocket) {}
