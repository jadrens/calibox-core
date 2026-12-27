// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Path MTU queries, Don't-Fragment socket marking, and `EMSGSIZE` classification
//! matching `relay/mtu*.go`.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Whether the host kernel marks UDP sockets for Path MTU discovery on its own
/// (splitting oversized packets only above the cached route MTU).
#[cfg(target_os = "linux")]
pub const MARKS_ITSELF: bool = true;
#[cfg(not(target_os = "linux"))]
pub const MARKS_ITSELF: bool = false;

/// Marks a UDP socket so packets travel with Don't-Fragment (`IP_PMTUDISC_PROBE` / `IP_DONTFRAG`)
/// and are never locally fragmented below the interface MTU.
pub fn set_dont_fragment<'s>(sock: impl Into<socket2::SockRef<'s>>, ipv6: bool) {
    let sock = sock.into();

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let (level, opt, val) = if ipv6 {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_PROBE,
            )
        } else {
            (
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            )
        };
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&val as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_MTU_DISCOVER, IP_PMTUDISC_PROBE, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU_DISCOVER,
            SOCKET, setsockopt,
        };
        let (level, opt) = if ipv6 {
            (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
        } else {
            (IPPROTO_IP, IP_MTU_DISCOVER)
        };
        let val: i32 = IP_PMTUDISC_PROBE;
        unsafe {
            let _ = setsockopt(
                sock.as_raw_socket() as SOCKET,
                level,
                opt,
                (&val as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        const IP_DONTFRAG: libc::c_int = 28;
        const IPV6_DONTFRAG: libc::c_int = 62;
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (libc::IPPROTO_IP, IP_DONTFRAG)
        };
        let val: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&val as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        use std::os::fd::AsRawFd;
        const IP_DONTFRAG: libc::c_int = 67;
        const IPV6_DONTFRAG: libc::c_int = 62;
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (libc::IPPROTO_IP, IP_DONTFRAG)
        };
        let val: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&val as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        windows,
        target_os = "macos",
        target_os = "freebsd"
    )))]
    {
        let _ = (sock, ipv6);
    }
}

/// Queries the kernel's known route MTU on a connected UDP socket (`>= 576`), or `None`.
pub fn route_mtu<'s>(sock: impl Into<socket2::SockRef<'s>>, ipv6: bool) -> Option<usize> {
    let sock = sock.into();
    let mtu = system_mtu(&sock, ipv6);
    (mtu >= 576).then_some(mtu)
}

#[cfg(target_os = "linux")]
fn system_mtu(sock: &socket2::SockRef<'_>, ipv6: bool) -> usize {
    use std::os::fd::AsRawFd;
    const IPV6_MTU_OPT: libc::c_int = 24;
    let (level, opt) = if ipv6 {
        (libc::IPPROTO_IPV6, IPV6_MTU_OPT)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc == 0 && val > 0 { val as usize } else { 0 }
}

#[cfg(windows)]
fn system_mtu(sock: &socket2::SockRef<'_>, ipv6: bool) -> usize {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_IP, IPPROTO_IPV6, SOCKET, getsockopt};
    const IP_MTU_OPT: i32 = 73;
    const IPV6_MTU_OPT: i32 = 72;
    let (level, opt) = if ipv6 {
        (IPPROTO_IPV6, IPV6_MTU_OPT)
    } else {
        (IPPROTO_IP, IP_MTU_OPT)
    };
    let mut val: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as i32;
    let rc = unsafe {
        getsockopt(
            sock.as_raw_socket() as SOCKET,
            level,
            opt,
            (&mut val as *mut i32).cast::<u8>(),
            &mut len,
        )
    };
    if rc == 0 && val > 0 { val as usize } else { 0 }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn system_mtu(_sock: &socket2::SockRef<'_>, _ipv6: bool) -> usize {
    0
}

/// Probes the kernel's route MTU toward `addr` via an ephemeral connected UDP socket
/// without transmitting any packet on the wire.
pub fn mtu_to(addr: SocketAddr) -> Option<usize> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().ok()?
    } else {
        "0.0.0.0:0".parse().ok()?
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(addr).ok()?;
    route_mtu(&sock, is_over_ipv6(addr))
}

/// Reports whether `addr` travels over IPv6 on the wire (excludes IPv4-mapped IPv6).
pub fn is_over_ipv6(addr: SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(_) => false,
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
    }
}

/// Reports whether `err` is `EMSGSIZE` / `WSAEMSGSIZE` returned for a datagram
/// exceeding the route's Path MTU (a per-packet signal, not a fatal socket error).
pub fn is_msg_size_err(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Extra bytes IPv4/IPv6 + TCP framing costs over IPv4/IPv6 + UDP (`20B` TCP vs `8B` UDP).
pub const WIRE_OVERHEAD_OVER_UDP: usize = 12;

/// Clamps `base_max_wire` against an optional link-layer `route_mtu` (`>= 576`, subtracting
/// `28` IPv4+UDP bytes), and trims `20` bytes for IPv6 and `12` bytes for FakeTCP (`faketcp_wire.go:63-91`).
pub fn max_payload_for_mtu(
    base_max_wire: usize,
    route_mtu: Option<usize>,
    ipv6: bool,
    faketcp: bool,
) -> usize {
    let mut most = match route_mtu {
        Some(ip_mtu) if ip_mtu >= 576 => base_max_wire.min(ip_mtu.saturating_sub(28)),
        _ => base_max_wire,
    };
    if ipv6 {
        most = most.saturating_sub(20);
    }
    if faketcp {
        most = most.saturating_sub(WIRE_OVERHEAD_OVER_UDP);
    }
    most
}
