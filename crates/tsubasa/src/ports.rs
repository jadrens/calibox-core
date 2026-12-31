// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Multi-port selection, reuseport UDP socket binding, and Linux batched send /
//! GRO helpers.
//!
//! Translates the core of `AFK-in-RL/tsubasa`'s `relay/ports.go`,
//! `relay/batch_linux.go`, `relay/gro_linux.go`, and `relay/listen_linux.go`.

use std::collections::HashSet;
use std::io;
use std::net::{SocketAddr, UdpSocket};

use anyhow::{Result, bail, ensure};
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};

/// Maximum number of unique ports allowed in a port set.
pub const MAX_PORTS: usize = 64;

const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;

#[cfg(target_os = "linux")]
const UDP_SEGMENT: libc::c_int = 103;
#[cfg(target_os = "linux")]
const UDP_GRO: libc::c_int = 104;
#[cfg(target_os = "linux")]
const GSO_MAX_SEGMENTS: usize = 8;
#[cfg(target_os = "linux")]
const GSO_MAX_BYTES: usize = 65_000;
#[cfg(target_os = "linux")]
const GSO_MIN_SIZE: usize = 1_000;

/// Parses a port list/range specification such as `"15300"`, `"15300-15310"`,
/// or `"15300,15310-15312"`.
///
/// Enforces between 1 and [`MAX_PORTS`] unique nonzero ports.
pub fn parse_port_range(spec: &str) -> Result<Vec<u16>> {
    let trimmed = spec.trim();
    ensure!(!trimmed.is_empty(), "ports: empty port specification");

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for part in trimmed.split(',') {
        let item = part.trim();
        ensure!(!item.is_empty(), "ports: empty entry in {spec:?}");
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("ports: invalid range start in {item:?}"))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("ports: invalid range end in {item:?}"))?;
            ensure!(
                start != 0 && end != 0 && start <= end,
                "ports: invalid port range {item:?} (must be 1..=65535 with start <= end)"
            );
            for port in start..=end {
                if seen.insert(port) {
                    out.push(port);
                    if out.len() > MAX_PORTS {
                        bail!("ports: too many ports (max {MAX_PORTS})");
                    }
                }
            }
        } else {
            let port: u16 = item
                .parse()
                .map_err(|_| anyhow::anyhow!("ports: invalid port {item:?}"))?;
            ensure!(port != 0, "ports: port must be nonzero in {spec:?}");
            if seen.insert(port) {
                out.push(port);
                if out.len() > MAX_PORTS {
                    bail!("ports: too many ports (max {MAX_PORTS})");
                }
            }
        }
    }

    ensure!(!out.is_empty(), "ports: no valid ports in {spec:?}");
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
struct PortState {
    port: u16,
    loss: f64,
    alive: bool,
    tried: bool,
}

struct SelectorState {
    ports: Vec<PortState>,
    next_untried: usize,
}

/// Thread-safe selector that prefers the alive port with the lowest observed
/// loss and rotates across untried ports.
pub struct PortSelector {
    state: Mutex<SelectorState>,
}

impl PortSelector {
    /// Creates a selector initialized with `ports`.
    pub fn new(ports: Vec<u16>) -> Self {
        let entries = ports
            .into_iter()
            .map(|port| PortState {
                port,
                loss: 0.0,
                alive: true,
                tried: false,
            })
            .collect();
        Self {
            state: Mutex::new(SelectorState {
                ports: entries,
                next_untried: 0,
            }),
        }
    }

    /// Replaces the candidate port list, keeping prior state for retained ports.
    pub fn set_ports(&self, ports: Vec<u16>) {
        let mut state = self.state.lock();
        let next = ports
            .into_iter()
            .map(|port| {
                state
                    .ports
                    .iter()
                    .copied()
                    .find(|e| e.port == port)
                    .unwrap_or(PortState {
                        port,
                        loss: 0.0,
                        alive: true,
                        tried: false,
                    })
            })
            .collect();
        state.ports = next;
        state.next_untried = 0;
    }

    /// Returns the configured port list in order.
    pub fn ports(&self) -> Vec<u16> {
        self.state.lock().ports.iter().map(|e| e.port).collect()
    }

    /// Records the latest loss rate and liveness for `port`.
    pub fn record_outcome(&self, port: u16, loss: f64, alive: bool) {
        let clamped_loss = if loss.is_finite() {
            loss.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let mut state = self.state.lock();
        if let Some(entry) = state.ports.iter_mut().find(|e| e.port == port) {
            entry.loss = clamped_loss;
            entry.alive = alive;
            entry.tried = true;
        }
    }

    /// Picks an alive port: rotates among untried alive ports first, then picks
    /// the alive port with the lowest observed loss.
    pub fn pick(&self) -> Option<u16> {
        let mut state = self.state.lock();
        let len = state.ports.len();
        if len == 0 {
            return None;
        }

        for offset in 0..len {
            let idx = (state.next_untried + offset) % len;
            let entry = state.ports[idx];
            if entry.alive && !entry.tried {
                state.next_untried = (idx + 1) % len;
                return Some(entry.port);
            }
        }

        state
            .ports
            .iter()
            .filter(|e| e.alive)
            .min_by(|a, b| a.loss.total_cmp(&b.loss))
            .map(|e| e.port)
    }
}

/// Binds a non-blocking UDP socket with optional `SO_REUSEPORT` and interface
/// binding, and enlarges send/receive buffers.
pub fn bind_udp_reuseport(
    addr: SocketAddr,
    interface: Option<&str>,
    reuse_port: bool,
) -> io::Result<UdpSocket> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;

    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    if let Some(iface) = interface {
        calibox_transport::net::bind_interface(&sock, iface)?;
    }

    sock.bind(&addr.into())?;
    let udp: UdpSocket = sock.into();
    calibox_transport::net::tune_udp_socket(&udp, UDP_SOCKET_BUFFER);
    Ok(udp)
}

/// Helpers for Linux UDP GRO and batched `sendmmsg` / GSO transmission.
pub struct BatchSocket;

impl BatchSocket {
    /// Best-effort enables `UDP_GRO` on `sock`. Returns `false` on unsupported
    /// platforms or kernels.
    pub fn enable_gro<'s>(sock: impl Into<socket2::SockRef<'s>>) -> bool {
        let sock = sock.into();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            let enabled: libc::c_int = 1;
            // SAFETY: `sock` owns a valid UDP file descriptor and `enabled` is an
            // initialized `c_int` that stays live for the duration of `setsockopt`.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_GRO,
                    (&enabled as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            rc == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sock;
            false
        }
    }

    /// Sends `pkts` in a batch to `dest` (or the connected peer when `None`).
    ///
    /// On Linux this uses `sendmmsg`, grouping eligible equal-sized runs
    /// (with an optional shorter tail) via `UDP_SEGMENT` when `use_gso` is
    /// `true`. Returns the number of packets handed to the kernel.
    pub fn send_batch(
        sock: &UdpSocket,
        pkts: &[&[u8]],
        dest: Option<SocketAddr>,
        use_gso: bool,
    ) -> io::Result<usize> {
        if pkts.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            send_batch_linux(sock, pkts, dest, use_gso)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = use_gso;
            let mut sent = 0;
            for pkt in pkts {
                let res = match dest {
                    Some(addr) => sock.send_to(pkt, addr),
                    None => sock.send(pkt),
                };
                match res {
                    Ok(_) => sent += 1,
                    Err(_) if sent > 0 => return Ok(sent),
                    Err(err) => return Err(err),
                }
            }
            Ok(sent)
        }
    }

    /// Receives a datagram (or coalesced `UDP_GRO` super-datagram on Linux) and
    /// its sender address. Returns `(bytes_read, peer, gro_segment_size)` where
    /// `gro_segment_size == 0` indicates a single uncoalesced datagram.
    pub fn recv_gro_from(
        sock: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, usize)> {
        #[cfg(target_os = "linux")]
        {
            recv_gro_linux(sock, buf, true).map(|(n, addr, seg)| (n, addr.unwrap(), seg))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (n, addr) = sock.recv_from(buf)?;
            Ok((n, addr, 0))
        }
    }

    /// Receives a datagram (or coalesced `UDP_GRO` super-datagram on Linux) on a
    /// connected socket. Returns `(bytes_read, gro_segment_size)`.
    pub fn recv_gro(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, usize)> {
        #[cfg(target_os = "linux")]
        {
            recv_gro_linux(sock, buf, false).map(|(n, _, seg)| (n, seg))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let n = sock.recv(buf)?;
            Ok((n, 0))
        }
    }

    /// Async batched send over a Tokio UDP socket (`sendmmsg` + optional
    /// `UDP_SEGMENT` GSO on Linux; sequential `send` / `send_to` elsewhere).
    pub async fn send_batch_async(
        sock: &tokio::net::UdpSocket,
        pkts: &[&[u8]],
        dest: Option<SocketAddr>,
        use_gso: bool,
    ) -> io::Result<usize> {
        if pkts.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            use std::mem::ManuallyDrop;
            use std::os::fd::{AsRawFd, FromRawFd};

            let mut offset = 0;
            while offset < pkts.len() {
                let n = sock
                    .async_io(tokio::io::Interest::WRITABLE, || {
                        // SAFETY: `sock` owns the fd for the duration of this closure;
                        // `ManuallyDrop` ensures it is never closed here.
                        let borrowed =
                            ManuallyDrop::new(unsafe { UdpSocket::from_raw_fd(sock.as_raw_fd()) });
                        send_batch_linux(&borrowed, &pkts[offset..], dest, use_gso)
                    })
                    .await?;
                if n == 0 {
                    break;
                }
                offset += n;
            }
            Ok(offset)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = use_gso;
            let mut sent = 0;
            for pkt in pkts {
                let res = match dest {
                    Some(addr) => sock.send_to(pkt, addr).await,
                    None => sock.send(pkt).await,
                };
                match res {
                    Ok(_) => sent += 1,
                    Err(_) if sent > 0 => return Ok(sent),
                    Err(err) => return Err(err),
                }
            }
            Ok(sent)
        }
    }

    /// Async `UDP_GRO`-aware `recv_from` over a Tokio UDP socket.
    /// Returns `(bytes_read, peer, gro_segment_size)`.
    pub async fn recv_gro_from_async(
        sock: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, usize)> {
        loop {
            let res = {
                #[cfg(target_os = "linux")]
                {
                    use std::mem::ManuallyDrop;
                    use std::os::fd::{AsRawFd, FromRawFd};

                    sock.async_io(tokio::io::Interest::READABLE, || {
                        let borrowed =
                            ManuallyDrop::new(unsafe { UdpSocket::from_raw_fd(sock.as_raw_fd()) });
                        recv_gro_linux(&borrowed, buf, true)
                            .map(|(n, addr, seg)| (n, addr.unwrap(), seg))
                    })
                    .await
                }
                #[cfg(not(target_os = "linux"))]
                {
                    sock.recv_from(buf).await.map(|(n, addr)| (n, addr, 0))
                }
            };
            match res {
                Err(err) if crate::mtu::is_msg_size_err(&err) => continue,
                other => return other,
            }
        }
    }

    /// Like [`Self::recv_gro_async`], of what is there already.
    pub fn try_recv_gro(
        sock: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, usize)> {
        #[cfg(target_os = "linux")]
        {
            use std::mem::ManuallyDrop;
            use std::os::fd::{AsRawFd, FromRawFd};

            sock.try_io(tokio::io::Interest::READABLE, || {
                let borrowed =
                    ManuallyDrop::new(unsafe { UdpSocket::from_raw_fd(sock.as_raw_fd()) });
                recv_gro_linux(&borrowed, buf, false).map(|(n, _, seg)| (n, seg))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            sock.try_recv(buf).map(|n| (n, 0))
        }
    }

    /// Async `UDP_GRO`-aware `recv` over a connected Tokio UDP socket.
    /// Returns `(bytes_read, gro_segment_size)`.
    pub async fn recv_gro_async(
        sock: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, usize)> {
        loop {
            let res = {
                #[cfg(target_os = "linux")]
                {
                    use std::mem::ManuallyDrop;
                    use std::os::fd::{AsRawFd, FromRawFd};

                    sock.async_io(tokio::io::Interest::READABLE, || {
                        let borrowed =
                            ManuallyDrop::new(unsafe { UdpSocket::from_raw_fd(sock.as_raw_fd()) });
                        recv_gro_linux(&borrowed, buf, false).map(|(n, _, seg)| (n, seg))
                    })
                    .await
                }
                #[cfg(not(target_os = "linux"))]
                {
                    sock.recv(buf).await.map(|n| (n, 0))
                }
            };
            match res {
                Err(err) if crate::mtu::is_msg_size_err(&err) => continue,
                other => return other,
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn decode_sockaddr(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: `ss_family == AF_INET` guarantees layout matches `libc::sockaddr_in`.
            let sin: &libc::sockaddr_in =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` guarantees layout matches `libc::sockaddr_in6`.
            let sin6: &libc::sockaddr_in6 = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        fam => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {fam}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn recv_gro_linux(
    sock: &UdpSocket,
    buf: &mut [u8],
    want_addr: bool,
) -> io::Result<(usize, Option<SocketAddr>, usize)> {
    use std::os::fd::AsRawFd;

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut cmsg_buf = [0u64; 8]; // 64 bytes, 8-byte aligned
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    if want_addr {
        msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast::<libc::c_void>();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    }
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

    // SAFETY: `sock` owns a valid UDP fd and all pointers inside `msg` stay live for the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut seg_size = 0usize;
    unsafe {
        let mut hdr = libc::CMSG_FIRSTHDR(&msg);
        while !hdr.is_null() {
            if (*hdr).cmsg_level == libc::SOL_UDP && (*hdr).cmsg_type == UDP_GRO {
                let data = libc::CMSG_DATA(hdr).cast::<u16>();
                seg_size = std::ptr::read_unaligned(data) as usize;
                break;
            }
            hdr = libc::CMSG_NXTHDR(&msg, hdr);
        }
    }
    let addr = if want_addr {
        Some(decode_sockaddr(&storage)?)
    } else {
        None
    };
    Ok((n as usize, addr, seg_size))
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CmsgBuf([u8; 32]);

#[cfg(target_os = "linux")]
fn gso_refused(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::EMSGSIZE)
    )
}

#[cfg(target_os = "linux")]
fn send_batch_linux(
    sock: &UdpSocket,
    pkts: &[&[u8]],
    dest: Option<SocketAddr>,
    use_gso: bool,
) -> io::Result<usize> {
    let mut offset = 0;
    let mut gso = use_gso;
    while offset < pkts.len() {
        match sendmmsg_once(sock, &pkts[offset..], dest, gso) {
            Ok(0) => break,
            Ok(n) => offset += n,
            Err(err) if gso && gso_refused(&err) => {
                gso = false;
            }
            Err(_) if offset > 0 => return Ok(offset),
            Err(err) => return Err(err),
        }
    }
    Ok(offset)
}

#[cfg(target_os = "linux")]
fn sendmmsg_once(
    sock: &UdpSocket,
    pkts: &[&[u8]],
    dest: Option<SocketAddr>,
    use_gso: bool,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    // SAFETY: `CMSG_SPACE` is a pure size calculation on Linux.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as libc::c_uint) } as usize;
    let can_gso = use_gso && cmsg_space <= std::mem::size_of::<CmsgBuf>();

    let sock_addr = dest.map(socket2::SockAddr::from);
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(pkts.len());
    let mut cmsgs: Vec<CmsgBuf> = Vec::new();
    let mut msg_meta: Vec<(usize, usize, usize, Option<usize>)> = Vec::with_capacity(pkts.len());

    let mut i = 0;
    while i < pkts.len() {
        let mut j = i + 1;
        if can_gso && pkts[i].len() >= GSO_MIN_SIZE {
            let seg_size = pkts[i].len();
            let mut total = seg_size;
            while j < pkts.len()
                && j - i < GSO_MAX_SEGMENTS
                && pkts[j].len() <= seg_size
                && pkts[j].len() >= GSO_MIN_SIZE
                && total + pkts[j].len() <= GSO_MAX_BYTES
            {
                total += pkts[j].len();
                let shorter = pkts[j].len() < seg_size;
                j += 1;
                if shorter {
                    break;
                }
            }
        }
        let iov_start = iovecs.len();
        for pkt in &pkts[i..j] {
            iovecs.push(libc::iovec {
                iov_base: pkt.as_ptr() as *mut libc::c_void,
                iov_len: pkt.len(),
            });
        }
        let iov_count = j - i;
        let cmsg_idx = if iov_count > 1 {
            let idx = cmsgs.len();
            cmsgs.push(CmsgBuf([0u8; 32]));
            Some(idx)
        } else {
            None
        };
        msg_meta.push((iov_start, iov_count, j, cmsg_idx));
        i = j;
    }

    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(msg_meta.len());
    for &(iov_start, iov_count, _pkt_end, cmsg_idx) in &msg_meta {
        // SAFETY: `libc::mmsghdr` is a plain C struct where all-zeros is valid.
        let mut mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
        if let Some(ref sa) = sock_addr {
            mmsg.msg_hdr.msg_name = sa.as_ptr() as *mut libc::c_void;
            mmsg.msg_hdr.msg_namelen = sa.len();
        }
        mmsg.msg_hdr.msg_iov = iovecs[iov_start..].as_ptr() as *mut libc::iovec;
        mmsg.msg_hdr.msg_iovlen = iov_count as _;

        if let Some(idx) = cmsg_idx {
            let seg_size = iovecs[iov_start].iov_len as u16;
            let buf = &mut cmsgs[idx];
            mmsg.msg_hdr.msg_control = buf.0.as_mut_ptr().cast::<libc::c_void>();
            mmsg.msg_hdr.msg_controllen = cmsg_space as _;
            // SAFETY: `buf` is 8-byte aligned and sized at least `cmsg_space` bytes,
            // so `CMSG_FIRSTHDR` returns a valid pointer inside `buf` and `CMSG_DATA`
            // has room for the `u16` segment size.
            unsafe {
                let hdr = libc::CMSG_FIRSTHDR(&mmsg.msg_hdr);
                if !hdr.is_null() {
                    (*hdr).cmsg_level = libc::SOL_UDP;
                    (*hdr).cmsg_type = UDP_SEGMENT;
                    (*hdr).cmsg_len =
                        libc::CMSG_LEN(std::mem::size_of::<u16>() as libc::c_uint) as _;
                    let data = libc::CMSG_DATA(hdr).cast::<u16>();
                    std::ptr::write_unaligned(data, seg_size);
                }
            }
        }
        msgs.push(mmsg);
    }

    // SAFETY: `sock` owns a valid UDP fd, and all pointers inside `msgs` (`msg_name`,
    // `msg_iov`, `iov_base`, `msg_control`) remain live and unmoved for the call.
    let rc = unsafe {
        libc::sendmmsg(
            sock.as_raw_fd(),
            msgs.as_mut_ptr(),
            msgs.len() as libc::c_uint,
            0,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let sent_msgs = (rc as usize).min(msg_meta.len());
    if sent_msgs == 0 {
        Ok(0)
    } else {
        Ok(msg_meta[sent_msgs - 1].2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_port_range_valid_and_invalid() {
        assert_eq!(parse_port_range("15300").unwrap(), vec![15300]);
        assert_eq!(
            parse_port_range("15300-15303").unwrap(),
            vec![15300, 15301, 15302, 15303]
        );
        assert_eq!(
            parse_port_range("15300, 15302-15304, 15300").unwrap(),
            vec![15300, 15302, 15303, 15304]
        );

        assert!(parse_port_range("").is_err());
        assert!(parse_port_range("0").is_err());
        assert!(parse_port_range("15310-15300").is_err());
        assert!(parse_port_range("15300,bad").is_err());
        assert!(parse_port_range("15300-15364").is_err()); // 65 ports > MAX_PORTS
        assert_eq!(parse_port_range("15300-15363").unwrap().len(), MAX_PORTS);
    }

    #[test]
    fn port_selector_rotates_and_prefers_lowest_loss() {
        let sel = PortSelector::new(vec![15300, 15301, 15302]);
        assert_eq!(sel.ports(), vec![15300, 15301, 15302]);

        // Rotates among untried alive ports.
        assert_eq!(sel.pick(), Some(15300));
        assert_eq!(sel.pick(), Some(15301));
        assert_eq!(sel.pick(), Some(15302));

        // Once outcomes are recorded, picks alive port with lowest loss and skips dead ones.
        sel.record_outcome(15300, 0.30, true);
        sel.record_outcome(15301, 0.05, true);
        sel.record_outcome(15302, 0.01, false);
        assert_eq!(sel.pick(), Some(15301));

        // Dead ports are all skipped.
        sel.record_outcome(15300, 0.30, false);
        sel.record_outcome(15301, 0.05, false);
        assert_eq!(sel.pick(), None);

        // Updating ports resets unknown additions as untried and alive.
        sel.set_ports(vec![15300, 15305]);
        assert_eq!(sel.pick(), Some(15305));
    }

    #[tokio::test]
    async fn batch_send_and_gro_recv_round_trip() {
        let rx_std = bind_udp_reuseport("127.0.0.1:0".parse().unwrap(), None, false).unwrap();
        rx_std.set_nonblocking(true).unwrap();
        let _ = BatchSocket::enable_gro(&rx_std);
        let rx_addr = rx_std.local_addr().unwrap();
        let rx = tokio::net::UdpSocket::from_std(rx_std).unwrap();

        let tx_std = bind_udp_reuseport("127.0.0.1:0".parse().unwrap(), None, false).unwrap();
        tx_std.set_nonblocking(true).unwrap();
        let tx = tokio::net::UdpSocket::from_std(tx_std).unwrap();

        let p0 = vec![0x11u8; 512];
        let p1 = vec![0x22u8; 512];
        let p2 = vec![0x33u8; 256];
        let sent = BatchSocket::send_batch_async(&tx, &[&p0, &p1, &p2], Some(rx_addr), true)
            .await
            .unwrap();
        assert_eq!(sent, 3);

        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while got.len() < 3 {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (n, _peer, seg) =
                tokio::time::timeout(rem, BatchSocket::recv_gro_from_async(&rx, &mut buf))
                    .await
                    .expect("timed out waiting for batch UDP packets")
                    .unwrap();
            if seg > 0 && seg < n {
                for chunk in buf[..n].chunks(seg) {
                    got.push(chunk.to_vec());
                }
            } else {
                got.push(buf[..n].to_vec());
            }
        }
        assert_eq!(got.len(), 3);
        assert!(got.contains(&p0));
        assert!(got.contains(&p1));
        assert!(got.contains(&p2));
    }
}
