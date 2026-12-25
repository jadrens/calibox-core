//! Native ICMPv4/ICMPv6 Echo execution.
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use std::{net::IpAddr, time::Duration};

#[cfg(any(target_os = "linux", target_os = "android"))]
use anyhow::{Context, ensure};
use anyhow::{Result, bail};

use crate::net::BindOptions;

pub const MAX_ICMP_PAYLOAD: usize = 65_507;

#[derive(Clone, Debug)]
pub struct IcmpEchoRequest {
    pub inbound: String,
    pub source: IpAddr,
    pub target: IpAddr,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
    /// Sends the ping through this interface.
    pub interface: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpEchoReply {
    pub id: u16,
    pub seq: u16,
    pub ttl: u8,
    pub payload: Vec<u8>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn icmpv4_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn send_icmp_echo(
    target_ip: IpAddr,
    id: u16,
    seq: u16,
    payload: &[u8],
    bind: &BindOptions,
    timeout_dur: Duration,
) -> Result<IcmpEchoReply> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::os::fd::{AsRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    let target_ip = target_ip.to_canonical();
    ensure!(
        !target_ip.is_unspecified() && !target_ip.is_multicast(),
        "invalid non-unicast ICMP destination {target_ip}"
    );
    if let IpAddr::V4(v4) = target_ip {
        ensure!(
            v4 != Ipv4Addr::BROADCAST,
            "refusing broadcast ICMP destination"
        );
    }
    ensure!(
        payload.len() <= MAX_ICMP_PAYLOAD,
        "ICMP payload too large ({} bytes)",
        payload.len()
    );

    let is_v4 = target_ip.is_ipv4();
    if is_v4 {
        ensure!(
            bind.allows_ipv4(),
            "IPv4 ICMP disallowed by IPv6-only bind-address"
        );
    } else {
        ensure!(
            bind.allows_ipv6(),
            "IPv6 ICMP disallowed by IPv4-only bind-address"
        );
    }

    let (domain, proto) = if is_v4 {
        (Domain::IPV4, Protocol::ICMPV4)
    } else {
        (Domain::IPV6, Protocol::ICMPV6)
    };

    let (socket, is_raw) =
        match Socket::new(domain, Type::DGRAM.nonblocking().cloexec(), Some(proto)) {
            Ok(sock) => (sock, false),
            Err(dgram_err) => {
                match Socket::new(domain, Type::RAW.nonblocking().cloexec(), Some(proto)) {
                    Ok(sock) => (sock, true),
                    Err(raw_err) => {
                        bail!("open ICMP socket failed (dgram: {dgram_err}; raw: {raw_err})");
                    }
                }
            }
        };

    crate::net::mark_with_bind(&socket, bind).context("mark ICMP socket")?;
    if let Some(iface) = bind.interface.as_deref() {
        crate::net::bind_interface(&socket, iface)
            .with_context(|| format!("bind ICMP socket to {iface}"))?;
    }
    let local_addr = bind.local_udp_addr(is_v4)?;
    if !local_addr.ip().is_unspecified() {
        socket
            .bind(&SockAddr::from(local_addr))
            .with_context(|| format!("bind ICMP source address {}", local_addr.ip()))?;
    }

    let enable: libc::c_int = 1;
    unsafe {
        if is_v4 {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVTTL,
                std::ptr::from_ref(&enable).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        } else {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVHOPLIMIT,
                std::ptr::from_ref(&enable).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let mut packet = Vec::with_capacity(8 + payload.len());
    packet.push(if is_v4 { 8 } else { 128 });
    packet.push(0);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(payload);
    if is_v4 {
        let cksum = icmpv4_checksum(&packet);
        packet[2..4].copy_from_slice(&cksum.to_be_bytes());
    }

    let dst_sockaddr = SockAddr::from(SocketAddr::new(target_ip, 0));
    // SAFETY: `OwnedFd` transfers sole ownership of the non-blocking socket FD into `AsyncFd`.
    let async_fd =
        unsafe { AsyncFd::register(OwnedFd::from(socket)) }.context("register ICMP AsyncFd")?;

    tokio::time::timeout(timeout_dur, async {
        loop {
            let mut guard = async_fd.writable().await?;
            let rc = unsafe {
                libc::sendto(
                    async_fd.as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                    0,
                    dst_sockaddr.as_ptr().cast(),
                    dst_sockaddr.len(),
                )
            };
            if rc >= 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err::<IcmpEchoReply, anyhow::Error>(err.into());
        }

        let mut recv_buf = vec![0u8; (64 + 8 + payload.len()).max(256)];
        let expected_type: u8 = if is_v4 { 0 } else { 129 };

        loop {
            let mut guard = async_fd.readable().await?;
            let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: recv_buf.as_mut_ptr().cast(),
                iov_len: recv_buf.len(),
            };
            let mut ctrl = [0u8; 128];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = std::ptr::from_mut(&mut peer_storage).cast();
            msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = std::ptr::from_mut(&mut iov);
            msg.msg_iovlen = 1 as _;
            msg.msg_control = ctrl.as_mut_ptr().cast();
            msg.msg_controllen = ctrl.len() as _;

            let n = unsafe { libc::recvmsg(async_fd.as_raw_fd(), &mut msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            let n = n as usize;

            if msg.msg_namelen > 0
                && let Some((_, peer_addr)) = unsafe {
                    SockAddr::try_init(|storage, len| {
                        std::ptr::copy_nonoverlapping(
                            std::ptr::from_ref(&peer_storage).cast::<u8>(),
                            storage.cast::<u8>(),
                            (msg.msg_namelen as usize).min(size_of::<libc::sockaddr_storage>()),
                        );
                        *len = msg.msg_namelen;
                        Ok(())
                    })
                }
                .ok()
                && let Some(peer_sock) = peer_addr.as_socket()
                && peer_sock.ip().to_canonical() != target_ip
            {
                continue;
            }

            let cmsg_ttl = unsafe { extract_ttl_cmsg(&msg, is_v4) };
            let (icmp_slice, ttl) = if is_v4 && is_raw {
                if n < 28 || (recv_buf[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((recv_buf[0] & 0x0f) as usize) * 4;
                if ihl < 20 || n < ihl + 8 {
                    continue;
                }
                (&recv_buf[ihl..n], cmsg_ttl.unwrap_or(recv_buf[8]))
            } else {
                if n < 8 {
                    continue;
                }
                (&recv_buf[..n], cmsg_ttl.unwrap_or(64))
            };

            if icmp_slice[0] != expected_type || icmp_slice[1] != 0 {
                continue;
            }
            let reply_id = u16::from_be_bytes([icmp_slice[4], icmp_slice[5]]);
            let reply_seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
            if reply_seq != seq {
                continue;
            }
            if is_raw && reply_id != id {
                continue;
            }
            return Ok(IcmpEchoReply {
                id,
                seq,
                ttl,
                payload: icmp_slice[8..].to_vec(),
            });
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("ICMP echo timed out for {target_ip}"))?
}

#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn extract_ttl_cmsg(msg: &libc::msghdr, is_v4: bool) -> Option<u8> {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        let hdr = unsafe { &*cmsg };
        let matched = if is_v4 {
            hdr.cmsg_level == libc::IPPROTO_IP
                && (hdr.cmsg_type == libc::IP_TTL || hdr.cmsg_type == libc::IP_RECVTTL)
        } else {
            hdr.cmsg_level == libc::IPPROTO_IPV6
                && (hdr.cmsg_type == libc::IPV6_HOPLIMIT
                    || hdr.cmsg_type == libc::IPV6_RECVHOPLIMIT)
        };
        if matched {
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            let mut raw: libc::c_int = 0;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    data,
                    std::ptr::from_mut(&mut raw).cast::<u8>(),
                    size_of::<libc::c_int>(),
                );
            }
            if let Ok(ttl) = u8::try_from(raw) {
                return Some(ttl);
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    None
}

#[cfg(windows)]
pub async fn send_icmp_echo(
    target_ip: IpAddr,
    id: u16,
    seq: u16,
    payload: &[u8],
    bind: &BindOptions,
    timeout_dur: Duration,
) -> Result<IcmpEchoReply> {
    if payload.len() > MAX_ICMP_PAYLOAD {
        bail!("ICMP payload too large ({} bytes)", payload.len());
    }
    let payload_owned = payload.to_vec();
    let bind_owned = bind.clone();
    let timeout_ms = timeout_dur.as_millis().clamp(1, u32::MAX as u128) as u32;
    tokio::task::spawn_blocking(move || {
        windows_icmp::send_blocking(target_ip, id, seq, &payload_owned, &bind_owned, timeout_ms)
    })
    .await
    .map_err(|e| anyhow::anyhow!("ICMP task join error: {e}"))?
}

#[cfg(windows)]
mod windows_icmp {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::{
            ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6SendEcho2,
            IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
        },
        Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0},
    };

    struct IcmpHandle(HANDLE);
    impl Drop for IcmpHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: handle returned by IcmpCreateFile / Icmp6CreateFile.
                unsafe {
                    IcmpCloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn send_blocking(
        target_ip: IpAddr,
        id: u16,
        seq: u16,
        payload: &[u8],
        bind: &BindOptions,
        timeout_ms: u32,
    ) -> Result<IcmpEchoReply> {
        match target_ip.to_canonical() {
            IpAddr::V4(dst) => send_v4(dst, id, seq, payload, bind, timeout_ms),
            IpAddr::V6(dst) => send_v6(dst, id, seq, payload, bind, timeout_ms),
        }
    }

    fn send_v4(
        dst: Ipv4Addr,
        id: u16,
        seq: u16,
        payload: &[u8],
        bind: &BindOptions,
        timeout_ms: u32,
    ) -> Result<IcmpEchoReply> {
        // SAFETY: IcmpCreateFile has no pointer arguments.
        let raw = unsafe { IcmpCreateFile() };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = IcmpHandle(raw);
        let src_addr = bind
            .ipv4
            .map(|ip| u32::from_ne_bytes(ip.octets()))
            .unwrap_or(0);
        let dst_addr = u32::from_ne_bytes(dst.octets());
        let reply_bytes = size_of::<ICMP_ECHO_REPLY>() + payload.len().max(32) + 64;
        let mut reply_buf = vec![0u64; reply_bytes.div_ceil(8)];
        let data_ptr = if payload.is_empty() {
            std::ptr::null()
        } else {
            payload.as_ptr().cast()
        };
        // SAFETY: handle is open, buffers are properly aligned and sized for reply_bytes.
        let count = unsafe {
            IcmpSendEcho2Ex(
                handle.0,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                src_addr,
                dst_addr,
                data_ptr,
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr().cast(),
                (reply_buf.len() * 8) as u32,
                timeout_ms,
            )
        };
        if count == 0 {
            return Err(anyhow::anyhow!(
                "IcmpSendEcho2Ex to {dst} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `count > 0` guarantees the first ICMP_ECHO_REPLY is initialized.
        let reply = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        if reply.Status != IP_SUCCESS {
            bail!("ICMPv4 echo to {dst} returned status {}", reply.Status);
        }
        let echoed = if !reply.Data.is_null() && reply.DataSize > 0 {
            let base = reply_buf.as_ptr() as usize;
            let end = base + reply_buf.len() * 8;
            let ptr = reply.Data as usize;
            let len = reply.DataSize as usize;
            if ptr >= base && ptr.saturating_add(len) <= end {
                // SAFETY: bounds checked inside `reply_buf`.
                unsafe { std::slice::from_raw_parts(reply.Data.cast::<u8>(), len) }.to_vec()
            } else {
                payload.to_vec()
            }
        } else {
            Vec::new()
        };
        Ok(IcmpEchoReply {
            id,
            seq,
            ttl: reply.Options.Ttl,
            payload: echoed,
        })
    }

    fn send_v6(
        dst: Ipv6Addr,
        id: u16,
        seq: u16,
        payload: &[u8],
        bind: &BindOptions,
        timeout_ms: u32,
    ) -> Result<IcmpEchoReply> {
        // SAFETY: Icmp6CreateFile has no pointer arguments.
        let raw = unsafe { Icmp6CreateFile() };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = IcmpHandle(raw);
        let src_ip = bind.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let src = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: src_ip.octets(),
                },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        let dst_sa = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: dst.octets() },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        let reply_bytes = size_of::<ICMPV6_ECHO_REPLY_LH>() + payload.len().max(32) + 64;
        let mut reply_buf = vec![0u64; reply_bytes.div_ceil(8)];
        let data_ptr = if payload.is_empty() {
            std::ptr::null()
        } else {
            payload.as_ptr().cast()
        };
        // SAFETY: handle is open, sockaddr structs and aligned reply buffer are valid.
        let count = unsafe {
            Icmp6SendEcho2(
                handle.0,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                &src,
                &dst_sa,
                data_ptr,
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr().cast(),
                (reply_buf.len() * 8) as u32,
                timeout_ms,
            )
        };
        if count == 0 {
            return Err(anyhow::anyhow!(
                "Icmp6SendEcho2 to {dst} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `count > 0` guarantees the first ICMPV6_ECHO_REPLY_LH is initialized.
        let reply = unsafe { &*(reply_buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
        if reply.Status != IP_SUCCESS {
            bail!("ICMPv6 echo to {dst} returned status {}", reply.Status);
        }
        Ok(IcmpEchoReply {
            id,
            seq,
            ttl: 64,
            payload: payload.to_vec(),
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
pub async fn send_icmp_echo(
    _target_ip: IpAddr,
    _id: u16,
    _seq: u16,
    _payload: &[u8],
    _bind: &BindOptions,
    _timeout_dur: Duration,
) -> Result<IcmpEchoReply> {
    bail!("native ICMP forwarding is only supported on Linux, Android, and Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_loopback_icmp_echo_preserves_id_seq_and_payload() {
        let rep = send_icmp_echo(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0x4242,
            7,
            b"calibox-ping",
            &BindOptions::default(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(rep.id, 0x4242);
        assert_eq!(rep.seq, 7);
        assert!(rep.ttl > 0);
        assert_eq!(rep.payload, b"calibox-ping");
    }
}
