//! Native ICMPv4/ICMPv6 Echo execution and internal proxy tunnel framing.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::net::BindOptions;

/// Internal magic target used to tunnel ICMP Echo requests over any stream-capable outbound
/// (`vless`, `dirtls`, `hy2`, `ss`, `ss2022+adtp`, `socks5`, `http`, including multi-hop relays)
/// to a `calibox-core` exit node.
pub const TUNNEL_HOST: &str = "sp.v1.icmp.calibox.internal";
pub const TUNNEL_PORT: u16 = 1;

const WIRE_VERSION: u8 = 1;
const MAX_HOST_LEN: usize = 255;
pub const MAX_ICMP_PAYLOAD: usize = 65_507;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IcmpTargetMode {
    Proxy,
    Direct { interface: Option<String> },
}

#[derive(Clone, Debug)]
pub struct IcmpEchoRequest {
    pub inbound: String,
    pub source: IpAddr,
    pub target: IpAddr,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
    pub mode: IcmpTargetMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpEchoReply {
    pub id: u16,
    pub seq: u16,
    pub ttl: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelEchoRequest {
    pub host: String,
    pub prefer_v6: bool,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelEchoResponse {
    pub ok: bool,
    pub ttl: u8,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

pub async fn write_tunnel_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &TunnelEchoRequest,
) -> io::Result<()> {
    let host_bytes = req.host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > MAX_HOST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ICMP tunnel host length",
        ));
    }
    if req.payload.len() > MAX_ICMP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP payload exceeds maximum datagram size",
        ));
    }
    let mut header = Vec::with_capacity(1 + 2 + host_bytes.len() + 1 + 2 + 2 + 2);
    header.push(WIRE_VERSION);
    header.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    header.extend_from_slice(host_bytes);
    header.push(u8::from(req.prefer_v6));
    header.extend_from_slice(&req.id.to_be_bytes());
    header.extend_from_slice(&req.seq.to_be_bytes());
    header.extend_from_slice(&(req.payload.len() as u16).to_be_bytes());
    writer.write_all(&header).await?;
    if !req.payload.is_empty() {
        writer.write_all(&req.payload).await?;
    }
    writer.flush().await
}

pub async fn read_tunnel_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<TunnelEchoRequest>> {
    let mut ver = [0u8; 1];
    match reader.read_exact(&mut ver).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    if ver[0] != WIRE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported ICMP tunnel version {}", ver[0]),
        ));
    }
    let host_len = reader.read_u16().await? as usize;
    if host_len == 0 || host_len > MAX_HOST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ICMP tunnel host length",
        ));
    }
    let mut host_buf = vec![0u8; host_len];
    reader.read_exact(&mut host_buf).await?;
    let host = String::from_utf8(host_buf).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in ICMP tunnel host")
    })?;
    let mut tail = [0u8; 7];
    reader.read_exact(&mut tail).await?;
    let prefer_v6 = tail[0] != 0;
    let id = u16::from_be_bytes([tail[1], tail[2]]);
    let seq = u16::from_be_bytes([tail[3], tail[4]]);
    let payload_len = u16::from_be_bytes([tail[5], tail[6]]) as usize;
    if payload_len > MAX_ICMP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ICMP tunnel payload too large",
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(TunnelEchoRequest {
        host,
        prefer_v6,
        id,
        seq,
        payload,
    }))
}

pub async fn write_tunnel_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &TunnelEchoResponse,
) -> io::Result<()> {
    if resp.payload.len() > MAX_ICMP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP reply payload too large",
        ));
    }
    let mut header = [0u8; 8];
    header[0] = if resp.ok { 0 } else { 1 };
    header[1] = resp.ttl;
    header[2..4].copy_from_slice(&resp.id.to_be_bytes());
    header[4..6].copy_from_slice(&resp.seq.to_be_bytes());
    header[6..8].copy_from_slice(&(resp.payload.len() as u16).to_be_bytes());
    writer.write_all(&header).await?;
    if !resp.payload.is_empty() {
        writer.write_all(&resp.payload).await?;
    }
    writer.flush().await
}

pub async fn read_tunnel_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<TunnelEchoResponse> {
    let mut header = [0u8; 8];
    reader.read_exact(&mut header).await?;
    let ok = header[0] == 0;
    let ttl = header[1];
    let id = u16::from_be_bytes([header[2], header[3]]);
    let seq = u16::from_be_bytes([header[4], header[5]]);
    let payload_len = u16::from_be_bytes([header[6], header[7]]) as usize;
    if payload_len > MAX_ICMP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ICMP tunnel reply payload too large",
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(TunnelEchoResponse {
        ok,
        ttl,
        id,
        seq,
        payload,
    })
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
    use std::os::fd::{AsRawFd, OwnedFd};
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use tokio::io::unix::AsyncFd;

    let target_ip = target_ip.to_canonical();
    ensure!(
        !target_ip.is_unspecified() && !target_ip.is_multicast(),
        "invalid non-unicast ICMP destination {target_ip}"
    );
    if let IpAddr::V4(v4) = target_ip {
        ensure!(v4 != Ipv4Addr::BROADCAST, "refusing broadcast ICMP destination");
    }
    ensure!(
        payload.len() <= MAX_ICMP_PAYLOAD,
        "ICMP payload too large ({} bytes)",
        payload.len()
    );

    let is_v4 = target_ip.is_ipv4();
    if is_v4 {
        ensure!(bind.allows_ipv4(), "IPv4 ICMP disallowed by IPv6-only bind-address");
    } else {
        ensure!(bind.allows_ipv6(), "IPv6 ICMP disallowed by IPv4-only bind-address");
    }

    let (domain, proto) = if is_v4 {
        (Domain::IPV4, Protocol::ICMPV4)
    } else {
        (Domain::IPV6, Protocol::ICMPV6)
    };

    let (socket, is_raw) = match Socket::new(domain, Type::DGRAM.nonblocking().cloexec(), Some(proto))
    {
        Ok(sock) => (sock, false),
        Err(dgram_err) => match Socket::new(domain, Type::RAW.nonblocking().cloexec(), Some(proto))
        {
            Ok(sock) => (sock, true),
            Err(raw_err) => {
                bail!(
                    "open ICMP socket failed (dgram: {dgram_err}; raw: {raw_err})"
                );
            }
        },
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

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn send_icmp_echo(
    _target_ip: IpAddr,
    _id: u16,
    _seq: u16,
    _payload: &[u8],
    _bind: &BindOptions,
    _timeout_dur: Duration,
) -> Result<IcmpEchoReply> {
    bail!("native ICMP forwarding is only supported on Linux and Android")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tunnel_framing_roundtrips_multiple_frames() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let req1 = TunnelEchoRequest {
            host: "example.com".into(),
            prefer_v6: false,
            id: 0x1234,
            seq: 1,
            payload: b"hello".to_vec(),
        };
        let req2 = TunnelEchoRequest {
            host: "2001:4860:4860::8888".into(),
            prefer_v6: true,
            id: 0x1234,
            seq: 2,
            payload: Vec::new(),
        };
        write_tunnel_request(&mut client, &req1).await.unwrap();
        write_tunnel_request(&mut client, &req2).await.unwrap();
        drop(client);

        assert_eq!(read_tunnel_request(&mut server).await.unwrap(), Some(req1));
        assert_eq!(read_tunnel_request(&mut server).await.unwrap(), Some(req2));
        assert_eq!(read_tunnel_request(&mut server).await.unwrap(), None);
    }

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
