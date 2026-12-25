//! Standard UDP `PacketCarrier` backend (no Fake-TCP header; ideal for tests, loopback,
//! netem weak-network simulation, and open UDP paths).

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(target_os = "linux", target_os = "android"))]
use bytes::{Bytes, BytesMut};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::{CarrierFuture, PacketCarrier};

#[cfg(any(target_os = "linux", target_os = "android"))]
const UDP_BATCH: usize = 16;
#[cfg(any(target_os = "linux", target_os = "android"))]
const UDP_SLOT: usize = 9216;

#[cfg(any(target_os = "linux", target_os = "android"))]
struct UdpRxBatch {
    data: Vec<u8>,
    names: [libc::sockaddr_storage; UDP_BATCH],
    slab: BytesMut,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl UdpRxBatch {
    fn new() -> Self {
        Self {
            data: vec![0u8; UDP_SLOT * UDP_BATCH],
            // SAFETY: all-zero sockaddr_storage is valid.
            names: unsafe { std::mem::zeroed() },
            slab: BytesMut::with_capacity(65_536),
        }
    }
}

/// UDP packet carrier backed by `tokio::net::UdpSocket`.
pub struct UdpCarrier {
    socket: UdpSocket,
    #[cfg(target_os = "linux")]
    gso_ok: AtomicBool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    rx_ready: std::sync::Mutex<VecDeque<(Bytes, SocketAddr)>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    rx_state: tokio::sync::Mutex<Option<Box<UdpRxBatch>>>,
}

impl UdpCarrier {
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::bind_with_options(addr, &calibox_transport::net::BindOptions::default()).await
    }

    pub async fn bind_with_options(
        addr: SocketAddr,
        bind: &calibox_transport::net::BindOptions,
    ) -> io::Result<Self> {
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(false);
        }
        // Best-effort enlarged socket buffers for burst tolerance.
        calibox_transport::net::tune_udp_socket(&sock, 2 * 1024 * 1024);

        calibox_transport::net::mark_with_bind(&sock, bind)?;
        if let Some(ref iface) = bind.interface {
            calibox_transport::net::bind_interface(&sock, iface)?;
        }

        let effective_addr = if addr.ip().is_unspecified() {
            if addr.is_ipv4() {
                bind.ipv4
                    .map(|ip| SocketAddr::new(ip.into(), addr.port()))
                    .unwrap_or(addr)
            } else {
                bind.ipv6
                    .map(|ip| SocketAddr::new(ip.into(), addr.port()))
                    .unwrap_or(addr)
            }
        } else {
            addr
        };
        sock.bind(&effective_addr.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_udp)?;
        Ok(Self::from_socket(socket))
    }

    pub fn from_socket(socket: UdpSocket) -> Self {
        Self {
            socket,
            #[cfg(target_os = "linux")]
            gso_ok: AtomicBool::new(true),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rx_ready: std::sync::Mutex::new(VecDeque::with_capacity(UDP_BATCH)),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rx_state: tokio::sync::Mutex::new(None),
        }
    }

    pub fn inner_socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Receive a batch and queue all packets but the first. `take` copies a datagram into the
    /// empty slab and splits it off, or drops it with `None`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) async fn recv_batch(
        &self,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<(Bytes, SocketAddr)> {
        if let Some(item) = self.rx_ready.lock().unwrap().pop_front() {
            return Ok(item);
        }
        let mut guard = self.rx_state.lock().await;
        if let Some(item) = self.rx_ready.lock().unwrap().pop_front() {
            return Ok(item);
        }
        let batch = guard.get_or_insert_with(|| Box::new(UdpRxBatch::new()));
        loop {
            let items = self
                .socket
                .async_io(tokio::io::Interest::READABLE, || {
                    recv_mmsg_batch(&self.socket, batch, &take)
                })
                .await?;
            let mut iter = items.into_iter();
            if let Some(first) = iter.next() {
                let mut q = self.rx_ready.lock().unwrap();
                q.extend(iter);
                return Ok(first);
            }
        }
    }
}

impl PacketCarrier for UdpCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        // IPv4(20) + UDP(8) = 28; IPv6(40) + UDP(8) = 48.
        let outer = if is_ipv6 { 48 } else { 28 };
        link_mtu.saturating_sub(outer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn supports_segments(&self) -> bool {
        true
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_send_segments(&self, dst: SocketAddr, data: &[u8], segment: u16) -> io::Result<()> {
        let count = if segment == 0 || data.is_empty() {
            0
        } else {
            data.len().div_ceil(usize::from(segment))
        };
        let sent = self.try_send_segments_count(dst, data, segment)?;
        if sent < count {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        } else {
            Ok(())
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        let seg = usize::from(segment);
        if seg == 0 || data.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        if self.gso_ok.load(Ordering::Relaxed) {
            match send_segments(&self.socket, dst, data, segment) {
                Ok(()) => return Ok(data.len().div_ceil(seg)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EIO | libc::EOPNOTSUPP)
                    ) =>
                {
                    // TUN / virtual devices reject UDP_SEGMENT with EIO/EINVAL: fall back
                    // cleanly to sendmmsg without disabling batching.
                    self.gso_ok.store(false, Ordering::Relaxed);
                }
                Err(e) => return Err(e),
            }
        }
        send_mmsg_segments(&self.socket, dst, data, seg)
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        match self.socket.try_send_to(packet, dst) {
            Ok(n) if n == packet.len() => Some(Ok(())),
            Ok(_) => Some(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short UDP send",
            ))),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            self.socket.send_to(packet, dst).await?;
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some((pkt, src)) = self.rx_ready.lock().unwrap().pop_front() {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok((n, src));
            }
            self.socket.recv_from(buf).await
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.rx_ready.lock().unwrap().pop_front()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(self.recv_batch(|datagram, _, slab| {
            slab.extend_from_slice(datagram);
            Some(slab.split().freeze())
        }))
    }
}

/// UDP_SEGMENT is atomic. A rejected super-packet can be retried individually or via sendmmsg.
#[cfg(target_os = "linux")]
fn send_segments(socket: &UdpSocket, dst: SocketAddr, data: &[u8], segment: u16) -> io::Result<()> {
    use socket2::{MsgHdr, SockAddr, SockRef};
    use std::mem::{offset_of, size_of};
    // Linux cmsghdr has native size_t length followed by two native ints.
    // Build the control bytes without casting potentially unaligned pointers.
    let header = size_of::<libc::cmsghdr>();
    let mut control = [0u8; size_of::<libc::cmsghdr>() + size_of::<usize>()];
    control[..size_of::<usize>()].copy_from_slice(&(header + 2).to_ne_bytes());
    let level = offset_of!(libc::cmsghdr, cmsg_level);
    let kind = offset_of!(libc::cmsghdr, cmsg_type);
    control[level..level + 4].copy_from_slice(&libc::IPPROTO_UDP.to_ne_bytes());
    control[kind..kind + 4].copy_from_slice(&libc::UDP_SEGMENT.to_ne_bytes());
    control[header..header + 2].copy_from_slice(&segment.to_ne_bytes());
    let dst = SockAddr::from(dst);
    let bufs = [io::IoSlice::new(data)];
    let msg = MsgHdr::new()
        .with_addr(&dst)
        .with_buffers(&bufs)
        .with_control(&control);
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        SockRef::from(socket).sendmsg(&msg, 0).map(|_| ())
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_mmsg_segments(
    socket: &UdpSocket,
    dst: SocketAddr,
    data: &[u8],
    segment: usize,
) -> io::Result<usize> {
    use socket2::SockAddr;
    use std::os::fd::AsRawFd;

    let name = SockAddr::from(dst);
    let chunks: Vec<&[u8]> = data.chunks(segment).take(UDP_BATCH).collect();
    if chunks.is_empty() {
        return Ok(0);
    }
    let mut iovs: [libc::iovec; UDP_BATCH] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH] = unsafe { std::mem::zeroed() };
    for (i, chunk) in chunks.iter().enumerate() {
        iovs[i].iov_base = chunk.as_ptr().cast_mut().cast();
        iovs[i].iov_len = chunk.len();
        let h = &mut msgs[i].msg_hdr;
        h.msg_name = name.as_ptr().cast_mut().cast();
        h.msg_namelen = name.len() as _;
        h.msg_iov = &mut iovs[i];
        h.msg_iovlen = 1 as _;
    }
    let fd = socket.as_raw_fd();
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        let rc = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                chunks.len() as _,
                libc::MSG_DONTWAIT as _,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_mmsg_batch(
    socket: &UdpSocket,
    batch: &mut UdpRxBatch,
    take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
) -> io::Result<Vec<(Bytes, SocketAddr)>> {
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    let mut iovs: [libc::iovec; UDP_BATCH] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH] = unsafe { std::mem::zeroed() };
    for (i, slot) in batch.data.chunks_exact_mut(UDP_SLOT).enumerate() {
        iovs[i].iov_base = slot.as_mut_ptr().cast();
        iovs[i].iov_len = UDP_SLOT;
        let h = &mut msgs[i].msg_hdr;
        h.msg_name = std::ptr::from_mut(&mut batch.names[i]).cast();
        h.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        h.msg_iov = &mut iovs[i];
        h.msg_iovlen = 1 as _;
    }
    let fd = socket.as_raw_fd();
    let rc = unsafe {
        libc::recvmmsg(
            fd,
            msgs.as_mut_ptr(),
            UDP_BATCH as _,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let count = rc as usize;
    let mut out = Vec::with_capacity(count);
    for (i, msg) in msgs[..count].iter().enumerate() {
        if msg.msg_hdr.msg_flags & (libc::MSG_TRUNC as libc::c_int) != 0 {
            continue;
        }
        let len = (msg.msg_len as usize).min(UDP_SLOT);
        let family = batch.names[i].ss_family as libc::c_int;
        let addr = unsafe {
            if family == libc::AF_INET {
                let sin = std::ptr::from_ref(&batch.names[i])
                    .cast::<libc::sockaddr_in>()
                    .read_unaligned();
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                ))
            } else if family == libc::AF_INET6 {
                let sin6 = std::ptr::from_ref(&batch.names[i])
                    .cast::<libc::sockaddr_in6>()
                    .read_unaligned();
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                ))
            } else {
                continue;
            }
        };
        let avail = batch.slab.capacity() - batch.slab.len();
        if avail < len {
            batch.slab.reserve(65_536.max(len));
        }
        let start = i * UDP_SLOT;
        if let Some(packet) = take(&batch.data[start..start + len], addr, &mut batch.slab) {
            out.push((packet, addr));
        }
    }
    Ok(out)
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn segmented_send_preserves_packet_boundaries_and_short_tail() {
    let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tx.writable().await.unwrap();
    let data = [1u8, 2, 3, 4, 5, 6, 7];
    match send_segments(&tx, rx.local_addr().unwrap(), &data, 3) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EIO | libc::EOPNOTSUPP)
            ) =>
        {
            return;
        }
        Err(e) => panic!("{e}"),
    }
    let mut buf = [0; 16];
    for expected in data.chunks(3) {
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], expected);
    }
}
