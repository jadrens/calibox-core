//! `UDP_SEGMENT`, or `sendmmsg` where it is refused, and `recvmmsg`.

use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;

use super::BATCH;

const SLOT: usize = 9216;

pub(super) struct Sender {
    #[cfg(target_os = "linux")]
    gso_ok: AtomicBool,
}

impl Sender {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            gso_ok: AtomicBool::new(true),
        }
    }

    pub(super) fn supported(&self) -> bool {
        true
    }

    pub(super) fn send(
        &self,
        socket: &UdpSocket,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        let seg = usize::from(segment);
        #[cfg(target_os = "linux")]
        if self.gso_ok.load(Ordering::Relaxed) {
            match send_segments(socket, dst, data, segment) {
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
        send_mmsg_segments(socket, dst, data, seg)
    }
}

pub(super) struct Receiver {
    data: Vec<u8>,
    names: [libc::sockaddr_storage; BATCH],
    slab: BytesMut,
}

impl Receiver {
    pub(super) fn new(_socket: &UdpSocket) -> Self {
        Self {
            data: vec![0u8; SLOT * BATCH],
            // SAFETY: all-zero sockaddr_storage is valid.
            names: unsafe { std::mem::zeroed() },
            slab: BytesMut::with_capacity(65_536),
        }
    }

    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<Vec<(Bytes, SocketAddr)>> {
        recv_mmsg_batch(socket, self, take)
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

fn send_mmsg_segments(
    socket: &UdpSocket,
    dst: SocketAddr,
    data: &[u8],
    segment: usize,
) -> io::Result<usize> {
    use socket2::SockAddr;
    use std::os::fd::AsRawFd;

    let name = SockAddr::from(dst);
    let chunks: Vec<&[u8]> = data.chunks(segment).take(BATCH).collect();
    if chunks.is_empty() {
        return Ok(0);
    }
    let mut iovs: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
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

fn recv_mmsg_batch(
    socket: &UdpSocket,
    batch: &mut Receiver,
    take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
) -> io::Result<Vec<(Bytes, SocketAddr)>> {
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    let mut iovs: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
    for (i, slot) in batch.data.chunks_exact_mut(SLOT).enumerate() {
        iovs[i].iov_base = slot.as_mut_ptr().cast();
        iovs[i].iov_len = SLOT;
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
            BATCH as _,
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
        let len = (msg.msg_len as usize).min(SLOT);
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
        super::reserve(&mut batch.slab, len);
        let start = i * SLOT;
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
