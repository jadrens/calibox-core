//! Standard UDP `PacketCarrier` backend (no Fake-TCP header; ideal for tests, loopback,
//! netem weak-network simulation, and open UDP paths).

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::{CarrierFuture, PacketCarrier};

/// UDP packet carrier backed by `tokio::net::UdpSocket`.
pub struct UdpCarrier {
    socket: UdpSocket,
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
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);

        #[cfg(unix)]
        calibox_transport::net::mark_with_bind(&sock, bind)?;
        if let Some(ref iface) = bind.interface {
            calibox_transport::net::bind_interface(&sock, iface)?;
        }

        sock.bind(&addr.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_udp)?;
        Ok(Self { socket })
    }

    pub fn from_socket(socket: UdpSocket) -> Self {
        Self { socket }
    }

    pub fn inner_socket(&self) -> &UdpSocket {
        &self.socket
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

    #[cfg(target_os = "linux")]
    fn supports_segments(&self) -> bool {
        true
    }

    #[cfg(target_os = "linux")]
    fn try_send_segments(&self, dst: SocketAddr, data: &[u8], segment: u16) -> io::Result<()> {
        send_segments(&self.socket, dst, data, segment)
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            self.socket.send_to(packet, dst).await?;
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move { self.socket.recv_from(buf).await })
    }
}

/// UDP_SEGMENT is atomic. A rejected super-packet can be retried individually.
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
