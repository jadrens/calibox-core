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
        calibox_transport::net::mark(&sock)?;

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
