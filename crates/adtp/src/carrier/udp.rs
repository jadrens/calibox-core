//! Standard UDP `PacketCarrier` backend (no Fake-TCP header; ideal for tests, loopback,
//! netem weak-network simulation, and open UDP paths).

use std::io;
use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use calibox_transport::net::UdpBatch;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::{CarrierFuture, PacketCarrier};

/// UDP packet carrier backed by `tokio::net::UdpSocket`.
pub struct UdpCarrier {
    socket: UdpSocket,
    batch: UdpBatch,
}

impl UdpCarrier {
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::bind_with_options(addr, &calibox_transport::net::BindOptions::default()).await
    }

    pub async fn bind_with_options(
        addr: SocketAddr,
        bind: &calibox_transport::net::BindOptions,
    ) -> io::Result<Self> {
        let socket = Self::open_socket(addr, bind)?;
        Ok(Self::from_socket(UdpSocket::from_std(socket.into())?))
    }

    pub(super) fn open_socket(
        addr: SocketAddr,
        bind: &calibox_transport::net::BindOptions,
    ) -> io::Result<Socket> {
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
        Ok(sock)
    }

    pub fn from_socket(socket: UdpSocket) -> Self {
        Self {
            socket,
            batch: UdpBatch::new(),
        }
    }

    pub fn inner_socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// See `UdpBatch::recv`.
    pub(super) async fn recv_batch(
        &self,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<(Bytes, SocketAddr)> {
        self.batch.recv(&self.socket, take).await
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

    fn supports_segments(&self) -> bool {
        self.batch.supports_segments()
    }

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

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        self.batch.try_send(&self.socket, dst, data, segment)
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
            if let Some((pkt, src)) = self.batch.pop() {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok((n, src));
            }
            self.socket.recv_from(buf).await
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.batch.pop()
    }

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
