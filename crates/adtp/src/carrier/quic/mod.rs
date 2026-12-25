//! `adtp-udp-quic`: ADTP over UDP in the shape of a QUIC v1 connection.
//!
//! Every path looks like a browser that resumes a session with 0-RTT data:
//!
//! ```text
//! client  Initial (ClientHello, first part)
//!         Initial (ClientHello, rest) | 0-RTT (ADTP CLIENT_HELLO)
//! server  Initial (ACK, ServerHello) | Handshake | 1-RTT (ADTP SERVER_HELLO)
//! client  Initial (ACK) | Handshake
//! both    1-RTT (ADTP packets)
//! ```
//!
//! The Initial packets are real: an observer can decrypt and check them. The Handshake packets are
//! random bytes, which is all an observer can see of real ones. Neither end reads any of them. What
//! the carriers have to know travels with the ADTP packets, sealed under a key from the ADTP PSK,
//! so the disguise can be lost, repeated or reordered and never holds data up.

mod client;
mod packet;
mod server;
#[cfg(test)]
mod tests;
mod tls;
mod veil;

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;

#[cfg(any(target_os = "linux", target_os = "android"))]
use bytes::{Buf, Bytes};

use super::udp::UdpCarrier;
use super::{CarrierFuture, PacketCarrier};
use crate::clock::Instant;
use crate::config::CarrierOptions;
use crate::error::{AdtpError, Result};

/// Length of the connection IDs both ends choose for the server. Clients use an empty one.
const CID: usize = 8;
type Cid = [u8; CID];
/// Size of every datagram with an Initial packet, the least RFC 9000 allows.
const DATAGRAM: usize = 1200;
/// Bounds the one-byte packet numbers of Initial packets.
const MAX_INITIALS: u8 = 100;
/// Sealed in front of a client's ADTP packet: how many Initial packets it has sent.
const CLIENT_NOTE: usize = 1;
/// Sealed in front of a server's ADTP packet: its connection ID and number of Initial packets.
const SERVER_NOTE: usize = CID + 1;
const MAX_UDP_PAYLOAD: usize = 65_507;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// An encrypted short-header ADTP packet, the only kind without readable fields behind the header.
#[inline]
fn is_data(packet: &[u8]) -> bool {
    packet.len() >= veil::MIN_DATA && packet[0] & 0x0f == 0
}

enum End {
    Client(client::Client),
    Server(server::Server),
}

/// UDP carrier whose datagrams form QUIC connections, one for each path.
pub struct QuicCarrier {
    udp: UdpCarrier,
    end: End,
}

impl QuicCarrier {
    pub(super) fn new(udp: UdpCarrier, is_server: bool, opts: &CarrierOptions) -> Result<Self> {
        if is_server {
            return Self::server(udp, &opts.psks);
        }
        match (opts.psks.as_slice(), &opts.sni) {
            ([psk], Some(sni)) => Ok(Self::client(udp, psk, sni)),
            _ => Err(AdtpError::InvalidConfig(
                "adtp-udp-quic requires a psk and an sni".into(),
            )),
        }
    }

    /// `sni` is the server name in the ClientHello.
    pub fn client(udp: UdpCarrier, psk: &[u8; 32], sni: &str) -> Self {
        Self {
            udp,
            end: End::Client(client::Client::new(psk, sni)),
        }
    }

    pub fn server(udp: UdpCarrier, psks: &[[u8; 32]]) -> Result<Self> {
        if psks.is_empty() || psks.len() > usize::from(u16::MAX) {
            return Err(AdtpError::InvalidConfig(
                "adtp-udp-quic requires 1 to 65535 psks".into(),
            ));
        }
        Ok(Self {
            udp,
            end: End::Server(server::Server::new(psks)),
        })
    }

    /// Bytes in front of every data packet.
    fn header_len(&self) -> usize {
        match self.end {
            End::Client(_) => 1 + CID,
            End::Server(_) => 1,
        }
    }

    fn frame(&self, dst: SocketAddr, packet: &[u8], out: &mut Vec<u8>) -> bool {
        match &self.end {
            End::Client(client) => client.frame(packet, out),
            End::Server(server) => server.frame(dst, packet, out),
        }
    }

    fn open_with(&self, dst: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>> {
        match &self.end {
            End::Client(client) => client.open_with(packet, Instant::now()),
            End::Server(server) => server.open_with(dst, packet),
        }
    }

    fn accept(&self, buf: &mut [u8], src: SocketAddr) -> Option<Range<usize>> {
        match &self.end {
            End::Client(client) => {
                let (packet, reply) = client.accept(buf)?;
                if let Some(reply) = reply {
                    let _ = self.udp.try_send_inner(src, &reply);
                }
                Some(packet)
            }
            End::Server(server) => server.accept(buf, src),
        }
    }

    /// Frame as many leading segments as fit one GSO send. `None` during the opening.
    fn frame_segments(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        let fits = MAX_UDP_PAYLOAD / (segment + self.header_len());
        let put = |veil: &veil::Veil, dcid: &[u8], out: &mut Vec<u8>| {
            for packet in data.chunks(segment).take(fits) {
                if !is_data(packet) {
                    return None;
                }
                veil.put_data(out, dcid, packet);
            }
            Some(())
        };
        match &self.end {
            End::Client(client) => put(client.veil(), &client.dcid()?, out),
            End::Server(server) => server.with_veil(dst, |veil| put(veil, &[], out))?,
        }
    }
}

impl PacketCarrier for QuicCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.udp
            .max_inner_payload(link_mtu, is_ipv6)
            .saturating_sub(self.header_len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn supports_segments(&self) -> bool {
        self.udp.supports_segments()
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        SCRATCH.with_borrow_mut(|out| {
            out.clear();
            self.frame_segments(dst, data, usize::from(segment), out)
                .ok_or(io::ErrorKind::WouldBlock)?;
            let outer = usize::from(segment) + self.header_len();
            let outer = u16::try_from(outer).map_err(|_| io::ErrorKind::InvalidInput)?;
            self.udp.try_send_segments_count(dst, out, outer)
        })
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        SCRATCH.with_borrow_mut(|out| {
            out.clear();
            if !self.frame(dst, packet, out) {
                return None;
            }
            self.udp.try_send_inner(dst, out)
        })
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        if let End::Server(server) = &self.end {
            server.confirm(peer);
        }
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let mut out = Vec::new();
            if self.frame(dst, packet, &mut out) {
                return self.udp.send_inner(dst, &out).await;
            }
            for datagram in self.open_with(dst, packet) {
                self.udp.send_inner(dst, &datagram).await?;
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            if let Some((packet, src)) = self.udp.try_recv_packet_bytes() {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                return Ok((n, src));
            }
            loop {
                let (n, src) = self.udp.inner_socket().recv_from(buf).await?;
                if let Some(packet) = self.accept(&mut buf[..n], src) {
                    let len = packet.len();
                    buf.copy_within(packet, 0);
                    return Ok((len, src));
                }
            }
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.udp.try_recv_packet_bytes()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(self.udp.recv_batch(|datagram, src, slab| {
            slab.extend_from_slice(datagram);
            let Some(packet) = self.accept(&mut slab[..], src) else {
                slab.clear();
                return None;
            };
            slab.truncate(packet.end);
            slab.advance(packet.start);
            Some(slab.split().freeze())
        }))
    }
}
