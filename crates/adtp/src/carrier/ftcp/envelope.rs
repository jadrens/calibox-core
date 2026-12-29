//! Segments as a kernel driver and `calibox` hand them to each other: UDP datagrams that begin with
//! what the TCP header needs. Both headers together are as long as a TCP header.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;

use bytes::Bytes;
use tokio::net::UdpSocket;

use super::canonical;
use super::device::{Inbound, Outbound, in_batches};
use super::fastopen::{Tfo, parse_options};
use super::segment::{SYN, Tcp, handshake_options};

/// Marks a datagram for the driver, in the byte with the header length. Without it, two
/// ends whose drivers do nothing would understand each other, in plain sight as UDP.
pub(crate) const TO_CONVERT: u8 = 0x80;

/// Datagrams taken from the socket in one go.
const BATCH: usize = 32;
const LARGEST: usize = 65_536;

/// The datagram that the driver turns into this segment.
pub(crate) fn datagram(segment: &Outbound<'_>) -> Vec<u8> {
    let (h, inner) = (&segment.header, segment.payload);
    let (options, options_len) = if h.flags & SYN != 0 {
        handshake_options(h)
    } else {
        ([0; 24], 0)
    };
    let mut out = Vec::with_capacity(12 + options_len + 2 + inner.len());
    out.extend_from_slice(&[b'M', b'M', TO_CONVERT | (20 + options_len as u8), h.flags]);
    out.extend_from_slice(&h.seq.to_be_bytes());
    out.extend_from_slice(&h.ack.to_be_bytes());
    out.extend_from_slice(&options[..options_len]);
    if segment.framed {
        out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(inner);
    out
}

/// The TCP header and the payload that the driver put into a datagram.
pub(crate) fn parse_datagram(data: &[u8], src_port: u16, dst_port: u16) -> Option<(Tcp, &[u8])> {
    let h = data
        .first_chunk::<12>()
        .filter(|h| h.starts_with(b"MM") && h[2] & TO_CONVERT == 0)?;
    let header_len = usize::from(h[2]).max(20);
    let (mss, tfo) = match h[3] & SYN {
        0 => (None, Tfo::None),
        _ => parse_options(data.get(12..header_len - 8)?),
    };
    let tcp = Tcp {
        src_port,
        dst_port,
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        flags: h[3],
        header_len,
        mss,
        tfo,
    };
    Some((tcp, data.get(header_len - 8..)?))
}

/// The socket whose datagrams a driver converts.
pub(crate) struct Envelopes {
    socket: UdpSocket,
    local_addr: SocketAddr,
    buf: Mutex<Vec<u8>>,
}

impl Envelopes {
    pub(crate) fn new(socket: UdpSocket) -> io::Result<Self> {
        Ok(Self {
            local_addr: socket.local_addr()?,
            socket,
            buf: Mutex::new(vec![0; LARGEST]),
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// `dst` in the family of the socket, which may be IPv6 for peers of both.
    fn name(&self, dst: SocketAddr) -> SocketAddr {
        match dst {
            SocketAddr::V4(v4) if self.local_addr.is_ipv6() => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            dst => dst,
        }
    }

    /// See [`super::device::Device::try_send`].
    pub(crate) fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        in_batches(segments, 1, |segment| {
            self.try_send_plain(segment[0].header.dst, &datagram(&segment[0]))
                .map(|()| 1)
        })
    }

    pub(crate) fn try_send_plain(&self, dst: SocketAddr, packet: &[u8]) -> io::Result<()> {
        self.socket.try_send_to(packet, self.name(dst)).map(drop)
    }

    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.socket.writable().await
    }

    /// See [`super::device::Device::recv`].
    pub(crate) async fn recv(&self, queue: &mut VecDeque<Inbound>) -> io::Result<()> {
        loop {
            self.socket.readable().await?;
            match self.try_recv(queue) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
        }
    }

    fn try_recv(&self, queue: &mut VecDeque<Inbound>) -> io::Result<()> {
        let mut buf = self.buf.lock().unwrap();
        for taken in 0..BATCH {
            let (n, src) = match self.socket.try_recv_from(&mut buf) {
                Ok(got) => got,
                Err(e) if taken == 0 => return Err(e),
                // An error that is not over comes back with the next call.
                Err(_) => break,
            };
            let (data, src) = (&buf[..n], canonical(src));
            let (tcp, payload) = match parse_datagram(data, src.port(), self.local_addr.port()) {
                Some((tcp, payload)) => (Some(tcp), payload),
                // Too short, or marked for a driver that is missing here.
                None if data.starts_with(b"MM") => continue,
                None => (None, data),
            };
            queue.push_back(Inbound {
                src,
                dst_ip: self.local_addr.ip(),
                tcp,
                payload: Bytes::copy_from_slice(payload),
            });
        }
        Ok(())
    }
}
