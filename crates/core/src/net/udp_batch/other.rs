//! One datagram at a time.

use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;

pub(super) struct Sender;

impl Sender {
    pub(super) fn new() -> Self {
        Self
    }

    pub(super) fn supported(&self) -> bool {
        false
    }

    pub(super) fn send(
        &self,
        _socket: &UdpSocket,
        _dst: SocketAddr,
        _data: &[u8],
        _segment: u16,
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(super) struct Receiver {
    data: Vec<MaybeUninit<u8>>,
    slab: BytesMut,
}

impl Receiver {
    pub(super) fn new(_socket: &UdpSocket) -> Self {
        Self {
            data: vec![MaybeUninit::uninit(); 65_535],
            slab: BytesMut::with_capacity(65_536),
        }
    }

    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<Vec<(Bytes, SocketAddr)>> {
        let (len, from) = socket2::SockRef::from(socket).recv_from(&mut self.data)?;
        let from = from.as_socket().ok_or(io::ErrorKind::InvalidData)?;
        // SAFETY: the system initialized the first `len` bytes.
        let datagram = unsafe { &*(std::ptr::from_ref(&self.data[..len]) as *const [u8]) };
        super::reserve(&mut self.slab, len);
        let packet = take(datagram, from, &mut self.slab);
        Ok(packet.map(|packet| (packet, from)).into_iter().collect())
    }
}
