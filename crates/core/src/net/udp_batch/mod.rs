//! Several UDP datagrams per system call, as far as the system can do it.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as sys;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
use other as sys;
#[cfg(windows)]
use windows as sys;

#[cfg(any(target_os = "linux", target_os = "android"))]
const BATCH: usize = 16;

/// Whether sockets opened from now on send and receive joined datagrams on Windows.
#[cfg_attr(not(windows), expect(unused_variables, reason = "a Windows feature"))]
pub fn configure_udp_batch(segmentation: bool, coalescing: bool) {
    #[cfg(windows)]
    windows::configure(segmentation, coalescing);
}

/// What one socket needs to send and receive in batches.
pub struct UdpBatch {
    sender: sys::Sender,
    ready: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    receiver: tokio::sync::Mutex<Option<Box<sys::Receiver>>>,
}

impl UdpBatch {
    #[expect(clippy::new_without_default, reason = "it asks the system")]
    pub fn new() -> Self {
        Self {
            sender: sys::Sender::new(),
            ready: Mutex::new(VecDeque::with_capacity(16)),
            receiver: tokio::sync::Mutex::new(None),
        }
    }

    pub fn supports_segments(&self) -> bool {
        self.sender.supported()
    }

    /// Send `data` as datagrams of `segment` bytes, the last of which may be shorter. Returns how
    /// many were sent. With an error none was.
    pub fn try_send(
        &self,
        socket: &UdpSocket,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        self.sender.send(socket, dst, data, segment)
    }

    /// The next datagram that `recv` left behind.
    pub fn pop(&self) -> Option<(Bytes, SocketAddr)> {
        self.ready.lock().unwrap().pop_front()
    }

    /// Receive a batch and queue all packets but the first. `take` copies a datagram into the
    /// empty slab and splits it off, or drops it with `None`. After the first call nothing else
    /// may read from the socket, because Windows then hands out joined datagrams.
    pub async fn recv(
        &self,
        socket: &UdpSocket,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<(Bytes, SocketAddr)> {
        if let Some(item) = self.pop() {
            return Ok(item);
        }
        let mut guard = self.receiver.lock().await;
        if let Some(item) = self.pop() {
            return Ok(item);
        }
        let receiver = guard.get_or_insert_with(|| Box::new(sys::Receiver::new(socket)));
        loop {
            let items = socket
                .async_io(tokio::io::Interest::READABLE, || {
                    receiver.receive(socket, &take)
                })
                .await?;
            let mut iter = items.into_iter();
            if let Some(first) = iter.next() {
                self.ready.lock().unwrap().extend(iter);
                return Ok(first);
            }
        }
    }
}

/// Make room for another datagram of `len` bytes.
fn reserve(slab: &mut BytesMut, len: usize) {
    if slab.capacity() - slab.len() < len {
        slab.reserve(65_536.max(len));
    }
}
