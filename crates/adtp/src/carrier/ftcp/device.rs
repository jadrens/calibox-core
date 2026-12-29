//! What sets the `ftcp-mode`s apart: how segments get to the network and back.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;

use super::segment::{Header, Tcp, ip_header_len};
use crate::carrier::CarrierFuture;

/// A segment to be sent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Outbound<'a> {
    pub(crate) header: Header,
    pub(crate) window: u16,
    /// The payload is one inner packet, and its length has to go in front of it.
    pub(crate) framed: bool,
    pub(crate) payload: &'a [u8],
}

impl<'a> Outbound<'a> {
    /// One inner packet, nothing at all, or the payload of a SYN, which brings its own lengths.
    pub(crate) fn packet(header: Header, payload: &'a [u8]) -> Self {
        let syn = header.flags & super::segment::SYN != 0;
        Self {
            header,
            window: u16::MAX,
            framed: !payload.is_empty() && !syn,
            payload,
        }
    }

    /// Bytes of a TCP stream.
    pub(crate) fn stream(header: Header, window: u16, payload: &'a [u8]) -> Self {
        Self {
            header,
            window,
            framed: false,
            payload,
        }
    }
}

/// A received segment with a valid checksum.
#[derive(Clone, Debug)]
pub(crate) struct Inbound {
    pub(crate) src: SocketAddr,
    pub(crate) dst_ip: IpAddr,
    /// `None` for a UDP datagram that no driver has converted.
    pub(crate) tcp: Option<Tcp>,
    pub(crate) payload: Bytes,
}

/// Moves the segments of one local TCP port, and knows nothing about connections.
pub(crate) trait Device: Send + Sync {
    fn local_addr(&self) -> SocketAddr;

    /// Largest IP packet, `u16::MAX` if unknown.
    fn mtu(&self, v6: bool) -> u16;

    /// The source address of segments to `dst`.
    fn source_to(&self, dst: SocketAddr) -> io::Result<IpAddr>;

    /// Send segments, all to the same destination, without waiting. Returns how many are on
    /// their way; an error means none.
    fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize>;

    /// Wait until `try_send` to `dst` is worth another attempt after `WouldBlock`.
    fn writable(&self, dst: SocketAddr) -> CarrierFuture<'_, ()>;

    /// Wait for segments and append them. May return without any. A cancelled call loses none.
    fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()>;

    /// Send a UDP datagram that stays one.
    fn try_send_plain(&self, _dst: SocketAddr, _packet: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A device, and the segments it received that nobody has taken yet.
pub(crate) struct Link {
    device: Arc<dyn Device>,
    received: tokio::sync::Mutex<VecDeque<Inbound>>,
}

impl std::ops::Deref for Link {
    type Target = dyn Device;

    fn deref(&self) -> &Self::Target {
        &*self.device
    }
}

impl Link {
    pub(crate) fn new(device: Arc<dyn Device>) -> Self {
        Self {
            device,
            received: Default::default(),
        }
    }

    /// Largest TCP payload.
    pub(crate) fn max_payload(&self, link_mtu: usize, v6: bool) -> usize {
        link_mtu
            .min(usize::from(self.mtu(v6)))
            .saturating_sub(ip_header_len(v6) + 20)
    }

    /// Send segments, all to the same destination.
    pub(crate) async fn send(&self, mut segments: &[Outbound<'_>]) -> io::Result<()> {
        while let Some(first) = segments.first() {
            match self.try_send(segments) {
                Ok(sent) => segments = &segments[sent..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.writable(first.header.dst).await?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(crate) async fn send_plain(&self, dst: SocketAddr, packet: &[u8]) -> io::Result<()> {
        loop {
            match self.try_send_plain(dst, packet) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.writable(dst).await?,
                done => return done,
            }
        }
    }

    /// The next segment. Can be cancelled at any time.
    pub(crate) async fn recv(&self) -> io::Result<Inbound> {
        let mut received = self.received.lock().await;
        loop {
            if let Some(segment) = received.pop_front() {
                return Ok(segment);
            }
            self.device.recv(&mut received).await?;
        }
    }

    /// The next segment, if one is waiting here.
    pub(crate) fn try_next(&self) -> Option<Inbound> {
        self.received.try_lock().ok()?.pop_front()
    }
}

/// Send up to `size` segments at a time with `send`, which returns how many it took. The result
/// is like that of [`Device::try_send`].
pub(crate) fn in_batches<T>(
    segments: &[T],
    size: usize,
    mut send: impl FnMut(&[T]) -> io::Result<usize>,
) -> io::Result<usize> {
    let mut sent = 0;
    while sent < segments.len() {
        let end = segments.len().min(sent + size);
        match send(&segments[sent..end]) {
            Ok(0) if sent == 0 => return Err(io::ErrorKind::WriteZero.into()),
            Ok(0) => break,
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if sent == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partly_sent_batch_reports_what_left() {
        let blocked = || Err(io::Error::from(io::ErrorKind::WouldBlock));
        let mut step = 0;
        let sent = in_batches(&[(); 20], 16, |batch| {
            step += 1;
            match step {
                1 => Ok(5.min(batch.len())),
                _ => blocked(),
            }
        });
        assert_eq!(sent.unwrap(), 5);

        let mut step = 0;
        let sent = in_batches(&[(); 20], 16, |batch| {
            step += 1;
            match step {
                1 => Ok(batch.len()),
                2 => Err(io::ErrorKind::Interrupted.into()),
                3 => Ok(3.min(batch.len())),
                _ => blocked(),
            }
        });
        assert_eq!(sent.unwrap(), 19);

        let error = in_batches(&[(); 20], 16, |_| blocked()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(in_batches(&[(); 0], 16, |_| blocked()).unwrap(), 0);
    }
}
