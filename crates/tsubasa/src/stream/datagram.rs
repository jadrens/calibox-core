// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Unreliable per-stream datagrams (RFC 9221 / RFC 9298 style).

use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use super::conn::StreamConn;
use super::stream::StreamInner;

pub const ERR_DATAGRAM_TOO_LARGE: &str = "stream: datagram too large for a packet";
pub const MAX_DATAGRAMS_OUT: usize = 64;
pub const MAX_DATAGRAMS_IN: usize = 64;
pub const DATAGRAM_MAX_AGE: Duration = Duration::from_millis(50);
pub const DATAGRAM_OVERHEAD: usize = 64;

/// A datagram queued to be sent on a stream.
pub struct OutDatagram {
    pub stream_id: u64,
    pub data: Vec<u8>,
    pub at: Instant,
}

pub(crate) fn send_datagram(
    conn: &Arc<StreamConn>,
    inner: &Arc<StreamInner>,
    data: &[u8],
) -> io::Result<()> {
    if data.len() > conn.max_datagram() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            ERR_DATAGRAM_TOO_LARGE,
        ));
    }
    // Check stream state first, release lock before acquiring conn.shared.
    {
        let s = inner.state.lock();
        if let Some(err) = &s.err {
            return Err(err.to_io());
        }
        if s.reset_sent || s.reset_recv || s.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream: closed",
            ));
        }
    }
    conn.enqueue_datagram(inner.id, data.to_vec())
}

pub(crate) async fn read_datagram(inner: &Arc<StreamInner>) -> io::Result<Vec<u8>> {
    poll_fn(|cx| {
        let mut s = inner.state.lock();
        if let Some(p) = s.dg_in.pop_front() {
            return Poll::Ready(Ok(p));
        }
        if s.fin_recv {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream: EOF",
            )));
        }
        if let Some(err) = &s.err {
            return Poll::Ready(Err(err.to_io()));
        }
        if s.read_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stream: closed",
            )));
        }
        s.dg_waker = Some(cx.waker().clone());
        Poll::Pending
    })
    .await
}
