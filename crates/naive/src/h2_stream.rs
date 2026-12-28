//! Full-duplex Tokio `AsyncRead + AsyncWrite` adapter over an HTTP/2 `CONNECT` tunnel stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wraps an `h2` `(SendStream<Bytes>, RecvStream)` pair as a byte stream with automatic
/// HTTP/2 flow-control window replenishment and clean `END_STREAM` half-close semantics.
pub struct H2Stream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    read_chunk: Bytes,
    eof: bool,
    sent_eos: bool,
}

impl H2Stream {
    pub fn new(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            read_chunk: Bytes::new(),
            eof: false,
            sent_eos: false,
        }
    }
}

fn h2_to_io_err(err: h2::Error) -> io::Error {
    if err.is_io() {
        err.into_io().expect("checked is_io()")
    } else {
        io::Error::new(io::ErrorKind::BrokenPipe, err)
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_chunk.is_empty() {
                let take = self.read_chunk.len().min(buf.remaining());
                buf.put_slice(&self.read_chunk[..take]);
                self.read_chunk.advance(take);
                return Poll::Ready(Ok(()));
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    let len = data.len();
                    if len > 0 {
                        // Immediately return consumed capacity to the peer so high-BDP
                        // streams never stall waiting for WINDOW_UPDATE frames.
                        self.recv
                            .flow_control()
                            .release_capacity(len)
                            .map_err(h2_to_io_err)?;
                        self.read_chunk = data;
                    }
                }
                Some(Err(err)) => return Poll::Ready(Err(h2_to_io_err(err))),
                None => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.sent_eos {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 stream write half already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.send.reserve_capacity(buf.len());
        match ready!(self.send.poll_capacity(cx)) {
            Some(Ok(0)) => Poll::Pending,
            Some(Ok(cap)) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(h2_to_io_err)?;
                Poll::Ready(Ok(n))
            }
            Some(Err(err)) => Poll::Ready(Err(h2_to_io_err(err))),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 peer closed stream",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_eos {
            // Half-close write side with an empty `END_STREAM` DATA frame (not RST_STREAM!)
            // so the peer can finish delivering remaining response bytes.
            let _ = self.send.send_data(Bytes::new(), true);
            self.sent_eos = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if self.sent_eos && !self.eof && !self.recv.is_end_stream() {
            // Per RFC 9113 §8.1, when the server finishes sending the response (`END_STREAM`)
            // before the client closes its request stream (e.g. Chromium Cronet
            // `BidirectionalStream` waiting on origin-initiated EOF), close with `NO_ERROR`
            // (`0x0`) instead of `h2`'s default `CANCEL` (`0x8`).
            self.send.send_reset(h2::Reason::NO_ERROR);
        }
    }
}
