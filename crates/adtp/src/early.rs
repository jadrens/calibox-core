//! Which streams may send before the handshake of their connection is complete.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::mux::StreamState;

/// Lets the first data of a stream go out together with the handshake of its connection.
///
/// Someone who records these packets can send them again, and a server that does not notice
/// takes them for a new flow. So it opens only for a TLS `ClientHello`: whoever repeats one
/// cannot continue that handshake, and gets nothing done with it.
pub struct EarlyGate(Arc<Mutex<StreamState>>);

impl EarlyGate {
    pub(crate) fn new(state: Arc<Mutex<StreamState>>) -> Self {
        Self(state)
    }

    /// Wrap the stream that the application writes to, whatever lies between it and ADTP.
    pub fn watch<S>(self, stream: S) -> EarlyStream<S> {
        EarlyStream {
            stream,
            gate: Some(self),
        }
    }
}

/// See [`EarlyGate::watch`].
pub struct EarlyStream<S> {
    stream: S,
    gate: Option<EarlyGate>,
}

/// Whether data starts with a TLS record that holds a `ClientHello`.
fn is_client_hello(data: &[u8]) -> bool {
    matches!(data, [22, 3, 0..=4, _, _, 1, ..])
}

impl<S: AsyncRead + Unpin> AsyncRead for EarlyStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EarlyStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(gate) = self.gate.take()
            && is_client_hello(buf)
        {
            gate.0.lock().unwrap().early = true;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::is_client_hello;

    #[test]
    fn only_a_client_hello_goes_early() {
        assert!(is_client_hello(&[22, 3, 1, 2, 0, 1, 0, 1, 252, 3, 3]));
        for data in [
            &b"GET / HTTP/1.1"[..],
            b"SSH-2.0-OpenSSH_9.9",
            &[22, 3, 1, 2, 0],
            &[22, 3, 3, 0, 90, 2, 0, 0],
            &[23, 3, 3, 0, 90, 1, 0, 0],
        ] {
            assert!(!is_client_hello(data), "{data:?}");
        }
    }
}
