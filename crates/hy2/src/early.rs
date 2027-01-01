//! A TCP stream opened in 0-RTT. The request and the first payload leave with
//! the ClientHello. If the server rejects the early data it never saw any of
//! it, so what was written is sent once more on a new stream after the full
//! handshake, up to `MAX_REPLAY` bytes. Beyond that the stream fails instead
//! of losing or guessing data.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker, ready},
};

use quinn::{ReadError, RecvStream, SendStream, WriteError};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{RwLock, watch},
};

use crate::{
    client::{Session, State},
    wire,
};

/// The reference's `maxZeroRttReplayBytes`.
pub const MAX_REPLAY: usize = 64 * 1024;

type Streams = (SendStream, RecvStream);
type Slot = Arc<Mutex<Option<Streams>>>;
type Recovery = Pin<Box<dyn Future<Output = io::Result<Streams>> + Send>>;

/// The streams that were opened on a connection before its handshake was done.
#[derive(Default)]
pub(crate) struct Early {
    /// Held for reading while one is being opened.
    opening: RwLock<()>,
    streams: Mutex<Vec<Weak<Mutex<Option<Streams>>>>>,
}

impl Early {
    /// Lets go of all of them. Streams are numbered from the start again after a refusal, and
    /// quinn forgets who waits for a new stream when an old one with its number is dropped. So
    /// this has to happen before the first new one is opened.
    pub(crate) async fn refused(&self, state: &watch::Sender<State>) {
        let _opening = self.opening.write().await;
        for stream in std::mem::take(&mut *self.streams.lock().unwrap()) {
            if let Some(stream) = stream.upgrade() {
                stream.lock().unwrap().take();
            }
        }
        state.send_replace(State::Rejected);
    }
}

pub enum Opened {
    Stream(Stream),
    /// The handshake finished without the early data. Nothing was delivered.
    Rejected,
    /// This stream took the place of the repeated authentication request.
    /// The connection is closed and must be dialed again.
    Displaced,
}

pub struct Stream {
    session: Arc<Session>,
    /// Empty from a refusal until the recovery is done.
    streams: Slot,
    /// Everything written so far, while the server may still reject it.
    replay: Option<Vec<u8>>,
    overflow: bool,
    finished: bool,
    /// The part of the TCP response read so far, until it is complete.
    head: Option<Vec<u8>>,
    recovery: Option<Recovery>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

fn rejected(error: &io::Error) -> bool {
    let Some(inner) = error.get_ref() else {
        return false;
    };
    matches!(
        inner.downcast_ref::<WriteError>(),
        Some(WriteError::ZeroRttRejected)
    ) || matches!(
        inner.downcast_ref::<ReadError>(),
        Some(ReadError::ZeroRttRejected)
    )
}

pub async fn open(session: &Arc<Session>, address: &str) -> anyhow::Result<Opened> {
    let _opening = session.early.opening.read().await;
    if !matches!(*session.state.borrow(), State::Early) {
        return Ok(Opened::Rejected);
    }
    let (mut send, recv) = session.conn.open_bi().await?;
    // The early authentication request holds stream 0. Stream numbers start
    // over when 0-RTT is rejected, and the server reads the first stream as
    // the authentication request.
    if send.id().index() == 0 {
        session
            .conn
            .close(crate::client::PROTOCOL_ERROR.into(), b"");
        return Ok(Opened::Displaced);
    }
    let frame = wire::request_frame(address)?;
    match send.write_all(&frame).await {
        Ok(()) => {}
        Err(WriteError::ZeroRttRejected) => return Ok(Opened::Rejected),
        Err(error) => return Err(error.into()),
    }
    let streams = Arc::new(Mutex::new(Some((send, recv))));
    let known = Arc::downgrade(&streams);
    session.early.streams.lock().unwrap().push(known);
    Ok(Opened::Stream(Stream {
        session: session.clone(),
        streams,
        replay: Some(frame),
        overflow: false,
        finished: false,
        head: Some(Vec::new()),
        recovery: None,
        read_waker: None,
        write_waker: None,
    }))
}

impl Stream {
    /// Stops recording once the server is known to have the early data.
    fn settle(&mut self) {
        if self.replay.is_some()
            && let State::Ready(live) = &*self.session.state.borrow()
            && live.resumed
        {
            self.replay = None;
        }
    }

    fn record(&mut self, data: &[u8]) {
        let Some(replay) = &mut self.replay else {
            return;
        };
        if replay.len() + data.len() <= MAX_REPLAY {
            replay.extend_from_slice(data);
        } else {
            self.replay = None;
            self.overflow = true;
        }
    }

    /// Takes over from a rejected stream, or returns the error to report.
    fn recover(&mut self, error: io::Error) -> io::Result<()> {
        if !rejected(&error) {
            return Err(error);
        }
        if self.overflow {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HY2 0-RTT rejected after more than 64 KiB of early data, not replayed",
            ));
        }
        let Some(replay) = self.replay.take() else {
            return Err(error);
        };
        let session = self.session.clone();
        let finished = self.finished;
        self.recovery = Some(Box::pin(async move {
            session.ready().await.map_err(io::Error::other)?;
            let (mut send, recv) = session.conn.open_bi().await?;
            send.write_all(&replay).await?;
            if finished {
                send.shutdown().await?;
            }
            Ok((send, recv))
        }));
        Ok(())
    }

    /// Polls one of the streams. One that is gone was refused.
    fn with<T>(
        &self,
        poll: impl FnOnce(&mut Streams) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match &mut *self.streams.lock().unwrap() {
            Some(streams) => poll(streams),
            None => Poll::Ready(Err(io::Error::other(WriteError::ZeroRttRejected))),
        }
    }

    fn poll_recovery(&mut self, cx: &mut Context<'_>, for_read: bool) -> Poll<io::Result<()>> {
        if let Some(recovery) = &mut self.recovery {
            match recovery.as_mut().poll(cx) {
                Poll::Pending => {
                    if for_read {
                        self.read_waker = Some(cx.waker().clone());
                    } else {
                        self.write_waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                Poll::Ready(result) => {
                    self.recovery = None;
                    let other = if for_read {
                        self.read_waker = None;
                        self.write_waker.take()
                    } else {
                        self.write_waker = None;
                        self.read_waker.take()
                    };
                    if let Some(waker) = other {
                        waker.wake();
                    }
                    *self.streams.lock().unwrap() = Some(result?);
                    self.head = Some(Vec::new());
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.poll_recovery(cx, false))?;
            self.settle();
            match ready!(self.with(|(send, _)| AsyncWrite::poll_write(Pin::new(send), cx, buf))) {
                Ok(len) => {
                    self.record(&buf[..len]);
                    return Poll::Ready(Ok(len));
                }
                Err(error) => self.recover(error)?,
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_recovery(cx, false))?;
        // Quinn sends on its own.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_recovery(cx, false))?;
            match ready!(self.with(|(send, _)| Pin::new(send).poll_shutdown(cx))) {
                Ok(()) => {
                    self.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Err(error) => self.recover(error)?,
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            ready!(self.poll_recovery(cx, true))?;
            let before = buf.filled().len();
            if let Err(error) = ready!(self.with(|(_, recv)| Pin::new(recv).poll_read(cx, buf))) {
                self.recover(error)?;
                continue;
            }
            let Some(head) = &mut self.head else {
                return Poll::Ready(Ok(()));
            };
            if buf.filled().len() == before {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            // The server has answered, so it has what was written.
            head.extend_from_slice(&buf.filled()[before..]);
            buf.set_filled(before);
            let parsed = wire::response(head).map_err(io::Error::other)?;
            self.replay = None;
            if let Some(len) = parsed {
                let rest = self.head.take().unwrap().split_off(len);
                if !rest.is_empty() {
                    buf.put_slice(&rest);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}
