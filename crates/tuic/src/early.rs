//! `ext.send-earlydata`: requests in the first flight of a resumed connection.
//!
//! TUIC derives its authentication from the finished handshake, so with 0-RTT alone a server still
//! has to wait for it. With this extension a client that has authenticated asks for a ticket on a
//! stream of its own, and shows it instead at the start of its next connection. A server takes
//! every ticket once and forgets them all when it restarts. TLS also takes its session tickets
//! once, so a recorded first flight is of no use. Nobody in the middle gets a ticket either,
//! because the authentication that precedes it is bound to the TLS connection.
//!
//! Without a valid ticket the server waits for the normal authentication, which always follows.
//! If it refuses the early data altogether, the client sends it again after the handshake.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll, Wake, Waker, ready},
    time::{Duration, Instant},
};

use anyhow::Result;
use calibox_transport::Target;
use parking_lot::Mutex;
use quinn::{ReadError, RecvStream, SendStream, WriteError};
use rand::{RngCore, rngs::OsRng};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{RwLock, RwLockReadGuard, watch},
};

use crate::config::UdpRelayMode;

pub const TICKET_LEN: usize = 32;
/// As many as TLS sessions are remembered by a server.
pub const MAX_TICKETS: usize = 4096;
/// TLS session tickets are good for a day.
const LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// What a stream, or all UDP of a connection, may send before the handshake is done. Streams then
/// wait for it. The congestion window does not allow more at first anyway.
pub const MAX_EARLY: usize = 64 * 1024;

pub type Ticket = [u8; TICKET_LEN];

/// The tickets that a server gave out.
#[derive(Default)]
pub struct Tickets(Mutex<Issued>);

#[derive(Default)]
struct Issued {
    /// The index of the user of each ticket.
    users: HashMap<Ticket, usize>,
    /// The oldest first.
    order: VecDeque<(Ticket, Instant)>,
}

impl Tickets {
    pub fn issue(&self, user: usize) -> Ticket {
        let mut ticket = [0; TICKET_LEN];
        OsRng.fill_bytes(&mut ticket);
        let Issued { users, order } = &mut *self.0.lock();
        while order
            .front()
            .is_some_and(|(_, at)| order.len() >= MAX_TICKETS || at.elapsed() > LIFETIME)
        {
            if let Some((old, _)) = order.pop_front() {
                users.remove(&old);
            }
        }
        users.insert(ticket, user);
        order.push_back((ticket, Instant::now()));
        ticket
    }

    /// The user of a ticket, which is not valid any more after this.
    pub fn take(&self, ticket: &Ticket) -> Option<usize> {
        let Issued { users, order } = &mut *self.0.lock();
        let at = order.iter().position(|(known, _)| known == ticket)?;
        let (_, issued) = order.remove(at)?;
        let user = users.remove(ticket)?;
        (issued.elapsed() <= LIFETIME).then_some(user)
    }
}

/// How the first flight of a connection fared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The handshake is still going on.
    Early,
    Accepted,
    /// The server saw nothing of it. The normal authentication has been sent.
    Rejected,
}

type Halves = (SendStream, RecvStream);
type Packet = (u16, Target, UdpRelayMode, Vec<u8>);

/// What left on a connection before its handshake was done.
pub struct Early {
    stage: watch::Sender<Stage>,
    /// Held for reading while something is being sent.
    sending: RwLock<()>,
    streams: Mutex<Vec<Weak<Mutex<Option<Halves>>>>>,
    /// In case they have to go again.
    packets: Mutex<Vec<Packet>>,
}

impl Early {
    pub fn new() -> Self {
        Self {
            stage: watch::Sender::new(Stage::Early),
            sending: RwLock::default(),
            streams: Mutex::default(),
            packets: Mutex::default(),
        }
    }

    /// While the result is held, the handshake counts as not done. `None` once it is.
    pub async fn begin(&self) -> Option<RwLockReadGuard<'_, ()>> {
        if *self.stage.borrow() != Stage::Early {
            return None;
        }
        let guard = self.sending.read().await;
        (*self.stage.borrow() == Stage::Early).then_some(guard)
    }

    /// Waits for the handshake. True if the early data arrived.
    pub async fn settled(&self) -> Result<bool> {
        let mut stage = self.stage.subscribe();
        let stage = *stage.wait_for(|stage| *stage != Stage::Early).await?;
        Ok(stage == Stage::Accepted)
    }

    /// Lets go of all refused streams. Streams are numbered from the start again after a refusal,
    /// and quinn forgets who waits for a new stream when an old one with its number is dropped.
    /// So this has to happen before the first new one is opened.
    pub async fn refused(&self) {
        let _sending = self.sending.write().await;
        for stream in std::mem::take(&mut *self.streams.lock()) {
            if let Some(stream) = stream.upgrade() {
                stream.lock().take();
            }
        }
    }

    /// The handshake is done. Returns the packets that left before.
    pub async fn settle(&self, accepted: bool) -> Vec<Packet> {
        let _sending = self.sending.write().await;
        self.stage.send_replace(if accepted {
            Stage::Accepted
        } else {
            Stage::Rejected
        });
        self.streams.lock().clear();
        std::mem::take(&mut *self.packets.lock())
    }

    pub fn remember(&self, packet: Packet) {
        let mut packets = self.packets.lock();
        if packets.iter().map(|known| known.3.len()).sum::<usize>() + packet.3.len() <= MAX_EARLY {
            packets.push(packet);
        }
    }
}

/// Reader and writer may be different tasks, and both wait for the same handshake.
#[derive(Default)]
struct Waiting([Mutex<Option<Waker>>; 2]);

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        for waker in &self.0 {
            if let Some(waker) = waker.lock().take() {
                waker.wake();
            }
        }
    }
}

const READER: usize = 0;
const WRITER: usize = 1;

type Settle = Pin<Box<dyn Future<Output = io::Result<Halves>> + Send>>;

/// A stream that began before the handshake was done.
pub struct Stream {
    /// Until the handshake is done. Empty once the server refused it.
    early: Arc<Mutex<Option<Halves>>>,
    /// Everything written so far and whether that was all, until the handshake is done.
    sent: Arc<Mutex<(Vec<u8>, bool)>>,
    settle: Settle,
    waiting: Arc<Waiting>,
    /// After the handshake.
    settled: Option<Halves>,
}

impl Stream {
    /// `head` has been written already.
    pub fn new(conn: quinn::Connection, early: Arc<Early>, halves: Halves, head: Vec<u8>) -> Self {
        let halves = Arc::new(Mutex::new(Some(halves)));
        early.streams.lock().push(Arc::downgrade(&halves));
        let sent = Arc::new(Mutex::new((head, false)));
        let (first, again) = (halves.clone(), sent.clone());
        let settle = async move {
            if early.settled().await.map_err(io::Error::other)? {
                let halves = first.lock().take();
                return halves.ok_or_else(|| io::ErrorKind::ConnectionReset.into());
            }
            let (mut send, recv) = conn.open_bi().await?;
            // Nothing is added any more, as the writer waits until this is done.
            let (data, finished) = std::mem::take(&mut *again.lock());
            send.write_all(&data).await?;
            if finished {
                let _ = send.finish();
            }
            Ok((send, recv))
        };
        Self {
            early: halves,
            sent,
            settle: Box::pin(settle),
            waiting: Arc::default(),
            settled: None,
        }
    }

    fn poll_settle(&mut self, cx: &mut Context<'_>, who: usize) -> Poll<io::Result<&mut Halves>> {
        if self.settled.is_none() {
            *self.waiting.0[who].lock() = Some(cx.waker().clone());
            let waker = Waker::from(self.waiting.clone());
            let halves = ready!(self.settle.as_mut().poll(&mut Context::from_waker(&waker)))?;
            self.settled = Some(halves);
            *self.sent.lock() = Default::default();
            // The other half may wait for a stream that does not exist any more.
            waker.wake();
        }
        Poll::Ready(Ok(self.settled.as_mut().expect("set above")))
    }
}

/// The server refused the early data, which is about to be sent again.
fn refused(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| {
        matches!(
            inner.downcast_ref::<WriteError>(),
            Some(WriteError::ZeroRttRejected)
        ) || matches!(
            inner.downcast_ref::<ReadError>(),
            Some(ReadError::ZeroRttRejected)
        )
    })
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Poll::Ready(halves) = self.poll_settle(cx, READER) {
            return Pin::new(&mut halves?.1).poll_read(cx, buf);
        }
        let mut early = self.early.lock();
        let Some((_, recv)) = &mut *early else {
            return Poll::Pending;
        };
        match ready!(Pin::new(recv).poll_read(cx, buf)) {
            Err(error) if refused(&error) => Poll::Pending,
            result => Poll::Ready(result),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(halves) = self.poll_settle(cx, WRITER) {
            return Pin::new(&mut halves?.0)
                .poll_write(cx, buf)
                .map_err(io::Error::from);
        }
        let mut early = self.early.lock();
        let Some((send, _)) = &mut *early else {
            return Poll::Pending;
        };
        let mut sent = self.sent.lock();
        let room = MAX_EARLY.saturating_sub(sent.0.len());
        if room == 0 {
            return Poll::Pending;
        }
        let buf = &buf[..buf.len().min(room)];
        match ready!(Pin::new(send).poll_write(cx, buf)).map_err(io::Error::from) {
            Ok(n) => {
                sent.0.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            Err(error) if refused(&error) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(halves) = self.poll_settle(cx, WRITER) {
            let _ = halves?.0.finish();
            return Poll::Ready(Ok(()));
        }
        if let Some((send, _)) = &mut *self.early.lock() {
            self.sent.lock().1 = true;
            let _ = send.finish();
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_good_once_and_only_the_newest_stay() {
        let tickets = Tickets::default();
        let first = tickets.issue(3);
        assert_eq!(tickets.take(&[0; TICKET_LEN]), None);
        assert_eq!(tickets.take(&first), Some(3));
        assert_eq!(tickets.take(&first), None);

        let oldest = tickets.issue(1);
        let next = tickets.issue(2);
        for _ in 2..=MAX_TICKETS {
            tickets.issue(0);
        }
        assert_eq!(tickets.take(&oldest), None);
        assert_eq!(tickets.take(&next), Some(2));
        let Issued { users, order } = &*tickets.0.lock();
        assert_eq!(users.len(), order.len());
    }
}
