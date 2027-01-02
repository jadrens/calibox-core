use crate::shaper::{Gate, Shaper};
use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{
    Flow, Handler, Stream,
    udp::{Association, Datagram},
};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Datagrams held back per flow before new ones are dropped.
const UDP_QUEUE: usize = 128;
/// Received datagrams that wait for their turn, in turns. One turn lasts about 5 ms, and what does
/// not fit is dropped: that is what tells the sender to slow down.
const UDP_HELD_TURNS: usize = 4;

/// Shaping handle of one routed flow.
#[derive(Clone)]
pub struct FlowQos {
    pub(crate) up: Arc<Shaper>,
    pub(crate) down: Arc<Shaper>,
    pub(crate) class: usize,
}

impl FlowQos {
    pub(crate) fn new(up: Arc<Shaper>, down: Arc<Shaper>, class: usize) -> Self {
        Self { up, down, class }
    }

    pub(crate) fn gates(&self) -> (Gate, Gate) {
        (
            Gate::new(self.up.clone(), self.class),
            Gate::new(self.down.clone(), self.class),
        )
    }

    pub fn stream(&self, inner: Stream) -> Stream {
        let (up, down) = self.gates();
        Box::new(ShapedStream { inner, up, down })
    }

    pub fn datagram(&self, inner: Association) -> Association {
        let (up, down) = self.gates();
        Box::new(ShapedDatagram {
            inner,
            up,
            down,
            queue: VecDeque::new(),
            held: VecDeque::new(),
            held_bytes: 0,
            unpaid: 0,
            peer: None,
        })
    }

    /// Shape the TCP streams an outbound opens. The kernel relay shortcuts of the outbound
    /// are not forwarded, so every byte passes the shaper.
    pub fn outbound(self, inner: Arc<dyn Handler>) -> Arc<dyn Handler> {
        Arc::new(ShapedOutbound { inner, qos: self })
    }
}

struct ShapedOutbound {
    inner: Arc<dyn Handler>,
    qos: FlowQos,
}

#[async_trait]
impl Handler for ShapedOutbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        Ok(self.qos.stream(self.inner.connect(flow).await?))
    }
}

/// Writes to the outbound are uploads, reads are downloads.
struct ShapedStream {
    inner: Stream,
    up: Gate,
    down: Gate,
}

impl AsyncRead for ShapedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.down.poll_open(cx));
        let max = this.down.op();
        let read = if buf.remaining() <= max {
            let before = buf.filled().len();
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            buf.filled().len() - before
        } else {
            let mut part = ReadBuf::new(buf.initialize_unfilled_to(max));
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
            let read = part.filled().len();
            buf.advance(read);
            read
        };
        this.down.charge(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ShapedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.up.poll_open(cx));
        let data = &data[..data.len().min(this.up.op())];
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, data))?;
        this.up.charge(written);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Uploads that exceed the share are queued and sent from `recv`, so a throttled uplink
/// never holds up the downlink. Downloads that exceed it are dropped after a short queue. Left in
/// the socket, they would arrive late instead, and the sender would not notice for long.
struct ShapedDatagram {
    inner: Association,
    up: Gate,
    down: Gate,
    queue: VecDeque<Vec<u8>>,
    held: VecDeque<(Vec<u8>, Option<SocketAddr>)>,
    held_bytes: usize,
    /// Bytes of this turn. A whole turn is paid at once, or small packets would get less than
    /// their part beside a stream.
    unpaid: usize,
    /// Where the last packet came from.
    peer: Option<SocketAddr>,
}

impl ShapedDatagram {
    async fn flush(&mut self) -> Result<()> {
        while self.up.is_open()
            && let Some(packet) = self.queue.pop_front()
        {
            let len = packet.len();
            self.inner.send(packet).await?;
            self.up.charge(len);
        }
        Ok(())
    }

    fn hold(&mut self, packet: Vec<u8>) {
        if self.held.is_empty() || self.held_bytes + packet.len() <= UDP_HELD_TURNS * self.down.op()
        {
            self.held_bytes += packet.len();
            self.held.push_back((packet, self.inner.reply_peer()));
        } else {
            tracing::trace!("download over the limit, dropping datagram");
        }
    }

    fn deliver(&mut self) -> Option<Vec<u8>> {
        let (packet, peer) = self.held.pop_front()?;
        self.held_bytes -= packet.len();
        self.peer = peer;
        self.unpaid += packet.len();
        if self.held.is_empty() || self.unpaid >= self.down.op() {
            self.down.charge(std::mem::take(&mut self.unpaid));
        }
        Some(packet)
    }
}

#[async_trait]
impl Datagram for ShapedDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.flush().await?;
        if self.queue.len() < UDP_QUEUE {
            self.queue.push_back(packet);
        } else {
            tracing::trace!("QoS queue full, dropping datagram");
        }
        self.flush().await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            self.flush().await?;
            let open = self.down.is_open();
            if open && let Some(packet) = self.deliver() {
                return Ok(packet);
            }
            tokio::select! {
                biased;
                () = self.up.open(), if !self.queue.is_empty() => {}
                () = self.down.open(), if !open => {}
                packet = self.inner.recv() => self.hold(packet?),
            }
        }
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.peer
    }
}
