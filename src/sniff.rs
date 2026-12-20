use crate::accounting::Account;
use crate::engine::{Dispatcher, PreSniff};
use crate::fullcone::PacketHandler;
use anyhow::Result;
use calibox_sniffer::{QuicSniffer, SniffResult, SniffStatus, TcpPlan, UdpPlan};
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{CancellationToken, Flow, Stream};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

const MAX_SNIFF_BUF: usize = 16384;
const MAX_UDP_SNIFF_PACKETS: usize = 4;

/// Read initial bytes directly from a client stream to run TCP sniffing
/// without wrapping the socket in a user-space buffering stream.
pub(crate) async fn sniff_tcp_prefix<S: AsyncRead + Unpin>(
    client: &mut S,
    sniffer: &calibox_sniffer::Sniffer,
    plan: &TcpPlan,
) -> Result<(Vec<u8>, Option<SniffResult>)> {
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::new();
    let deadline = Instant::now() + sniffer.timeout();
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_SNIFF_BUF {
        let cap = (MAX_SNIFF_BUF - buf.len()).min(chunk.len());
        let read = match tokio::time::timeout_at(deadline, client.read(&mut chunk[..cap])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err.into()),
        };
        buf.extend_from_slice(&chunk[..read]);
        match sniffer.sniff_tcp(*plan, &buf) {
            SniffStatus::Matched(res) => return Ok((buf, Some(res))),
            SniffStatus::NotMatched => return Ok((buf, None)),
            SniffStatus::NeedMore => {}
        }
    }
    Ok((buf, None))
}

type ConnectFut = Pin<Box<dyn Future<Output = Result<Stream>> + Send>>;

pub(crate) struct SniffingTcpStream {
    state: TcpState,
    shutdown_done: bool,
}

struct TcpBuffering {
    dispatcher: Dispatcher,
    flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    close: CancellationToken,
    plan: TcpPlan,
    buf: Vec<u8>,
    timer: Pin<Box<Sleep>>,
    read_waker: Option<Waker>,
}

enum TcpState {
    Buffering(Box<TcpBuffering>),
    Connecting {
        fut: ConnectFut,
        pending_write: Vec<u8>,
        shutdown_requested: bool,
    },
    Flushing {
        stream: Stream,
        pending_write: Vec<u8>,
        write_offset: usize,
        shutdown_requested: bool,
    },
    Connected(Stream),
    Failed,
}

impl SniffingTcpStream {
    pub(crate) fn new(
        dispatcher: Dispatcher,
        flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        close: CancellationToken,
        plan: TcpPlan,
    ) -> Self {
        let timer = Box::pin(tokio::time::sleep(dispatcher.sniffer.timeout()));
        Self {
            state: TcpState::Buffering(Box::new(TcpBuffering {
                dispatcher,
                flow,
                pre,
                account,
                close,
                plan,
                buf: Vec::new(),
                timer,
                read_waker: None,
            })),
            shutdown_done: false,
        }
    }

    // Writes and flushes may be polled before the reader gets its timer wakeup.
    fn poll_deadline(&mut self, cx: &mut Context<'_>) {
        if let TcpState::Buffering(buffering) = &mut self.state
            && buffering.timer.as_mut().poll(cx).is_ready()
        {
            self.start_connect(None, false);
        }
    }

    fn start_connect(&mut self, sniffed: Option<SniffResult>, shutdown_requested: bool) {
        let prev = std::mem::replace(&mut self.state, TcpState::Failed);
        let TcpState::Buffering(buffering) = prev else {
            self.state = prev;
            return;
        };
        let TcpBuffering {
            dispatcher,
            flow,
            pre,
            account,
            close,
            buf,
            read_waker,
            ..
        } = *buffering;
        let fut = Box::pin(async move {
            dispatcher
                .connect_tcp(flow, pre, account, close, sniffed)
                .await
        });
        self.state = TcpState::Connecting {
            fut,
            pending_write: buf,
            shutdown_requested,
        };
        if let Some(waker) = read_waker {
            waker.wake();
        }
    }

    fn drive_connect_and_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                TcpState::Connected(_) => return Poll::Ready(Ok(())),
                TcpState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "sniffed connection failed",
                    )));
                }
                TcpState::Buffering(_) => {
                    unreachable!("drive_connect_and_flush called while buffering");
                }
                TcpState::Connecting { fut, .. } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        self.state = TcpState::Failed;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                    Poll::Ready(Ok(stream)) => {
                        let prev = std::mem::replace(&mut self.state, TcpState::Failed);
                        let TcpState::Connecting {
                            pending_write,
                            shutdown_requested,
                            ..
                        } = prev
                        else {
                            unreachable!();
                        };
                        if pending_write.is_empty() && !shutdown_requested {
                            self.state = TcpState::Connected(stream);
                            return Poll::Ready(Ok(()));
                        }
                        self.state = TcpState::Flushing {
                            stream,
                            pending_write,
                            write_offset: 0,
                            shutdown_requested,
                        };
                    }
                },
                TcpState::Flushing {
                    stream,
                    pending_write,
                    write_offset,
                    shutdown_requested,
                } => {
                    while *write_offset < pending_write.len() {
                        match Pin::new(&mut *stream).poll_write(cx, &pending_write[*write_offset..])
                        {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                self.state = TcpState::Failed;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                self.state = TcpState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "failed to flush sniffed payload",
                                )));
                            }
                            Poll::Ready(Ok(n)) => *write_offset += n,
                        }
                    }
                    if *shutdown_requested && !self.shutdown_done {
                        match Pin::new(&mut *stream).poll_shutdown(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                self.state = TcpState::Failed;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(())) => {
                                self.shutdown_done = true;
                            }
                        }
                    }
                    let prev = std::mem::replace(&mut self.state, TcpState::Failed);
                    let TcpState::Flushing { stream, .. } = prev else {
                        unreachable!();
                    };
                    self.state = TcpState::Connected(stream);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncRead for SniffingTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let TcpState::Buffering(buffering) = &mut self.state {
            if buffering.timer.as_mut().poll(cx).is_pending() {
                buffering.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            self.start_connect(None, false);
        }
        ready!(self.drive_connect_and_flush(cx))?;
        let TcpState::Connected(stream) = &mut self.state else {
            unreachable!();
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SniffingTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_deadline(cx);
        if let TcpState::Buffering(buffering) = &mut self.state {
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = data.len().min(MAX_SNIFF_BUF - buffering.buf.len());
            buffering.buf.extend_from_slice(&data[..take]);
            let status = buffering
                .dispatcher
                .sniffer
                .sniff_tcp(buffering.plan, &buffering.buf);
            let done = match status {
                SniffStatus::Matched(res) => Some(Some(res)),
                SniffStatus::NotMatched => Some(None),
                SniffStatus::NeedMore if buffering.buf.len() >= MAX_SNIFF_BUF => Some(None),
                SniffStatus::NeedMore => None,
            };
            if let Some(sniffed) = done {
                self.start_connect(sniffed, false);
            }
            return Poll::Ready(Ok(take));
        }
        ready!(self.drive_connect_and_flush(cx))?;
        let TcpState::Connected(stream) = &mut self.state else {
            unreachable!();
        };
        Pin::new(stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_deadline(cx);
        if matches!(self.state, TcpState::Buffering(_)) {
            return Poll::Ready(Ok(()));
        }
        ready!(self.drive_connect_and_flush(cx))?;
        let TcpState::Connected(stream) = &mut self.state else {
            unreachable!();
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        match &mut self.state {
            TcpState::Buffering(_) => {
                self.start_connect(None, true);
            }
            TcpState::Connecting {
                shutdown_requested, ..
            }
            | TcpState::Flushing {
                shutdown_requested, ..
            } => {
                *shutdown_requested = true;
            }
            TcpState::Connected(_) | TcpState::Failed => {}
        }
        ready!(self.drive_connect_and_flush(cx))?;
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        let TcpState::Connected(stream) = &mut self.state else {
            unreachable!();
        };
        ready!(Pin::new(stream).poll_shutdown(cx))?;
        self.shutdown_done = true;
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct SniffingUdp {
    state: UdpState,
}

struct UdpPending {
    dispatcher: Dispatcher,
    flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    mappings: Option<PacketHandler>,
    quic_sniffer: QuicSniffer,
    buffered: Vec<Vec<u8>>,
    deadline: Instant,
}

enum UdpState {
    Pending(Box<UdpPending>),
    Established(Association),
    Failed,
}

impl SniffingUdp {
    pub(crate) fn new(
        dispatcher: Dispatcher,
        flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        mappings: Option<PacketHandler>,
        plan: UdpPlan,
    ) -> Self {
        let deadline = Instant::now() + dispatcher.sniffer.timeout();
        Self {
            state: UdpState::Pending(Box::new(UdpPending {
                dispatcher,
                flow,
                pre,
                account,
                mappings,
                quic_sniffer: QuicSniffer::new(plan),
                buffered: Vec::with_capacity(MAX_UDP_SNIFF_PACKETS),
                deadline,
            })),
        }
    }

    async fn establish_and_flush(
        pending: Box<UdpPending>,
        sniffed: Option<SniffResult>,
    ) -> Result<Association> {
        let UdpPending {
            dispatcher,
            flow,
            pre,
            account,
            mappings,
            buffered,
            ..
        } = *pending;
        let mut session = dispatcher
            .establish_udp(flow, pre, account, mappings, sniffed)
            .await?;
        for packet in buffered {
            session.send(packet).await?;
        }
        Ok(session)
    }
}

#[async_trait::async_trait]
impl Datagram for SniffingUdp {
    fn reply_peer(&self) -> Option<SocketAddr> {
        match &self.state {
            UdpState::Established(session) => session.reply_peer(),
            _ => None,
        }
    }

    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if let UdpState::Established(session) = &mut self.state {
            return session.send(packet).await;
        }
        let UdpState::Pending(pending) = &mut self.state else {
            anyhow::bail!("UDP sniffed session failed");
        };
        let status = pending
            .quic_sniffer
            .feed(&pending.dispatcher.sniffer, &packet);
        pending.buffered.push(packet);
        let done = match status {
            SniffStatus::Matched(res) => Some(Some(res)),
            SniffStatus::NotMatched => Some(None),
            SniffStatus::NeedMore
                if pending.buffered.len() >= MAX_UDP_SNIFF_PACKETS
                    || Instant::now() >= pending.deadline =>
            {
                Some(None)
            }
            SniffStatus::NeedMore => None,
        };
        let Some(sniffed) = done else {
            return Ok(());
        };
        let prev = std::mem::replace(&mut self.state, UdpState::Failed);
        let UdpState::Pending(pending) = prev else {
            unreachable!();
        };
        let session = Self::establish_and_flush(pending, sniffed).await?;
        self.state = UdpState::Established(session);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match &mut self.state {
            UdpState::Established(session) => session.recv().await,
            UdpState::Pending(pending) if !pending.buffered.is_empty() => {
                tokio::time::sleep_until(pending.deadline).await;
                let prev = std::mem::replace(&mut self.state, UdpState::Failed);
                let UdpState::Pending(pending) = prev else {
                    unreachable!();
                };
                let session = Self::establish_and_flush(pending, None).await?;
                self.state = UdpState::Established(session);
                let UdpState::Established(session) = &mut self.state else {
                    unreachable!();
                };
                session.recv().await
            }
            UdpState::Pending(_) => std::future::pending().await,
            UdpState::Failed => anyhow::bail!("UDP sniffed session failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Engine, platform::Native};
    use calibox_transport::Handler;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{sleep, timeout};

    #[tokio::test]
    async fn late_write_falls_back_without_a_pending_read() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = listener.local_addr()?;
        let yaml = format!(
            "inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]
dns: {{enable: false}}
sniffer: {{enable: true, timeout: 20, sniff: {{http: {{ports: [{}]}}}}}}
route:
  - DOMAIN,late.test,REJECT
  - MATCH,DIRECT",
            target.port()
        );
        let cfg = Config::parse("test.yaml".as_ref(), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), true, None)?;
        let flow = Flow {
            inbound: "local".into(),
            user: None,
            source: "127.0.0.1:12345".parse()?,
            host: target.ip().to_string(),
            port: target.port(),
        };
        let mut stream = engine.connect(flow).await?;
        let request = b"GET / HTTP/1.1\r\nHost: late.test\r\n\r\n";
        stream.write_all(&request[..3]).await?;
        sleep(Duration::from_millis(40)).await;
        stream.write_all(&request[3..]).await?;
        stream.shutdown().await?;
        let (mut peer, _) = timeout(Duration::from_secs(2), listener.accept()).await??;
        let mut got = Vec::new();
        timeout(Duration::from_secs(2), peer.read_to_end(&mut got)).await??;
        assert_eq!(got, request);
        peer.write_all(b"ok").await?;
        let mut response = [0; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut response)).await??;
        assert_eq!(&response, b"ok");
        Ok(())
    }
}
