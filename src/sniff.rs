use crate::accounting::Account;
use crate::engine::{Answer, Dispatcher, PreSniff};
use crate::fullcone::PacketHandler;
use anyhow::Result;
use calibox_sniffer::{QuicSniffer, SniffResult, SniffStatus, Sniffer, TcpPlan, UdpPlan};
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
    let mut buf = Vec::new();
    let sniffed = sniff_tcp_prefix_into(client, sniffer, plan, &mut buf).await?;
    Ok((buf, sniffed))
}

pub(crate) async fn sniff_tcp_prefix_into<S: AsyncRead + Unpin>(
    client: &mut S,
    sniffer: &calibox_sniffer::Sniffer,
    plan: &TcpPlan,
    buf: &mut Vec<u8>,
) -> Result<Option<SniffResult>> {
    use tokio::io::AsyncReadExt;

    if !buf.is_empty() {
        match sniffer.sniff_tcp(*plan, buf) {
            SniffStatus::Matched(res) => return Ok(Some(res)),
            SniffStatus::NotMatched => return Ok(None),
            SniffStatus::NeedMore => {}
        }
    }
    let start = Instant::now();
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_SNIFF_BUF {
        let cap = (MAX_SNIFF_BUF - buf.len()).min(chunk.len());
        let wait = if buf.is_empty() {
            sniffer.first_wait(plan)
        } else {
            sniffer.timeout()
        };
        let read = match tokio::time::timeout_at(start + wait, client.read(&mut chunk[..cap])).await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err.into()),
        };
        buf.extend_from_slice(&chunk[..read]);
        match sniffer.sniff_tcp(*plan, buf) {
            SniffStatus::Matched(res) => return Ok(Some(res)),
            SniffStatus::NotMatched => return Ok(None),
            SniffStatus::NeedMore => {}
        }
    }
    Ok(sniffer.finish_tcp(*plan, buf))
}

pub(crate) type ConnectFut = Pin<Box<dyn Future<Output = Result<Stream>> + Send>>;
/// Goes on with the result of the sniffer.
type Continue<T> = Box<dyn FnOnce(Option<SniffResult>) -> T + Send>;

pub(crate) struct SniffingTcpStream {
    state: TcpState,
    shutdown_done: bool,
}

struct TcpBuffering {
    sniffer: Arc<Sniffer>,
    connect: Continue<ConnectFut>,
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
        let sniffer = dispatcher.sniffer.clone();
        let connect = move |sniffed| -> ConnectFut {
            Box::pin(async move {
                dispatcher
                    .connect_tcp(flow, pre, account, close, sniffed, None)
                    .await
            })
        };
        Self::buffering(sniffer, plan, Box::new(connect))
    }

    /// `connect` waits for the result as the `answer`.
    pub(crate) fn detecting(
        sniffer: Arc<Sniffer>,
        plan: TcpPlan,
        connect: ConnectFut,
        answer: Answer,
    ) -> Self {
        let connect = move |sniffed: Option<SniffResult>| {
            let _ = answer.send(sniffed);
            connect
        };
        Self::buffering(sniffer, plan, Box::new(connect))
    }

    fn buffering(sniffer: Arc<Sniffer>, plan: TcpPlan, connect: Continue<ConnectFut>) -> Self {
        let timer = Box::pin(tokio::time::sleep(sniffer.first_wait(&plan)));
        Self {
            state: TcpState::Buffering(Box::new(TcpBuffering {
                sniffer,
                connect,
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
            sniffer,
            connect,
            buf,
            read_waker,
            plan,
            ..
        } = *buffering;
        let sniffed = sniffed.or_else(|| sniffer.finish_tcp(plan, &buf));
        self.state = TcpState::Connecting {
            fut: connect(sniffed),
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
            let status = buffering.sniffer.sniff_tcp(buffering.plan, &buffering.buf);
            let done = match status {
                SniffStatus::Matched(res) => Some(Some(res)),
                SniffStatus::NotMatched => Some(None),
                SniffStatus::NeedMore if buffering.buf.len() >= MAX_SNIFF_BUF => Some(None),
                SniffStatus::NeedMore => None,
            };
            if let Some(sniffed) = done {
                self.start_connect(sniffed, false);
            } else if buffering.buf.len() == take {
                // The client does speak first, so the rest of its data gets the whole timeout.
                let sniffer = &buffering.sniffer;
                let extra = sniffer.timeout() - sniffer.first_wait(&buffering.plan);
                let deadline = buffering.timer.deadline() + extra;
                buffering.timer.as_mut().reset(deadline);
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
    sniffer: Arc<Sniffer>,
    establish: Continue<EstablishFut>,
    quic_sniffer: QuicSniffer,
    buffered: Vec<Vec<u8>>,
    deadline: Instant,
}

pub(crate) type EstablishFut = Pin<Box<dyn Future<Output = Result<Association>> + Send>>;

enum UdpState {
    Pending(Box<UdpPending>),
    /// The outbound is being established. The future lives in the state so that a dropped
    /// `recv` (it must be cancellation safe) neither loses the buffered packets nor the
    /// connection attempt: the next `recv` or `send` keeps polling it.
    Establishing(EstablishFut),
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
        let sniffer = dispatcher.sniffer.clone();
        let establish = move |sniffed| -> EstablishFut {
            Box::pin(async move {
                dispatcher
                    .establish_udp(flow, pre, account, mappings, sniffed, None)
                    .await
            })
        };
        Self::pending(sniffer, plan, Box::new(establish))
    }

    /// `establish` waits for the result as the `answer`.
    pub(crate) fn detecting(
        sniffer: Arc<Sniffer>,
        plan: UdpPlan,
        establish: EstablishFut,
        answer: Answer,
    ) -> Self {
        let establish = move |sniffed: Option<SniffResult>| {
            let _ = answer.send(sniffed);
            establish
        };
        Self::pending(sniffer, plan, Box::new(establish))
    }

    fn pending(sniffer: Arc<Sniffer>, plan: UdpPlan, establish: Continue<EstablishFut>) -> Self {
        let deadline = Instant::now() + sniffer.timeout();
        Self {
            state: UdpState::Pending(Box::new(UdpPending {
                sniffer,
                establish,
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
            establish,
            buffered,
            quic_sniffer,
            ..
        } = *pending;
        let sniffed = sniffed.or_else(|| quic_sniffer.finish());
        let mut session = establish(sniffed).await?;
        for packet in buffered {
            session.send(packet).await?;
        }
        Ok(session)
    }

    fn start_establish(&mut self, sniffed: Option<SniffResult>) {
        let prev = std::mem::replace(&mut self.state, UdpState::Failed);
        let UdpState::Pending(pending) = prev else {
            self.state = prev;
            return;
        };
        self.state = UdpState::Establishing(Box::pin(Self::establish_and_flush(pending, sniffed)));
    }

    /// Drive a started establishment to completion. Cancellation safe.
    async fn finish_establish(&mut self) -> Result<()> {
        let UdpState::Establishing(fut) = &mut self.state else {
            return Ok(());
        };
        match fut.as_mut().await {
            Ok(session) => {
                self.state = UdpState::Established(session);
                Ok(())
            }
            Err(error) => {
                self.state = UdpState::Failed;
                Err(error)
            }
        }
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
        self.finish_establish().await?;
        if let UdpState::Established(session) = &mut self.state {
            return session.send(packet).await;
        }
        let UdpState::Pending(pending) = &mut self.state else {
            anyhow::bail!("UDP sniffed session failed");
        };
        let status = pending.quic_sniffer.feed(&pending.sniffer, &packet);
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
        self.start_establish(sniffed);
        self.finish_establish().await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match &mut self.state {
            UdpState::Pending(pending) if !pending.buffered.is_empty() => {
                tokio::time::sleep_until(pending.deadline).await;
                self.start_establish(None);
            }
            UdpState::Pending(_) => return std::future::pending().await,
            _ => {}
        }
        self.finish_establish().await?;
        match &mut self.state {
            UdpState::Established(session) => session.recv().await,
            _ => anyhow::bail!("UDP sniffed session failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Engine, platform::Native};
    use calibox_transport::Handler;
    use calibox_transport::{Origin, Target};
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
        let flow = Flow::new(
            Target::new(target.ip().to_string(), target.port()),
            Origin::new("local", "127.0.0.1:12345".parse()?),
        );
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

    #[tokio::test]
    async fn udp_recv_cancelled_while_establishing_keeps_session_and_buffered_packets() -> Result<()>
    {
        use hickory_proto::{
            op::{Message, MessageType},
            rr::{RData, Record, rdata::A},
        };
        use tokio::net::UdpSocket;

        // DNS answers slowly so the outbound establishment started by recv stays pending.
        let dns = UdpSocket::bind("127.0.0.1:0").await?;
        let dns_addr = dns.local_addr()?;
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns.recv_from(&mut buf).await {
                let Ok(query) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                sleep(Duration::from_millis(300)).await;
                let mut reply = Message::new();
                reply
                    .set_id(query.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true);
                for q in query.queries() {
                    reply.add_query(q.clone());
                    if q.query_type() == hickory_proto::rr::RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A::new(127, 0, 0, 1)),
                        ));
                    }
                }
                let _ = dns.send_to(&reply.to_vec().unwrap(), peer).await;
            }
        });
        let echo = UdpSocket::bind("127.0.0.1:0").await?;
        let port = echo.local_addr()?.port();
        let yaml = format!(
            "inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]
dns: {{enable: true, ns: ['udp://{dns_addr}']}}
sniffer: {{enable: true, timeout: 20, force-domain: ['slow.test'], sniff: {{quic: {{ports: [{port}]}}}}}}
route:
  - MATCH,DIRECT"
        );
        let cfg = Config::parse("test.yaml".as_ref(), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), true, None)?;
        let flow = Flow::new(
            Target::new("slow.test", port),
            Origin::new("local", "127.0.0.1:12345".parse()?),
        );
        let dispatcher = engine.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        let plan = dispatcher
            .sniffer
            .udp_plan(flow.origin.client.source, None, "slow.test", port, false)
            .expect("QUIC sniffing applies to this flow");
        let mut udp = SniffingUdp::new(dispatcher, flow, pre, None, None, plan);
        // One packet is buffered and sniffing still wants more when the timeout fires.
        let UdpState::Pending(pending) = &mut udp.state else {
            unreachable!();
        };
        pending.buffered.push(b"one".to_vec());
        pending.deadline = Instant::now();

        // The relay loop drops recv() as soon as another select! branch is ready.
        assert!(
            timeout(Duration::from_millis(60), udp.recv())
                .await
                .is_err()
        );
        assert!(matches!(udp.state, UdpState::Establishing(_)));

        timeout(Duration::from_secs(5), udp.send(b"two".to_vec())).await??;
        let mut buf = [0u8; 16];
        let (n, peer) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..n], b"one");
        let (n, _) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..n], b"two");
        echo.send_to(b"pong", peer).await?;
        let reply = timeout(Duration::from_secs(2), udp.recv()).await??;
        assert_eq!(reply, b"pong");
        Ok(())
    }

    /// A SOCKS5 server that greets like a mail server, then returns the requested target
    /// (a domain only if one was sniffed).
    async fn greeting_proxy(listener: TcpListener) -> Result<String> {
        let (mut peer, _) = listener.accept().await?;
        peer.read_exact(&mut [0; 3]).await?;
        peer.write_all(&[5, 0]).await?;
        let mut head = [0; 5];
        peer.read_exact(&mut head).await?;
        let len = if head[3] == 3 {
            usize::from(head[4])
        } else {
            3
        };
        let mut host = vec![0; len + 2];
        peer.read_exact(&mut host).await?;
        host.truncate(len);
        peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        peer.write_all(b"220 hi").await?;
        // Wait for the client to close.
        peer.read_to_end(&mut Vec::new()).await?;
        Ok(if head[3] == 3 {
            String::from_utf8(host)?
        } else {
            "address".into()
        })
    }

    /// Sends the parts, each after its delay, and returns the sniffed target and the time until
    /// the greeting arrived. The sniffer timeout is 2 seconds.
    async fn greet(port: u16, spliced: bool, parts: &[(u64, &[u8])]) -> Result<(String, Duration)> {
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let yaml = format!(
            "inbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]
dns: {{enable: false}}
sniffer: {{enable: true, timeout: 2000, sniff: {{http: {{ports: [587, 8080]}}}}}}
outbounds: [{{name: up, type: socks5, server: 127.0.0.1, port: {}}}]
route:
  - PROTOCOL,ssh,REJECT
  - MATCH,up",
            proxy.local_addr()?.port()
        );
        let cfg = Config::parse("test.yaml".as_ref(), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), true, None)?);
        let flow = Flow::new(
            Target::new("192.0.2.1", port),
            Origin::new("local", "127.0.0.1:12345".parse()?),
        );
        let target = tokio::spawn(greeting_proxy(proxy));
        let start = std::time::Instant::now();
        let client: Stream = if spliced {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
            let (socket, _) = listener.accept().await?;
            tokio::spawn(async move { engine.relay_tcp(socket, flow, Default::default()).await });
            Box::new(client)
        } else {
            engine.connect(flow).await?
        };
        let (mut reader, mut writer) = tokio::io::split(client);
        let write = async {
            for (delay, part) in parts {
                sleep(Duration::from_millis(*delay)).await;
                writer.write_all(part).await?;
            }
            anyhow::Ok(())
        };
        let read = async {
            let mut greeting = [0; 6];
            reader.read_exact(&mut greeting).await?;
            assert_eq!(&greeting, b"220 hi");
            anyhow::Ok(start.elapsed())
        };
        let (_, waited) = tokio::try_join!(write, read)?;
        drop((reader, writer));
        Ok((target.await??, waited))
    }

    #[tokio::test]
    async fn server_first_ports_wait_only_briefly() -> Result<()> {
        let request = b"GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n";
        for spliced in [false, true] {
            // 587 is sniffed for domains, 25 only for the PROTOCOL rule.
            for port in [587, 25] {
                let (target, waited) = greet(port, spliced, &[]).await?;
                assert_eq!(target, "address");
                assert!(
                    waited < Duration::from_secs(1),
                    "port {port} waited {waited:?}"
                );
            }
            // A client that speaks first keeps the whole timeout for the rest of its request.
            let parts: [(u64, &[u8]); 2] = [(0, &request[..9]), (100, &request[9..])];
            assert_eq!(greet(587, spliced, &parts).await?.0, "slow.test");
            // Other ports wait for a slow client.
            assert_eq!(
                greet(8080, spliced, &[(100, request)]).await?.0,
                "slow.test"
            );
            let (target, waited) = greet(8080, spliced, &[]).await?;
            assert_eq!(target, "address");
            assert!(waited >= Duration::from_secs(2));
        }
        Ok(())
    }
}
