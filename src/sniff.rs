use crate::accounting::Account;
use crate::engine::{Dispatcher, PreSniff};
use crate::fullcone::PacketHandler;
use anyhow::Result;
use calibox_core::udp::{Association, Datagram};
use calibox_core::{CancellationToken, Flow, Stream};
use calibox_sniffer::{SniffResult, SniffStatus, TcpPlan, UdpPlan};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

const MAX_SNIFF_BUF: usize = 16384;

type ConnectFut = Pin<Box<dyn Future<Output = Result<Stream>> + Send>>;

pub(crate) struct SniffingTcpStream {
    state: TcpState,
}

struct TcpBuffering {
    dispatcher: Dispatcher,
    flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    close: CancellationToken,
    plan: TcpPlan,
    buf: Vec<u8>,
    deadline: Pin<Box<Sleep>>,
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
        let deadline = Box::pin(tokio::time::sleep(dispatcher.sniffer.timeout()));
        Self {
            state: TcpState::Buffering(Box::new(TcpBuffering {
                dispatcher,
                flow,
                pre,
                account,
                close,
                plan,
                buf: Vec::new(),
                deadline,
                read_waker: None,
            })),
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
                    if *shutdown_requested {
                        match Pin::new(&mut *stream).poll_shutdown(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                self.state = TcpState::Failed;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(())) => {}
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
            if buffering.deadline.as_mut().poll(cx).is_pending() {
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
        let TcpState::Connected(stream) = &mut self.state else {
            unreachable!();
        };
        Pin::new(stream).poll_shutdown(cx)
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
    plan: UdpPlan,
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
        Self {
            state: UdpState::Pending(Box::new(UdpPending {
                dispatcher,
                flow,
                pre,
                account,
                mappings,
                plan,
            })),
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
        if let UdpState::Established(session) = &mut self.state {
            return session.send(packet).await;
        }
        let prev = std::mem::replace(&mut self.state, UdpState::Failed);
        let UdpState::Pending(pending) = prev else {
            anyhow::bail!("UDP sniffed session failed");
        };
        let UdpPending {
            dispatcher,
            flow,
            pre,
            account,
            mappings,
            plan,
        } = *pending;
        let sniffed = dispatcher.sniffer.sniff_udp(plan, &packet);
        let mut session = dispatcher
            .establish_udp(flow, pre, account, mappings, sniffed)
            .await?;
        session.send(packet).await?;
        self.state = UdpState::Established(session);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match &mut self.state {
            UdpState::Established(session) => session.recv().await,
            UdpState::Pending(_) => std::future::pending().await,
            UdpState::Failed => anyhow::bail!("UDP sniffed session failed"),
        }
    }
}
