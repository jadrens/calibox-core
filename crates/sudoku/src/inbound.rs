// SPDX-License-Identifier: GPL-3.0-or-later
// Sudoku v2 (tsudoku) inbound listener supporting multi-user auth, replay protection,
// TCP, UDP-over-TCP, Native UDP (QUIC), `httpht` HTTP mask, and zero-response fallback.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use calibox_transport::net::{
    Congestion, accept, bind_udp_with_interface, listen_tcp_with_interface,
};
use calibox_transport::udp::Sessions;
use calibox_transport::{AddressFormat, Flow, Handler, Origin, Stream, Target};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use crate::config::{FallbackTarget, Inbound, UdpMode};
use crate::conn::SessionStream;
use crate::handshake::ServerHandshake;
use crate::httpht::{HttphtServer, HttphtServerStream, is_http_prefix};
use crate::mux::{KIND_DATAGRAM, KIND_EXPOSE, KIND_STREAM, MuxSession, ServerMuxDatagrams};
use crate::quic::{ServerQuicDatagrams, serve_native_udp};

const MAX_CONCURRENT_HANDSHAKES: usize = 512;
const MAX_ACTIVE_SESSIONS: usize = 4096;
const MAX_ACTIVE_FALLBACKS: usize = 512;
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_ASSOC_SESSIONS_CAP: usize = 256;

struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler).await?.await
}

pub async fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    prepare_with_interface(listen, name, config, None, handler).await
}

pub async fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
    config.check()?;
    let tcp = if config.udp_mode != UdpMode::Force {
        Some(listen_tcp_with_interface(
            listen,
            config.tfo.for_listener(),
            interface,
        )?)
    } else {
        None
    };
    let udp = if config.udp_mode != UdpMode::Off {
        Some(bind_udp_with_interface(listen, interface)?)
    } else {
        None
    };
    prepare_with_sockets(tcp, udp, name, config, handler)
}

pub fn prepare_with_sockets(
    tcp_listener: Option<TcpListener>,
    udp_socket: Option<UdpSocket>,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    config.check()?;
    let creds: Vec<(String, usize)> = config
        .users
        .iter()
        .enumerate()
        .map(|(idx, u)| (u.credential.clone(), idx))
        .collect();
    let hs = Arc::new(ServerHandshake::new(
        &config.private_key,
        &creds,
        config.padding_rate,
    )?);

    let (httpht_srv, httpht_rx) = if config.httpmask_enabled() {
        let (srv, rx) = HttphtServer::new(
            &hs.public_key_encoded(),
            name.clone(),
            config.fallback.clone(),
            Arc::clone(&handler),
        )?;
        (Some(srv), Some(rx))
    } else {
        (None, None)
    };

    let allow_udp = config.allow_udp;
    let fallback = config.fallback.clone();
    let congestion: Option<Congestion> = config.congestion.map(|c| c.with_name("inbound", &name));

    let hs_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let sess_sem = Arc::new(Semaphore::new(MAX_ACTIVE_SESSIONS));
    let fb_sem = Arc::new(Semaphore::new(MAX_ACTIVE_FALLBACKS));

    Ok(async move {
        let httpht_task = {
            let hs = Arc::clone(&hs);
            let handler = Arc::clone(&handler);
            let hs_sem = Arc::clone(&hs_sem);
            let sess_sem = Arc::clone(&sess_sem);
            let inb_name = name.clone();
            async move {
                let Some(mut rx) = httpht_rx else {
                    return std::future::pending::<Result<()>>().await;
                };
                while let Some(stream) = rx.recv().await {
                    let Ok(sess_permit) = Arc::clone(&sess_sem).try_acquire_owned() else {
                        continue;
                    };
                    let Ok(hs_permit) = Arc::clone(&hs_sem).try_acquire_owned() else {
                        continue;
                    };
                    let hs = Arc::clone(&hs);
                    let handler = Arc::clone(&handler);
                    let inb = inb_name.clone();
                    tokio::spawn(async move {
                        let _sess_permit = sess_permit;
                        handle_httpht_session(stream, hs_permit, inb, allow_udp, hs, handler).await;
                    });
                }
                Ok(())
            }
        };

        let tcp_task = {
            let hs = Arc::clone(&hs);
            let handler = Arc::clone(&handler);
            let hs_sem = Arc::clone(&hs_sem);
            let sess_sem = Arc::clone(&sess_sem);
            let fb_sem = Arc::clone(&fb_sem);
            let inb_name = name.clone();
            async move {
                let Some(listener) = tcp_listener else {
                    return std::future::pending::<Result<()>>().await;
                };
                loop {
                    let (tcp, peer) = accept(&listener).await?;
                    let _ = tcp.set_nodelay(true);
                    if let Some(cc) = &congestion {
                        cc.apply(&tcp);
                    }
                    let Ok(sess_permit) = Arc::clone(&sess_sem).try_acquire_owned() else {
                        continue;
                    };
                    let Ok(hs_permit) = Arc::clone(&hs_sem).try_acquire_owned() else {
                        continue;
                    };
                    let hs = Arc::clone(&hs);
                    let handler = Arc::clone(&handler);
                    let web = httpht_srv.clone();
                    let fb = fallback.clone();
                    let fb_sem = Arc::clone(&fb_sem);
                    let inb = inb_name.clone();
                    tokio::spawn(async move {
                        let _sess_permit = sess_permit;
                        handle_tcp_connection(
                            tcp, peer, hs_permit, inb, allow_udp, hs, web, fb, fb_sem, handler,
                        )
                        .await;
                    });
                }
            }
        };

        let udp_task = {
            let hs = Arc::clone(&hs);
            let handler = Arc::clone(&handler);
            let inb_name = name;
            async move {
                let Some(sock) = udp_socket else {
                    return std::future::pending::<Result<()>>().await;
                };
                serve_native_udp(Arc::new(sock), inb_name, allow_udp, hs, handler).await
            }
        };

        tokio::select! {
            res = tcp_task => res,
            res = udp_task => res,
            res = httpht_task => res,
        }
    })
}

async fn handle_httpht_session(
    stream: HttphtServerStream,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
    inbound_name: String,
    allow_udp: bool,
    hs: Arc<ServerHandshake>,
    handler: Arc<dyn Handler>,
) {
    let peer = stream.peer_addr();
    let accepted = SessionStream::accept_server(stream, &hs).await;
    drop(hs_permit);
    if let Ok((session_stream, acc)) = accepted {
        serve_mux_session(
            session_stream,
            inbound_name,
            peer,
            acc.user_index,
            allow_udp,
            handler,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
    inbound_name: String,
    allow_udp: bool,
    hs: Arc<ServerHandshake>,
    httpht_srv: Option<Arc<HttphtServer>>,
    fallback: Option<FallbackTarget>,
    fb_sem: Arc<Semaphore>,
    handler: Arc<dyn Handler>,
) {
    let res = SessionStream::accept_server(tcp, &hs).await;
    drop(hs_permit);
    match res {
        Ok((session_stream, acc)) => {
            serve_mux_session(
                session_stream,
                inbound_name,
                peer,
                acc.user_index,
                allow_udp,
                handler,
            )
            .await;
        }
        Err((_err, tcp, recorded)) => {
            if let Some(web) = httpht_srv
                && !recorded.is_empty()
                && is_http_prefix(&recorded)
            {
                let prefixed = PrefixedIo::new(recorded, tcp);
                web.serve_connection(prefixed, peer).await;
                return;
            }
            let Some(fb) = fallback else {
                return;
            };
            let Ok(_fb_permit) = fb_sem.try_acquire_owned() else {
                return;
            };
            relay_raw_fallback(tcp, recorded, peer, inbound_name, fb, handler).await;
        }
    }
}

async fn relay_raw_fallback(
    tcp: TcpStream,
    recorded: Vec<u8>,
    peer: SocketAddr,
    inbound_name: String,
    fb: FallbackTarget,
    handler: Arc<dyn Handler>,
) {
    let flow = Flow::new(
        Target::new(fb.server.as_str(), fb.port),
        Origin::new(&inbound_name, peer),
    );
    let mut upstream =
        match tokio::time::timeout(Duration::from_secs(10), handler.connect(flow)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                warn!("sudoku fallback dial failed for {peer}: {e}");
                return;
            }
            Err(_) => {
                warn!("sudoku fallback dial timed out for {peer}");
                return;
            }
        };
    if !recorded.is_empty() && upstream.write_all(&recorded).await.is_err() {
        return;
    }
    let mut client = tcp;
    let _ = tokio::time::timeout(
        FALLBACK_IDLE_TIMEOUT,
        tokio::io::copy_bidirectional(&mut client, &mut upstream),
    )
    .await;
}

async fn serve_mux_session<S>(
    session_stream: SessionStream<S>,
    inbound_name: String,
    peer: SocketAddr,
    user_index: usize,
    allow_udp: bool,
    handler: Arc<dyn Handler>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (sess, mut incoming_rx) = MuxSession::server(session_stream);
    while let Some(inc) = incoming_rx.recv().await {
        match inc.kind {
            KIND_STREAM => {
                let Ok(Some((target, rest))) = AddressFormat::SOCKS.split(&inc.addr) else {
                    continue;
                };
                if !rest.is_empty() {
                    continue;
                }
                let inb = inbound_name.clone();
                let h = Arc::clone(&handler);
                let stream: Stream = Box::new(inc.stream);
                tokio::spawn(async move {
                    relay_inbound_tcp(stream, target, inb, peer, user_index, h).await;
                });
            }
            KIND_DATAGRAM => {
                if !allow_udp {
                    continue;
                }
                let Some(dgram_rx) = inc.dgram_rx else {
                    continue;
                };
                // Disarm `inc.stream` drop from resetting the datagram stream by unpacking entry.
                let server_dgrams =
                    extract_server_mux_datagrams(&sess, inc.id, inc.stream, dgram_rx);
                let Some(dgrams) = server_dgrams else {
                    continue;
                };
                let inb = inbound_name.clone();
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    relay_inbound_mux_udp(dgrams, inb, peer, user_index, h).await;
                });
            }
            _ => {
                let _ = KIND_EXPOSE;
            }
        }
    }
}

fn extract_server_mux_datagrams(
    sess: &Arc<MuxSession>,
    id: u32,
    stream: crate::mux::MuxStream,
    dgram_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> Option<ServerMuxDatagrams> {
    Some(stream.into_server_datagrams(sess, id, dgram_rx))
}

pub(crate) async fn relay_inbound_tcp(
    mut client: Stream,
    target: Target,
    inbound_name: String,
    peer: SocketAddr,
    user_index: usize,
    handler: Arc<dyn Handler>,
) {
    let origin = Origin::new(inbound_name, peer).user(Some(user_index));
    let flow = Flow::new(target, origin);
    let (mut upstream, close) = match handler.open_tcp(flow).await {
        Ok(pair) => pair,
        Err(e) => {
            debug!("sudoku inbound TCP dial failed for {peer}: {e}");
            return;
        }
    };
    let _ = close
        .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            65536,
            65536,
        ))
        .await;
}

async fn relay_inbound_mux_udp(
    mut dgrams: ServerMuxDatagrams,
    inbound_name: String,
    peer: SocketAddr,
    user_index: usize,
    handler: Arc<dyn Handler>,
) {
    let mut sessions = Sessions::<Target>::new(UDP_ASSOC_SESSIONS_CAP);
    loop {
        tokio::select! {
            incoming = dgrams.recv_addressed() => {
                let Some((target, payload)) = incoming else {
                    return;
                };
                let origin = Origin::new(&inbound_name, peer).user(Some(user_index));
                let flow = Flow::new(target.clone(), origin);
                sessions.send(target, &handler, flow, payload);
            }
            (reply_target, reply_payload) = sessions.recv() => {
                if dgrams.send_addressed(&reply_target, &reply_payload).is_err() {
                    return;
                }
            }
        }
    }
}

pub(crate) async fn relay_inbound_quic_udp(
    mut dgrams: ServerQuicDatagrams,
    inbound_name: String,
    peer: SocketAddr,
    user_index: usize,
    handler: Arc<dyn Handler>,
) {
    let mut sessions = Sessions::<Target>::new(UDP_ASSOC_SESSIONS_CAP);
    loop {
        tokio::select! {
            incoming = dgrams.recv_addressed() => {
                let Ok(Some((target, payload))) = incoming else {
                    return;
                };
                let origin = Origin::new(&inbound_name, peer).user(Some(user_index));
                let flow = Flow::new(target.clone(), origin);
                sessions.send(target, &handler, flow, payload);
            }
            (reply_target, reply_payload) = sessions.recv() => {
                if dgrams.send_addressed(&reply_target, &reply_payload).is_err() {
                    return;
                }
            }
        }
    }
}
