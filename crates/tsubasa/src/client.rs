// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! UDP outbound client for `calibox-tsubasa` implementing `calibox_transport::Handler`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_transport::net::{BindOptions, HostResolver};
use calibox_transport::{Flow, Handler, Stream, udp};
use parking_lot::Mutex as SyncMutex;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::Proxy;
use crate::crypto::{CAP_DATAGRAM, CAP_STREAM, Psk, client_hello, is_handshake_init};
use crate::link::{Link, LinkEvent, format_host_port, make_rate_reserve};
use crate::obfs::Obfuscator;
use crate::stream::{Config as StreamConfig, StreamConn, TsubasaStream};

const CLIENT_CAPS: u64 = CAP_STREAM | CAP_DATAGRAM;
const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const HANDSHAKE_TRIES: usize = 4;
const HANDSHAKE_TRY_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const REPORT_TICK: Duration = Duration::from_millis(20);
const UDP_PREFIX: &str = "udp:";

struct ClientState {
    #[allow(dead_code)]
    socket: Arc<UdpSocket>,
    #[allow(dead_code)]
    link: Arc<Link>,
    stream_conn: Arc<StreamConn>,
    #[allow(dead_code)]
    token: u32,
    recv_task: SyncMutex<Option<JoinHandle<()>>>,
}

impl Drop for ClientState {
    fn drop(&mut self) {
        self.stream_conn.close();
        if let Some(task) = self.recv_task.lock().take() {
            task.abort();
        }
    }
}

/// Multiplexed UDP `calibox-tsubasa` outbound client.
pub struct Outbound {
    proxy: Proxy,
    psk: Arc<Psk>,
    obfs: Option<Arc<Obfuscator>>,
    max_rate_bps: Option<f64>,
    resolver: Option<Arc<HostResolver>>,
    bind: BindOptions,
    state: AsyncMutex<Option<Arc<ClientState>>>,
}

impl Outbound {
    /// Validates `proxy`, pre-derives the Argon2id PSK once, and constructs the outbound client.
    pub fn new(proxy: Proxy) -> Result<Self> {
        proxy.check()?;
        let max_rate_bps = proxy.max_rate_bps()?;
        let psk = Arc::new(Psk::derive(&proxy.password)?);
        let obfs = proxy.obfs.then(|| Arc::new(Obfuscator::new(&psk)));
        Ok(Self {
            proxy,
            psk,
            obfs,
            max_rate_bps,
            resolver: None,
            bind: BindOptions::default(),
            state: AsyncMutex::new(None),
        })
    }

    pub fn with_resolver(mut self, resolver: Option<Arc<HostResolver>>) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: BindOptions) -> Self {
        self.bind = bind;
        self
    }

    async fn ensure_connected(&self) -> Result<Arc<ClientState>> {
        let mut guard = self.state.lock().await;
        if let Some(existing) = guard.as_ref()
            && !existing.stream_conn.is_closed()
        {
            return Ok(Arc::clone(existing));
        }
        *guard = None;

        let fresh = self.establish().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn establish(&self) -> Result<Arc<ClientState>> {
        let addresses = calibox_transport::net::resolve_host(
            &self.proxy.server,
            self.proxy.port,
            self.resolver.as_deref(),
        )
        .await?;
        let filtered = self.bind.filter_addresses(&addresses)?;
        let remote = *filtered
            .first()
            .ok_or_else(|| anyhow::anyhow!("tsubasa: no server address resolved"))?;

        let std_sock = calibox_transport::net::udp_socket_with_bind(remote.is_ipv4(), &self.bind)?;
        calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
        let socket = Arc::new(UdpSocket::from_std(std_sock)?);
        socket.connect(remote).await?;

        let (session, hs_rtt) = self.handshake(&socket).await?;
        let link = Arc::new(Link::new(Arc::new(session), self.obfs.clone()));
        link.steady().seed(hs_rtt);

        let token = loop {
            let t = OsRng.next_u32();
            if t != 0 {
                break t;
            }
        };

        let send_sock = Arc::clone(&socket);
        let send_link = Arc::clone(&link);
        let send_fn = Arc::new(move |pkt: &[u8], filler: bool| -> Result<()> {
            let wire = send_link.seal_stream(token, pkt, filler, Instant::now())?;
            let _ = send_sock.try_send(&wire);
            Ok(())
        });

        let max_pkt_link = Arc::clone(&link);
        let path_link = Arc::clone(&link);
        let rep_link = Arc::clone(&link);
        let overhead = link.stream_overhead();
        let reserve = self
            .max_rate_bps
            .map(|bps| make_rate_reserve(bps, overhead));

        let idle_timeout = self
            .proxy
            .idle_timeout
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_IDLE_TIMEOUT);

        let stream_conn = StreamConn::new(StreamConfig {
            client: true,
            send: send_fn,
            overhead,
            path: Arc::new(move || path_link.steady()),
            reporting: Some(Arc::new(move |again| rep_link.report_now(again))),
            max_packet: Arc::new(move || max_pkt_link.max_stream_payload()),
            stream_window: self.proxy.stream_window.unwrap_or(0),
            conn_window: self.proxy.conn_window.unwrap_or(0),
            send_buffer: 0,
            max_ack_delay: Duration::ZERO,
            max_streams: 0,
            reserve,
            tail_repair: self.proxy.tail_repair,
            idle_timeout,
            keepalive: KEEPALIVE_INTERVAL,
            resume: None,
        });

        let wake_conn = Arc::downgrade(&stream_conn);
        link.on_report(Arc::new(move || {
            if let Some(conn) = wake_conn.upgrade() {
                conn.wake();
            }
        }));

        let recv_sock = Arc::clone(&socket);
        let recv_link = Arc::clone(&link);
        let recv_conn = Arc::clone(&stream_conn);
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut report_tick = tokio::time::interval(REPORT_TICK);
            report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    () = recv_conn.wait_closed() => break,
                    _ = report_tick.tick() => {
                        if let Ok(Some(rep)) = recv_link.seal_report(Instant::now()) {
                            let _ = recv_sock.try_send(&rep);
                        }
                    }
                    res = recv_sock.recv(&mut buf) => {
                        let Ok(n) = res else {
                            recv_conn.close();
                            break;
                        };
                        let now = Instant::now();
                        let Ok(outcome) = recv_link.open_packet_outcome(&buf[..n], now) else {
                            continue;
                        };
                        match outcome.event {
                            LinkEvent::Stream { token: t, data } if t == token => {
                                recv_conn.receive(&data);
                            }
                            LinkEvent::Keepalive | LinkEvent::None | LinkEvent::Stream { .. } => {}
                        }
                        if outcome.report_due
                            && let Ok(Some(rep)) = recv_link.seal_report(now)
                        {
                            let _ = recv_sock.try_send(&rep);
                        }
                    }
                }
            }
        });

        Ok(Arc::new(ClientState {
            socket,
            link,
            stream_conn,
            token,
            recv_task: SyncMutex::new(Some(recv_task)),
        }))
    }

    async fn handshake(&self, socket: &UdpSocket) -> Result<(crate::crypto::Session, Duration)> {
        let mut buf = vec![0u8; 2048];
        let mut last_err: Option<anyhow::Error> = None;

        for _ in 0..HANDSHAKE_TRIES {
            let init = client_hello(&self.psk, CLIENT_CAPS)?;
            let wire = match &self.obfs {
                Some(obfs) => obfs.wrap(&init.bytes),
                None => init.bytes,
            };
            let sent_at = Instant::now();
            socket.send(&wire).await?;
            let mut hs_state = Some(init.state);

            let deadline = tokio::time::Instant::now() + HANDSHAKE_TRY_TIMEOUT;
            while hs_state.is_some() {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let Ok(res) = timeout(rem, socket.recv(&mut buf)).await else {
                    break;
                };
                let n = res?;
                let inner_owned;
                let inner = if let Some(obfs) = &self.obfs {
                    let Some(u) = obfs.unwrap(&buf[..n]) else {
                        continue;
                    };
                    inner_owned = u;
                    inner_owned.as_slice()
                } else {
                    &buf[..n]
                };

                // Ignore obviously unrelated/short datagrams without consuming the handshake state.
                if inner.len() < 72 || is_handshake_init(inner) {
                    continue;
                }
                let hs = hs_state.take().expect("checked is_some");
                let rtt = sent_at.elapsed();
                match hs.finish(inner) {
                    Ok(sess) => return Ok((sess, rtt)),
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
        }

        match last_err {
            Some(err) => bail!("tsubasa handshake failed: {err}"),
            None => bail!("tsubasa handshake timed out after {HANDSHAKE_TRIES} attempts"),
        }
    }
}

struct ClientStream {
    inner: TsubasaStream,
    _state: Arc<ClientState>,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientStream {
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

struct TsubasaUdp {
    stream: TsubasaStream,
    _state: Arc<ClientState>,
}

#[async_trait]
impl udp::Datagram for TsubasaUdp {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.stream.send_datagram(&packet)?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        Ok(self.stream.read_datagram().await?)
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let target = format_host_port(&flow.host, flow.port);
        let state = self.ensure_connected().await?;
        let stream = match state.stream_conn.open(target.clone()).await {
            Ok(s) => s,
            Err(_) => {
                // Cached connection closed between check and open; reconnect once.
                self.on_network_changed();
                let fresh = self.ensure_connected().await?;
                let s = fresh.stream_conn.open(target).await?;
                return Ok(Box::new(ClientStream {
                    inner: s,
                    _state: fresh,
                }));
            }
        };
        Ok(Box::new(ClientStream {
            inner: stream,
            _state: state,
        }))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<udp::Association>> {
        if !self.proxy.enable_udp {
            return Ok(None);
        }
        let target = format!("{UDP_PREFIX}{}", format_host_port(&flow.host, flow.port));
        let state = self.ensure_connected().await?;
        let stream = match state.stream_conn.open(target.clone()).await {
            Ok(s) => s,
            Err(_) => {
                self.on_network_changed();
                let fresh = self.ensure_connected().await?;
                let s = fresh.stream_conn.open(target).await?;
                return Ok(Some(Box::new(TsubasaUdp {
                    stream: s,
                    _state: fresh,
                })));
            }
        };
        Ok(Some(Box::new(TsubasaUdp {
            stream,
            _state: state,
        })))
    }

    fn on_network_changed(&self) {
        if let Ok(mut guard) = self.state.try_lock()
            && let Some(state) = guard.take()
        {
            state.stream_conn.close();
        }
    }
}
