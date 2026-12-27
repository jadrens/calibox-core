//! TUIC v5 outbound client implementing `calibox_transport::Handler`.

use crate::config::{Proxy, QuicTuning, UdpRelayMode, build_client_tls, build_transport_config};
use crate::protocol::{
    Address, Defragmenter, PacketFrame, derive_auth_token, encode_authenticate, encode_connect,
    encode_dissociate, encode_heartbeat, fragment_packet,
};
use crate::tunnel::TunnelUdpSocket;
use crate::uot::{UotDatagram, v1_target, v2_target};
use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use calibox_transport::net::tune_udp_socket;
use calibox_transport::udp::{Association, Datagram, DatagramRecv, DatagramSend};
use calibox_transport::{Flow, Handler, Stream, Target, Upstream};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;

const DEFAULT_UDP_BUF_SIZE: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_DATAGRAM_SIZE: usize = 1200;

/// Combined bidirectional QUIC stream implementing `AsyncRead + AsyncWrite` (`calibox_transport::Io`).
pub struct QuicStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

impl QuicStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.send).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(io::Error::from(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

type UdpPacketMsg = (Option<SocketAddr>, Vec<u8>);

struct ClientSession {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    next_assoc_id: AtomicU16,
    next_pkt_id: AtomicU16,
    udp_senders: Arc<parking_lot::Mutex<HashMap<u16, mpsc::Sender<UdpPacketMsg>>>>,
    tasks: Vec<JoinHandle<()>>,
}

pub(crate) fn alloc_unique_assoc_id<V>(next: &AtomicU16, active: &HashMap<u16, V>) -> Result<u16> {
    for _ in 0..=u16::MAX {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 && !active.contains_key(&id) {
            return Ok(id);
        }
    }
    anyhow::bail!("tuic udp association IDs exhausted")
}

impl ClientSession {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    fn alloc_pkt_id(&self) -> u16 {
        self.next_pkt_id.fetch_add(1, Ordering::Relaxed)
    }

    fn close(&self) {
        self.conn.close(0u32.into(), b"client close");
    }

    fn send_dissociate(&self, assoc_id: u16) {
        let conn = self.conn.clone();
        let frame = encode_dissociate(assoc_id);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(mut uni) = conn.open_uni().await {
                    let _ = uni.write_all(&frame).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub struct Outbound {
    config: Proxy,
    uuid: Uuid,
    upstream: Upstream,
    client_crypto: Arc<quinn::crypto::rustls::QuicClientConfig>,
    transport_cfg: Arc<quinn::TransportConfig>,
    dial_lock: Mutex<()>,
    active_session: parking_lot::Mutex<Option<Arc<ClientSession>>>,
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        config.check()?;
        let uuid = config.parsed_uuid()?;
        let client_crypto = Arc::new(build_client_tls(&config.tls, config.zero_rtt_handshake)?);
        let transport_cfg = Arc::new(build_transport_config(&QuicTuning::from_proxy(&config))?);
        Ok(Self {
            config,
            uuid,
            upstream: Upstream::default(),
            client_crypto,
            transport_cfg,
            dial_lock: Mutex::new(()),
            active_session: parking_lot::Mutex::new(None),
        })
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Result<Self> {
        self.upstream = upstream;
        Ok(self)
    }

    async fn get_session(&self) -> Result<Arc<ClientSession>> {
        if let Some(sess) = self.active_session.lock().as_ref()
            && sess.is_alive()
        {
            return Ok(sess.clone());
        }
        let _guard = self.dial_lock.lock().await;
        if let Some(sess) = self.active_session.lock().as_ref()
            && sess.is_alive()
        {
            return Ok(sess.clone());
        }
        let sess = self.dial_session().await?;
        *self.active_session.lock() = Some(sess.clone());
        Ok(sess)
    }

    async fn reconnect_session(&self, dead: &Arc<ClientSession>) -> Result<Arc<ClientSession>> {
        let _guard = self.dial_lock.lock().await;
        if let Some(current) = self.active_session.lock().as_ref()
            && !Arc::ptr_eq(current, dead)
            && current.is_alive()
        {
            return Ok(current.clone());
        }
        let sess = self.dial_session().await?;
        *self.active_session.lock() = Some(sess.clone());
        Ok(sess)
    }

    async fn dial_session(&self) -> Result<Arc<ClientSession>> {
        let remote_addr = self.resolve_server_addr().await?;
        let sni = self
            .config
            .tls
            .server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(self.config.server.trim_matches(['[', ']']))
            .to_owned();

        let mut client_cfg = quinn::ClientConfig::new(self.client_crypto.clone());
        client_cfg.transport_config(self.transport_cfg.clone());

        let endpoint = if let Some(dialer) = &self.upstream.dialer {
            let assoc = dialer
                .udp(&self.config.server, self.config.port)
                .await
                .context("tuic dialer-proxy udp open failed")?;
            let sock = Arc::new(TunnelUdpSocket::new(assoc, remote_addr));
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                sock,
                Arc::new(quinn::TokioRuntime),
            )
            .context("create quinn endpoint over dialer-proxy socket")?
        } else {
            let std_sock = self
                .upstream
                .open_udp(remote_addr.is_ipv4(), DEFAULT_UDP_BUF_SIZE)
                .context("open tuic client udp socket")?;
            tune_udp_socket(&std_sock, DEFAULT_UDP_BUF_SIZE);
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                std_sock,
                Arc::new(quinn::TokioRuntime),
            )
            .context("create quinn client endpoint")?
        };

        let connecting = endpoint
            .connect_with(client_cfg, remote_addr, &sni)
            .with_context(|| format!("tuic connect to {remote_addr} (sni={sni})"))?;

        let (conn, _zero_rtt_accepted) = if self.config.zero_rtt_handshake {
            match connecting.into_0rtt() {
                Ok((conn, zero_rtt_accepted)) => {
                    let token = derive_auth_token(&conn, &self.uuid, &self.config.password)?;
                    send_authenticate_frame(&conn, &self.uuid, &token).await?;
                    let accepted = zero_rtt_accepted.await;
                    if !accepted {
                        let token_1rtt =
                            derive_auth_token(&conn, &self.uuid, &self.config.password)?;
                        send_authenticate_frame(&conn, &self.uuid, &token_1rtt).await?;
                    }
                    (conn, accepted)
                }
                Err(connecting) => {
                    let conn = connecting.await.context("tuic quic handshake failed")?;
                    let token = derive_auth_token(&conn, &self.uuid, &self.config.password)?;
                    send_authenticate_frame(&conn, &self.uuid, &token).await?;
                    (conn, false)
                }
            }
        } else {
            let conn = connecting.await.context("tuic quic handshake failed")?;
            let token = derive_auth_token(&conn, &self.uuid, &self.config.password)?;
            send_authenticate_frame(&conn, &self.uuid, &token).await?;
            (conn, false)
        };

        let udp_senders: Arc<parking_lot::Mutex<HashMap<u16, mpsc::Sender<UdpPacketMsg>>>> =
            Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let mut tasks = Vec::new();

        // Spawn datagram receiver (handles native UDP replies and ignores heartbeats).
        {
            let conn = conn.clone();
            let senders = udp_senders.clone();
            tasks.push(tokio::spawn(async move {
                let mut defrag = Defragmenter::default();
                loop {
                    let data = match conn.read_datagram().await {
                        Ok(d) => d,
                        Err(_) => break,
                    };
                    if data.len() == 2
                        && data[0] == crate::protocol::VERSION
                        && data[1] == crate::protocol::CMD_HEARTBEAT
                    {
                        continue;
                    }
                    let frame = match PacketFrame::decode_datagram(&data) {
                        Ok(f) => f,
                        Err(err) => {
                            tracing::debug!(error = %err, "tuic client dropped invalid datagram");
                            continue;
                        }
                    };
                    match defrag.push(frame) {
                        Ok(Some(pkt)) => {
                            let peer = pkt.address.socket_addr();
                            let tx = senders.lock().get(&pkt.assoc_id).cloned();
                            if let Some(tx) = tx {
                                let _ = tx.try_send((peer, pkt.payload));
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            tracing::debug!(error = %err, "tuic client defrag error");
                        }
                    }
                }
            }));
        }

        // Spawn unidirectional stream receiver (handles `quic` mode UDP replies concurrently).
        {
            let conn = conn.clone();
            let senders = udp_senders.clone();
            tasks.push(tokio::spawn(async move {
                let defrag = Arc::new(parking_lot::Mutex::new(Defragmenter::default()));
                while let Ok(mut uni) = conn.accept_uni().await {
                    let senders = senders.clone();
                    let defrag = defrag.clone();
                    tokio::spawn(async move {
                        let mut hdr = [0u8; 2];
                        if tokio::io::AsyncReadExt::read_exact(&mut uni, &mut hdr)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if hdr[0] != crate::protocol::VERSION {
                            return;
                        }
                        if hdr[1] == crate::protocol::CMD_PACKET
                            && let Ok(frame) = PacketFrame::read_body_async(&mut uni).await
                        {
                            let reassembled = defrag.lock().push(frame);
                            if let Ok(Some(pkt)) = reassembled {
                                let peer = pkt.address.socket_addr();
                                let tx = senders.lock().get(&pkt.assoc_id).cloned();
                                if let Some(tx) = tx {
                                    let _ = tx.try_send((peer, pkt.payload));
                                }
                            }
                        }
                    });
                }
            }));
        }

        // Spawn periodic heartbeat datagram sender.
        let heartbeat = self.config.effective_heartbeat();
        if !heartbeat.is_zero() {
            let conn = conn.clone();
            tasks.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(heartbeat);
                interval.tick().await;
                let hb = Bytes::copy_from_slice(&encode_heartbeat());
                loop {
                    interval.tick().await;
                    if conn.close_reason().is_some() {
                        break;
                    }
                    if let Err(err) = conn.send_datagram(hb.clone()) {
                        tracing::debug!(error = %err, "tuic client heartbeat send failed");
                        if conn.close_reason().is_some() {
                            break;
                        }
                    }
                }
            }));
        }

        Ok(Arc::new(ClientSession {
            conn,
            _endpoint: endpoint,
            next_assoc_id: AtomicU16::new(1),
            next_pkt_id: AtomicU16::new(1),
            udp_senders,
            tasks,
        }))
    }

    async fn resolve_server_addr(&self) -> Result<SocketAddr> {
        let host = self.config.server.trim_matches(['[', ']']);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, self.config.port));
        }
        let addrs = self
            .upstream
            .addresses(host, self.config.port)
            .await
            .with_context(|| {
                format!("resolve tuic server {} and port {}", host, self.config.port)
            })?;
        addrs
            .into_iter()
            .next()
            .with_context(|| format!("no address resolved for tuic server {}", host))
    }

    async fn open_connect_stream(
        &self,
        session: &ClientSession,
        target: &Target,
    ) -> Result<Stream> {
        let (mut send, recv) = session
            .conn
            .open_bi()
            .await
            .context("tuic open_bi for connect")?;
        let header = encode_connect(&Address::from_target(target))?;
        send.write_all(&header)
            .await
            .context("tuic write connect header")?;
        Ok(Box::new(QuicStream::new(send, recv)))
    }
}

async fn send_authenticate_frame(
    conn: &quinn::Connection,
    uuid: &Uuid,
    token: &[u8; 32],
) -> Result<()> {
    let frame = encode_authenticate(uuid, token);
    let mut uni = conn
        .open_uni()
        .await
        .context("tuic open_uni for authenticate")?;
    uni.write_all(&frame)
        .await
        .context("tuic write authenticate frame")?;
    uni.finish().context("tuic finish authenticate stream")?;
    Ok(())
}

struct ClientUdpAssociation {
    session: Arc<ClientSession>,
    assoc_id: u16,
    target: Target,
    mode: UdpRelayMode,
    rx: Arc<Mutex<mpsc::Receiver<UdpPacketMsg>>>,
    last_peer: Arc<parking_lot::Mutex<Option<SocketAddr>>>,
    closed: Arc<AtomicBool>,
}

impl ClientUdpAssociation {
    fn new(session: Arc<ClientSession>, target: Target, mode: UdpRelayMode) -> Result<Self> {
        let (tx, rx) = mpsc::channel(256);
        let assoc_id = {
            let mut senders = session.udp_senders.lock();
            let id = alloc_unique_assoc_id(&session.next_assoc_id, &senders)?;
            senders.insert(id, tx);
            id
        };
        let initial_peer = target.addr();
        Ok(Self {
            session,
            assoc_id,
            target,
            mode,
            rx: Arc::new(Mutex::new(rx)),
            last_peer: Arc::new(parking_lot::Mutex::new(initial_peer)),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Drop for ClientUdpAssociation {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.session.udp_senders.lock().remove(&self.assoc_id);
            self.session.send_dissociate(self.assoc_id);
        }
    }
}

struct ClientUdpSend {
    session: Arc<ClientSession>,
    assoc_id: u16,
    target: Target,
    mode: UdpRelayMode,
}

struct ClientUdpRecv {
    rx: Arc<Mutex<mpsc::Receiver<UdpPacketMsg>>>,
    last_peer: Arc<parking_lot::Mutex<Option<SocketAddr>>>,
    fallback_peer: Option<SocketAddr>,
}

async fn send_udp_packet(
    session: &ClientSession,
    assoc_id: u16,
    target: &Target,
    mode: UdpRelayMode,
    payload: Vec<u8>,
) -> Result<()> {
    let addr = Address::from_target(target);
    let pkt_id = session.alloc_pkt_id();
    match mode {
        UdpRelayMode::Native => {
            let max_dgram = session
                .conn
                .max_datagram_size()
                .unwrap_or(DEFAULT_MAX_DATAGRAM_SIZE);
            let frames = fragment_packet(assoc_id, pkt_id, &addr, &payload, max_dgram)?;
            for raw in frames {
                session
                    .conn
                    .send_datagram(Bytes::from(raw))
                    .context("tuic send udp datagram")?;
            }
            Ok(())
        }
        UdpRelayMode::Quic => {
            let frame = PacketFrame {
                assoc_id,
                pkt_id,
                frag_total: 1,
                frag_id: 0,
                address: addr,
                payload,
            };
            let encoded = frame.encode()?;
            let mut uni = session
                .conn
                .open_uni()
                .await
                .context("tuic open_uni for udp packet")?;
            uni.write_all(&encoded)
                .await
                .context("tuic write udp packet uni stream")?;
            uni.finish().context("tuic finish udp packet uni stream")?;
            Ok(())
        }
    }
}

#[async_trait]
impl DatagramSend for ClientUdpSend {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        send_udp_packet(
            &self.session,
            self.assoc_id,
            &self.target,
            self.mode,
            packet,
        )
        .await
    }
}

#[async_trait]
impl DatagramRecv for ClientUdpRecv {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (peer, payload) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .context("tuic udp association closed")?;
        *self.last_peer.lock() = peer.or(self.fallback_peer);
        Ok(payload)
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        *self.last_peer.lock()
    }
}

#[async_trait]
impl Datagram for ClientUdpAssociation {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        send_udp_packet(
            &self.session,
            self.assoc_id,
            &self.target,
            self.mode,
            packet,
        )
        .await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (peer, payload) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .context("tuic udp association closed")?;
        *self.last_peer.lock() = peer.or_else(|| self.target.addr());
        Ok(payload)
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        *self.last_peer.lock()
    }

    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        Some((
            Box::new(ClientUdpSend {
                session: self.session.clone(),
                assoc_id: self.assoc_id,
                target: self.target.clone(),
                mode: self.mode,
            }),
            Box::new(ClientUdpRecv {
                rx: self.rx.clone(),
                last_peer: self.last_peer.clone(),
                fallback_peer: self.target.addr(),
            }),
        ))
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let session = self.get_session().await?;
        match self.open_connect_stream(&session, &flow.target).await {
            Ok(stream) => Ok(stream),
            Err(first_err) if !session.is_alive() => {
                let fresh = self.reconnect_session(&session).await?;
                self.open_connect_stream(&fresh, &flow.target)
                    .await
                    .with_context(|| format!("tuic reconnect failed after: {first_err}"))
            }
            Err(err) => Err(err),
        }
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.config.allow_udp {
            return Ok(None);
        }
        let session = self.get_session().await?;
        if self.config.udp_over_stream {
            let uot_ver = self.config.effective_uot_version();
            let magic = if uot_ver == 1 {
                v1_target()
            } else {
                v2_target()
            };
            let stream = match self.open_connect_stream(&session, &magic).await {
                Ok(s) => s,
                Err(first_err) if !session.is_alive() => {
                    let fresh = self.reconnect_session(&session).await?;
                    self.open_connect_stream(&fresh, &magic)
                        .await
                        .with_context(|| format!("tuic uot reconnect failed after: {first_err}"))?
                }
                Err(err) => return Err(err),
            };
            let assoc = if uot_ver == 1 {
                UotDatagram::connect_v1(stream, flow.target)
            } else {
                UotDatagram::connect(stream, flow.target).await?
            };
            return Ok(Some(Box::new(assoc)));
        }
        let assoc = ClientUdpAssociation::new(
            session,
            flow.target,
            self.config.effective_udp_relay_mode(),
        )?;
        Ok(Some(Box::new(assoc)))
    }

    fn on_network_changed(&self) {
        if let Some(sess) = self.active_session.lock().take() {
            sess.close();
        }
    }
}
