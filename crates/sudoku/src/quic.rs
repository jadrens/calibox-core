// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from mihomo/transport/sudoku/tsudoku/{quic,udp}.go and SUDOKU-ASCII/tsudoku (GPL-3.0).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use calibox_transport::net::is_transient_udp_error;
use calibox_transport::udp::{
    Association, Datagram, DatagramRecv, DatagramSend, recv_from, same_reply_family,
};
use calibox_transport::{AddressFormat, ConnectOptions, Handler, Stream, Target, Upstream};
use parking_lot::Mutex;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller, VarInt};
use rand::Rng;
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::debug;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::crypto::{ed25519_public_from_seed, ed25519_self_signed_cert};
use crate::handshake::{
    CLIENT_HELLO_TIMEOUT, ClientHandshake, PendingClientHello, ServerHandshake, udp_pad,
};
use crate::mux::{KIND_DATAGRAM, KIND_EXPOSE, KIND_STREAM, MAX_PAYLOAD};
use crate::packet::Packets;

const QUIC_IDLE: Duration = Duration::from_secs(30);
const PEER_IDLE: Duration = Duration::from_secs(60);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const MAX_HELLO_RETRIES: u8 = 8;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const KEEP_MIN: Duration = Duration::from_secs(10);
const QUIC_INITIAL_MTU: u16 = 1452;
const MAX_QUIC_STREAMS: u32 = 1024;
const MAX_UDP_PEERS: usize = 4096;
const DGRAM_QUEUE_BYTES: usize = 64 * 1024;
const CHANNEL_CAPACITY: usize = 512;
const MAX_RECEIVE_BATCH: usize = 32;
const ALPN_TSUDOKU: &[u8] = b"tsudoku";

// ============================================================================
// `TunnelUdpSocket`: adapts `Association` to `quinn::AsyncUdpSocket`
// ============================================================================

#[derive(Debug)]
pub struct TunnelUdpSocket {
    remote: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    worker: JoinHandle<()>,
}

impl TunnelUdpSocket {
    pub fn new(mut association: Association, remote: SocketAddr) -> Self {
        let (tx, mut outgoing) = mpsc::channel(CHANNEL_CAPACITY);
        let (incoming, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let worker = if let Some((mut tx_half, mut rx_half)) = association.try_split() {
            tokio::spawn(async move {
                let send_loop = async move {
                    while let Some(data) = outgoing.recv().await {
                        if tx_half.send(data).await.is_err() {
                            break;
                        }
                    }
                };
                let recv_loop = async move {
                    while let Ok(data) = rx_half.recv().await {
                        match incoming.try_send(data) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                };
                tokio::select! {
                    _ = send_loop => {}
                    _ = recv_loop => {}
                }
            })
        } else {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        data = outgoing.recv() => {
                            let Some(data) = data else { break };
                            if association.send(data).await.is_err() {
                                break;
                            }
                        }
                        data = association.recv() => {
                            let Ok(data) = data else { break };
                            match incoming.try_send(data) {
                                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
            })
        };
        Self {
            remote,
            tx,
            rx: std::sync::Mutex::new(rx),
            worker,
        }
    }
}

impl Drop for TunnelUdpSocket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct ChannelPoller<T: Send + Sync + 'static> {
    tx: mpsc::Sender<T>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl<T: Send + Sync + 'static> fmt::Debug for ChannelPoller<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SudokuUdpPoller")
    }
}

impl<T: Send + Sync + 'static> UdpPoller for ChannelPoller<T> {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let wait = this.wait.get_or_insert_with(|| {
            let tx = this.tx.clone();
            Box::pin(async move {
                tx.reserve_owned()
                    .await
                    .map(drop)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "sudoku udp closed"))
            })
        });
        let res = ready!(wait.as_mut().poll(cx));
        this.wait = None;
        Poll::Ready(res)
    }
}

impl AsyncUdpSocket for TunnelUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ChannelPoller {
            tx: self.tx.clone(),
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.tx
            .try_send(transmit.contents.to_vec())
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "sudoku dialer udp closed")
                }
            })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        poll_recv_channel(&self.rx, self.remote, cx, bufs, meta)
    }

    fn max_receive_batch(&self) -> usize {
        MAX_RECEIVE_BATCH
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(unspecified_for(self.remote))
    }
}

fn poll_recv_channel(
    rx_lock: &std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    remote: SocketAddr,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> Poll<io::Result<usize>> {
    let limit = bufs.len().min(meta.len());
    if limit == 0 {
        return Poll::Ready(Ok(0));
    }
    let mut rx = rx_lock.lock().unwrap();
    let mut count = 0;
    loop {
        let pkt = if count == 0 {
            match ready!(rx.poll_recv(cx)) {
                Some(p) => p,
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "sudoku udp channel closed",
                    )));
                }
            }
        } else {
            match rx.try_recv() {
                Ok(p) => p,
                Err(_) => break,
            }
        };
        let len = pkt.len();
        if len == 0 || len > bufs[count].len() {
            continue;
        }
        bufs[count][..len].copy_from_slice(&pkt);
        meta[count] = RecvMeta {
            addr: remote,
            len,
            stride: len,
            ..Default::default()
        };
        count += 1;
        if count == limit {
            break;
        }
    }
    Poll::Ready(Ok(count))
}

fn unspecified_for(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 16], 0).into()
    }
}

// ============================================================================
// Client Native UDP Link (`ClientUdpLink` + `QuicClientPool`)
// ============================================================================

struct ClientUdpLink {
    remote: SocketAddr,
    wire_tx: mpsc::Sender<Vec<u8>>,
    quic_rx: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    wire_hello: Vec<u8>,
    packets: Arc<Packets>,
    ready: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

impl fmt::Debug for ClientUdpLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientUdpLink")
            .field("remote", &self.remote)
            .finish()
    }
}

impl Drop for ClientUdpLink {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl ClientUdpLink {
    fn new(
        mut association: Association,
        remote: SocketAddr,
        hs: Arc<ClientHandshake>,
        pending: PendingClientHello,
        expected_key_slot: Arc<Mutex<Option<[u8; 32]>>>,
    ) -> Arc<Self> {
        let packets = Arc::new(Packets::new_client(
            &pending.c2s,
            hs.layout(),
            hs.padding_rate(),
        ));
        let ready = Arc::new(AtomicBool::new(false));
        let (wire_tx, mut wire_out) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
        let (quic_in, quic_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);

        let wire_hello = pending.wire_hello.clone();
        let p_worker = Arc::clone(&packets);
        let r_worker = Arc::clone(&ready);

        let handle_wire_rx = move |pkt: Vec<u8>,
                                   ready_flag: &AtomicBool,
                                   hs_ref: &ClientHandshake,
                                   pend_ref: &PendingClientHello,
                                   pkts_ref: &Packets,
                                   slot_ref: &Mutex<Option<[u8; 32]>>,
                                   q_in: &mpsc::Sender<Vec<u8>>| {
            if !ready_flag.load(Ordering::Acquire) {
                if let Ok(verified) = hs_ref.verify_server_hello_packet(pend_ref, &pkt)
                    && let Ok(ed_pub) = ed25519_public_from_seed(&verified.export)
                {
                    *slot_ref.lock() = Some(ed_pub);
                    pkts_ref.activate_client_rx(
                        &pend_ref.c2s,
                        &verified.s2c,
                        verified.export,
                        hs_ref.layout(),
                    );
                    ready_flag.store(true, Ordering::Release);
                    if !verified.rest.is_empty()
                        && let Some(msg) = pkts_ref.decode(&verified.rest)
                        && !msg.is_empty()
                    {
                        let _ = q_in.try_send(msg);
                    }
                }
                return;
            }
            if let Some(msg) = pkts_ref.decode(&pkt)
                && !msg.is_empty()
            {
                let _ = q_in.try_send(msg);
            }
        };

        let worker = if let Some((mut tx_half, mut rx_half)) = association.try_split() {
            tokio::spawn(async move {
                let send_loop = async move {
                    while let Some(pkt) = wire_out.recv().await {
                        if tx_half.send(pkt).await.is_err() {
                            break;
                        }
                    }
                };
                let recv_loop = async move {
                    while let Ok(pkt) = rx_half.recv().await {
                        handle_wire_rx(
                            pkt,
                            &r_worker,
                            &hs,
                            &pending,
                            &p_worker,
                            &expected_key_slot,
                            &quic_in,
                        );
                    }
                };
                tokio::select! {
                    _ = send_loop => {}
                    _ = recv_loop => {}
                }
            })
        } else {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        out = wire_out.recv() => {
                            let Some(pkt) = out else { break };
                            if association.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        inc = association.recv() => {
                            let Ok(pkt) = inc else { break };
                            handle_wire_rx(
                                pkt,
                                &r_worker,
                                &hs,
                                &pending,
                                &p_worker,
                                &expected_key_slot,
                                &quic_in,
                            );
                        }
                    }
                }
            })
        };

        Arc::new(Self {
            remote,
            wire_tx,
            quic_rx: std::sync::Mutex::new(quic_rx),
            wire_hello,
            packets,
            ready,
            worker,
        })
    }
}

impl AsyncUdpSocket for ClientUdpLink {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ChannelPoller {
            tx: self.wire_tx.clone(),
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // Like tsudoku/udp.go `udpLink.WriteTo`, drop on congestion rather than failing QUIC I/O;
        // precede with ClientHello until ServerHello arrives so QUIC retransmissions retransmit it.
        if !self.ready.load(Ordering::Acquire) {
            let _ = self.wire_tx.try_send(self.wire_hello.clone());
        }
        for frag in self.packets.encode(transmit.contents) {
            if let Err(mpsc::error::TrySendError::Closed(_)) = self.wire_tx.try_send(frag) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku native udp closed",
                ));
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        poll_recv_channel(&self.quic_rx, self.remote, cx, bufs, meta)
    }

    fn max_receive_batch(&self) -> usize {
        MAX_RECEIVE_BATCH
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(unspecified_for(self.remote))
    }
}

fn x25519_only_provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(p)
}

fn build_tsudoku_transport_config() -> Result<Arc<quinn::TransportConfig>> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(QUIC_IDLE.try_into()?))
        .initial_mtu(QUIC_INITIAL_MTU)
        .min_mtu(1200)
        .mtu_discovery_config(None)
        .max_concurrent_bidi_streams(MAX_QUIC_STREAMS.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((4 * 1024 * 1024u32).into())
        .receive_window((16 * 1024 * 1024u32).into())
        .send_window(16 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(65_536))
        .datagram_send_buffer_size(65_536)
        .congestion_controller_factory(Arc::new(BbrConfig::default()));
    Ok(Arc::new(t))
}

#[derive(Debug)]
struct SessionCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_ed25519: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ServerCertVerifier for SessionCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        if !intermediates.is_empty() {
            return Err(RustlsError::General(
                "sudoku: QUIC certificate chain must have exactly 1 cert".into(),
            ));
        }
        let Some(expected) = *self.expected_ed25519.lock() else {
            return Err(RustlsError::General(
                "sudoku: QUIC certificate arrived before session export secret".into(),
            ));
        };
        let Ok((_, parsed)) = X509Certificate::from_der(end_entity.as_ref()) else {
            return Err(RustlsError::General(
                "sudoku: malformed QUIC X.509 certificate".into(),
            ));
        };
        let spki_key = parsed.public_key().subject_public_key.data.as_ref();
        if spki_key.len() != 32 || !bool::from(spki_key.ct_eq(&expected)) {
            return Err(RustlsError::General(
                "sudoku: QUIC certificate does not match session".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct ActiveQuic {
    conn: quinn::Connection,
    open_streams: Arc<AtomicI32>,
    _endpoint: quinn::Endpoint,
    keepalive_task: JoinHandle<()>,
}

impl Drop for ActiveQuic {
    fn drop(&mut self) {
        self.keepalive_task.abort();
    }
}

pub struct QuicClientPool {
    hs: Arc<ClientHandshake>,
    server: String,
    port: u16,
    upstream: Upstream,
    connect_opts: ConnectOptions,
    transport_cfg: Arc<quinn::TransportConfig>,
    active: tokio::sync::Mutex<Option<Arc<ActiveQuic>>>,
}

impl QuicClientPool {
    pub fn new(
        hs: Arc<ClientHandshake>,
        server: String,
        port: u16,
        upstream: Upstream,
        connect_opts: ConnectOptions,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            hs,
            server,
            port,
            upstream,
            connect_opts,
            transport_cfg: build_tsudoku_transport_config()?,
            active: tokio::sync::Mutex::new(None),
        }))
    }

    pub async fn reset(&self) {
        if let Some(prev) = self.active.lock().await.take() {
            prev.conn.close(0u32.into(), b"");
        }
    }

    async fn get_or_dial(&self) -> Result<Arc<ActiveQuic>> {
        let mut guard = self.active.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.conn.close_reason().is_none() {
                return Ok(Arc::clone(existing));
            }
            *guard = None;
        }
        let dialed = tokio::time::timeout(DIAL_TIMEOUT, self.dial_once())
            .await
            .map_err(|_| anyhow::anyhow!("sudoku native UDP QUIC dial timed out"))??;
        let arc = Arc::new(dialed);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn dial_once(&self) -> Result<ActiveQuic> {
        let mut opts = self.connect_opts.clone();
        if opts.udp_buffer == 0 {
            opts.udp_buffer = 8 * 1024 * 1024;
        }
        let association = self.upstream.udp(&self.server, self.port, &opts).await?;
        let synthetic_remote: SocketAddr = ([192, 0, 2, 1], self.port).into();
        let pending = self.hs.start_hello(udp_pad(self.hs.padding_rate()))?;
        let expected_slot = Arc::new(Mutex::new(None));
        let link = ClientUdpLink::new(
            association,
            synthetic_remote,
            Arc::clone(&self.hs),
            pending,
            Arc::clone(&expected_slot),
        );

        let provider = x25519_only_provider();
        let verifier = Arc::new(SessionCertVerifier {
            provider: Arc::clone(&provider),
            expected_ed25519: expected_slot,
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_TSUDOKU.to_vec()];
        tls.enable_sni = false;

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        client_cfg.transport_config(Arc::clone(&self.transport_cfg));

        let runtime = quinn::default_runtime().context("no tokio runtime for quinn")?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            link,
            runtime,
        )?;
        let conn = endpoint
            .connect_with(client_cfg, synthetic_remote, "localhost")?
            .await
            .context("sudoku native UDP QUIC handshake failed")?;

        let open_streams = Arc::new(AtomicI32::new(0));
        let c_keep = conn.clone();
        let open_keep = Arc::clone(&open_streams);
        let keepalive_task = tokio::spawn(async move {
            loop {
                let jitter_ms = OsRng.gen_range(0..KEEP_MIN.as_millis() as u64);
                tokio::select! {
                    _ = tokio::time::sleep(KEEP_MIN + Duration::from_millis(jitter_ms)) => {}
                    _ = c_keep.closed() => return,
                }
                if open_keep.load(Ordering::Relaxed) > 0 {
                    let _ = c_keep.send_datagram(bytes::Bytes::new());
                }
            }
        });

        Ok(ActiveQuic {
            conn,
            open_streams,
            _endpoint: endpoint,
            keepalive_task,
        })
    }

    pub async fn open_tcp(&self, target: &Target) -> Result<Stream> {
        let mut header = Vec::with_capacity(32);
        header.push(KIND_STREAM);
        AddressFormat::SOCKS.put(&mut header, target)?;

        let active = self.get_or_dial().await?;
        let opened = tokio::time::timeout(DIAL_TIMEOUT, active.conn.open_bi()).await;
        let (mut send, recv) = match opened {
            Ok(Ok(pair)) => pair,
            _ => {
                self.reset().await;
                let fresh = self.get_or_dial().await?;
                let (s, r) = tokio::time::timeout(DIAL_TIMEOUT, fresh.conn.open_bi())
                    .await
                    .map_err(|_| anyhow::anyhow!("sudoku QUIC open_bi timed out"))??;
                return Self::finish_open_tcp(fresh, s, r, &header).await;
            }
        };
        if let Err(e) = send.write_all(&header).await {
            abort_quic_stream(&mut send, &mut { recv });
            return Err(e.into());
        }
        active.open_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(QuicStreamConn::new(
            send,
            recv,
            Some(Arc::clone(&active.open_streams)),
        )))
    }

    async fn finish_open_tcp(
        active: Arc<ActiveQuic>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        header: &[u8],
    ) -> Result<Stream> {
        if let Err(e) = send.write_all(header).await {
            abort_quic_stream(&mut send, &mut recv);
            return Err(e.into());
        }
        active.open_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(QuicStreamConn::new(
            send,
            recv,
            Some(Arc::clone(&active.open_streams)),
        )))
    }

    pub async fn open_udp(&self, target: Target) -> Result<QuicDatagrams> {
        let active = self.get_or_dial().await?;
        let opened = tokio::time::timeout(DIAL_TIMEOUT, active.conn.open_bi()).await;
        let (active_used, (mut send, mut recv)) = match opened {
            Ok(Ok(pair)) => (active, pair),
            _ => {
                self.reset().await;
                let fresh = self.get_or_dial().await?;
                let pair = tokio::time::timeout(DIAL_TIMEOUT, fresh.conn.open_bi())
                    .await
                    .map_err(|_| anyhow::anyhow!("sudoku QUIC open_bi timed out"))??;
                (fresh, pair)
            }
        };
        if let Err(e) = send.write_all(&[KIND_DATAGRAM]).await {
            abort_quic_stream(&mut send, &mut recv);
            return Err(e.into());
        }
        active_used.open_streams.fetch_add(1, Ordering::Relaxed);
        Ok(QuicDatagrams::new(
            send,
            recv,
            target,
            Some(Arc::clone(&active_used.open_streams)),
        ))
    }
}

fn abort_quic_stream(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    let _ = recv.stop(VarInt::from_u32(0));
    let _ = send.reset(VarInt::from_u32(0));
}

pub struct QuicStreamConn {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    fin_sent: bool,
    open_counter: Option<Arc<AtomicI32>>,
}

impl QuicStreamConn {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        open_counter: Option<Arc<AtomicI32>>,
    ) -> Self {
        Self {
            send,
            recv,
            fin_sent: false,
            open_counter,
        }
    }
}

impl AsyncRead for QuicStreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self.send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for QuicStreamConn {
    fn drop(&mut self) {
        let _ = self.recv.stop(VarInt::from_u32(0));
        if !self.fin_sent {
            let _ = self.send.reset(VarInt::from_u32(0));
        }
        if let Some(counter) = self.open_counter.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// QUIC Stream Datagrams (`QuicDatagrams` for Client & `ServerQuicDatagrams` for Server)
// ============================================================================

struct QuicDgramBatchQueue {
    buf: Vec<u8>,
    closed: bool,
    err: Option<String>,
}

struct QuicDgramWriter {
    queue: Arc<Mutex<QuicDgramBatchQueue>>,
    wake: Arc<Notify>,
    writer_task: JoinHandle<()>,
    open_counter: Option<Arc<AtomicI32>>,
}

impl QuicDgramWriter {
    fn new(mut send: quinn::SendStream, open_counter: Option<Arc<AtomicI32>>) -> Arc<Self> {
        let queue = Arc::new(Mutex::new(QuicDgramBatchQueue {
            buf: Vec::with_capacity(4096),
            closed: false,
            err: None,
        }));
        let wake = Arc::new(Notify::new());
        let q_worker = Arc::clone(&queue);
        let w_worker = Arc::clone(&wake);
        let writer_task = tokio::spawn(async move {
            let mut out = Vec::with_capacity(4096);
            loop {
                let notified = w_worker.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut q = q_worker.lock();
                    if q.closed || q.err.is_some() {
                        let _ = send.reset(VarInt::from_u32(0));
                        return;
                    }
                    if !q.buf.is_empty() {
                        std::mem::swap(&mut out, &mut q.buf);
                        q.buf.clear();
                    }
                }
                if !out.is_empty() {
                    if let Err(e) = send.write_all(&out).await {
                        q_worker.lock().err = Some(e.to_string());
                        let _ = send.reset(VarInt::from_u32(0));
                        return;
                    }
                    out.clear();
                } else {
                    notified.await;
                }
            }
        });
        Arc::new(Self {
            queue,
            wake,
            writer_task,
            open_counter,
        })
    }

    fn enqueue_framed(&self, framed_body: &[u8]) -> Result<()> {
        if framed_body.len() > MAX_PAYLOAD {
            return Ok(());
        }
        {
            let mut q = self.queue.lock();
            if let Some(err) = &q.err {
                bail!("sudoku QUIC datagram stream error: {err}");
            }
            if q.closed {
                bail!("sudoku QUIC datagram stream closed");
            }
            if q.buf.len() < DGRAM_QUEUE_BYTES {
                q.buf
                    .extend_from_slice(&(framed_body.len() as u16).to_be_bytes());
                q.buf.extend_from_slice(framed_body);
            }
        }
        self.wake.notify_one();
        Ok(())
    }
}

impl Drop for QuicDgramWriter {
    fn drop(&mut self) {
        self.queue.lock().closed = true;
        self.wake.notify_waiters();
        self.writer_task.abort();
        if let Some(counter) = self.open_counter.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(crate) struct QuicDgramReader {
    recv: quinn::RecvStream,
    hdr: [u8; 2],
    hdr_pos: usize,
    buf: Vec<u8>,
    body_len: Option<usize>,
    body_pos: usize,
}

impl QuicDgramReader {
    pub(crate) fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            hdr: [0u8; 2],
            hdr_pos: 0,
            buf: Vec::with_capacity(2048),
            body_len: None,
            body_pos: 0,
        }
    }

    pub(crate) async fn read_message(&mut self) -> Result<Option<&[u8]>> {
        while self.body_len.is_none() {
            match self.recv.read(&mut self.hdr[self.hdr_pos..]).await? {
                None if self.hdr_pos == 0 => return Ok(None),
                None => bail!("sudoku QUIC datagram truncated length header"),
                Some(0) => continue,
                Some(k) => {
                    self.hdr_pos += k;
                    if self.hdr_pos == 2 {
                        let n = u16::from_be_bytes(self.hdr) as usize;
                        if n > MAX_PAYLOAD {
                            bail!("sudoku QUIC datagram message exceeds {MAX_PAYLOAD}");
                        }
                        if self.buf.len() < n {
                            self.buf.resize(n, 0);
                        }
                        self.body_len = Some(n);
                        self.body_pos = 0;
                    }
                }
            }
        }
        let n = self.body_len.expect("body_len set");
        while self.body_pos < n {
            match self.recv.read(&mut self.buf[self.body_pos..n]).await? {
                None => bail!("sudoku QUIC datagram truncated payload"),
                Some(0) => continue,
                Some(k) => self.body_pos += k,
            }
        }
        self.hdr_pos = 0;
        self.body_len = None;
        self.body_pos = 0;
        Ok(Some(&self.buf[..n]))
    }
}

impl Drop for QuicDgramReader {
    fn drop(&mut self) {
        let _ = self.recv.stop(VarInt::from_u32(0));
    }
}

pub struct QuicDatagramSendHalf {
    writer: Arc<QuicDgramWriter>,
    target_wire: Vec<u8>,
}

pub struct QuicDatagramRecvHalf {
    reader: QuicDgramReader,
    target_addr: Option<SocketAddr>,
    last_peer: Option<SocketAddr>,
    _writer: Arc<QuicDgramWriter>,
}

pub struct QuicDatagrams {
    send_half: Option<QuicDatagramSendHalf>,
    recv_half: Option<QuicDatagramRecvHalf>,
}

impl QuicDatagrams {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        target: Target,
        open_counter: Option<Arc<AtomicI32>>,
    ) -> Self {
        let mut target_wire = Vec::with_capacity(32);
        AddressFormat::SOCKS
            .put(&mut target_wire, &target)
            .unwrap_or_default();
        let target_addr = target.addr();
        let writer = QuicDgramWriter::new(send, open_counter);
        Self {
            send_half: Some(QuicDatagramSendHalf {
                writer: Arc::clone(&writer),
                target_wire,
            }),
            recv_half: Some(QuicDatagramRecvHalf {
                reader: QuicDgramReader::new(recv),
                target_addr,
                last_peer: None,
                _writer: writer,
            }),
        }
    }
}

#[async_trait]
impl DatagramSend for QuicDatagramSendHalf {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if self.target_wire.len() + packet.len() > MAX_PAYLOAD {
            return Ok(());
        }
        let mut msg = Vec::with_capacity(self.target_wire.len() + packet.len());
        msg.extend_from_slice(&self.target_wire);
        msg.extend_from_slice(&packet);
        self.writer.enqueue_framed(&msg)
    }
}

#[async_trait]
impl DatagramRecv for QuicDatagramRecvHalf {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let Some(frame) = self.reader.read_message().await? else {
                bail!("sudoku QUIC datagram stream closed");
            };
            let Ok(Some((src_target, payload))) = AddressFormat::SOCKS.split(frame) else {
                continue;
            };
            self.last_peer = match (self.target_addr, src_target.addr()) {
                (Some(orig), Some(sender)) if same_reply_family(orig, sender) => Some(sender),
                _ => None,
            };
            return Ok(payload.to_vec());
        }
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_peer
    }
}

#[async_trait]
impl Datagram for QuicDatagrams {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.send_half
            .as_mut()
            .expect("QuicDatagrams not split")
            .send(packet)
            .await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.recv_half
            .as_mut()
            .expect("QuicDatagrams not split")
            .recv()
            .await
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.recv_half.as_ref().and_then(DatagramRecv::reply_peer)
    }

    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        let send = self.send_half.take()?;
        let recv = self.recv_half.take()?;
        Some((Box::new(send), Box::new(recv)))
    }
}

pub struct ServerQuicDatagrams {
    writer: Arc<QuicDgramWriter>,
    reader: QuicDgramReader,
}

impl ServerQuicDatagrams {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            writer: QuicDgramWriter::new(send, None),
            reader: QuicDgramReader::new(recv),
        }
    }

    pub async fn recv_addressed(&mut self) -> Result<Option<(Target, Vec<u8>)>> {
        loop {
            let Some(frame) = self.reader.read_message().await? else {
                return Ok(None);
            };
            if let Ok(Some((target, payload))) = AddressFormat::SOCKS.split(frame) {
                return Ok(Some((target, payload.to_vec())));
            }
        }
    }

    pub fn send_addressed(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let mut msg = Vec::with_capacity(32 + payload.len());
        AddressFormat::SOCKS.put(&mut msg, target)?;
        if msg.len() + payload.len() > MAX_PAYLOAD {
            return Ok(());
        }
        msg.extend_from_slice(payload);
        self.writer.enqueue_framed(&msg)
    }
}

// ============================================================================
// Server Anti-Amplification Per-Peer Native UDP Dispatcher (`serve_native_udp`)
// ============================================================================

struct PeerVirtualSocket {
    local: SocketAddr,
    peer: SocketAddr,
    packets: Arc<Packets>,
    out_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    in_rx: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl fmt::Debug for PeerVirtualSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerVirtualSocket")
            .field("peer", &self.peer)
            .finish()
    }
}

impl AsyncUdpSocket for PeerVirtualSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ChannelPoller {
            tx: self.out_tx.clone(),
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        for frag in self.packets.encode(transmit.contents) {
            if let Err(mpsc::error::TrySendError::Closed(_)) =
                self.out_tx.try_send((self.peer, frag))
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku udp listener closed",
                ));
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        poll_recv_channel(&self.in_rx, self.peer, cx, bufs, meta)
    }

    fn max_receive_batch(&self) -> usize {
        MAX_RECEIVE_BATCH
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

struct UdpPeerEntry {
    hello_cache: Option<(Vec<u8>, Vec<u8>)>,
    hello_retries: u8,
    created: Instant,
    packets: Arc<Packets>,
    in_tx: mpsc::Sender<Vec<u8>>,
    seen: Instant,
    seq: u64,
    handshake_done: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    endpoint: quinn::Endpoint,
    accept_task: JoinHandle<()>,
}

impl UdpPeerEntry {
    fn is_live(&self, now: Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.in_tx.is_closed()
            && now.saturating_duration_since(self.seen) <= PEER_IDLE
    }
}

impl Drop for UdpPeerEntry {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
        self.accept_task.abort();
    }
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn build_peer_quic_server_config(
    export: &[u8; 32],
    transport_cfg: &Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig> {
    let (cert_der, pkcs8_der, _) = ed25519_self_signed_cert(export)?;
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));
    let provider = x25519_only_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    tls.alpn_protocols = vec![ALPN_TSUDOKU.to_vec()];
    tls.send_tls13_tickets = 0;

    let mut server_cfg =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server_cfg.transport_config(Arc::clone(transport_cfg));
    Ok(server_cfg)
}

pub async fn serve_native_udp(
    socket: Arc<UdpSocket>,
    inbound_name: String,
    allow_udp: bool,
    hs: Arc<ServerHandshake>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let local_addr = socket.local_addr()?;
    let transport_cfg = build_tsudoku_transport_config()?;
    let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(CHANNEL_CAPACITY * 4);

    let sock_tx = Arc::clone(&socket);
    let writer_guard = tokio::spawn(async move {
        while let Some((dest, pkt)) = out_rx.recv().await {
            if let Err(e) = sock_tx.send_to(&pkt, dest).await
                && !is_transient_udp_error(&e)
            {
                debug!("sudoku native UDP send_to {dest} error: {e}");
            }
        }
    });

    let mut peers: HashMap<SocketAddr, UdpPeerEntry> = HashMap::new();
    let seq_gen = AtomicU64::new(0);
    let mut sweep_tick = tokio::time::interval(PEER_SWEEP_INTERVAL);
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let res: Result<()> = async {
        loop {
            let (pkt, raw_from) = tokio::select! {
                recv_res = recv_from(&socket) => match recv_res {
                    Ok(pair) => pair,
                    Err(e) if is_transient_udp_error(&e) => continue,
                    Err(e) => return Err(e.into()),
                },
                _ = sweep_tick.tick() => {
                    let now = Instant::now();
                    peers.retain(|_, p| {
                        if p.handshake_done.load(Ordering::Acquire) {
                            p.hello_cache = None;
                        }
                        p.is_live(now)
                    });
                    continue;
                }
            };
            let key_addr = canonical_addr(raw_from);
            let now = Instant::now();

            if let Some(peer) = peers.get_mut(&key_addr) {
                if !peer.is_live(now) {
                    peers.remove(&key_addr);
                } else {
                    if peer.handshake_done.load(Ordering::Acquire) {
                        peer.hello_cache = None;
                    }
                    if let Some((hello, reply)) = &peer.hello_cache
                        && pkt == *hello
                    {
                        if now.saturating_duration_since(peer.created) <= CLIENT_HELLO_TIMEOUT
                            && peer.hello_retries < MAX_HELLO_RETRIES
                        {
                            peer.hello_retries += 1;
                            let _ = out_tx.try_send((raw_from, reply.clone()));
                        } else {
                            peer.hello_cache = None;
                        }
                        continue;
                    }
                    if let Some(quic_pkt) = peer.packets.decode(&pkt)
                        && !quic_pkt.is_empty()
                    {
                        peer.seen = now;
                        peer.seq = seq_gen.fetch_add(1, Ordering::Relaxed);
                        let _ = peer.in_tx.try_send(quic_pkt);
                    }
                    continue;
                }
            }

            let Ok(accepted) = hs.accept_packet(&pkt) else {
                continue;
            };

            if peers.len() >= MAX_UDP_PEERS {
                peers.retain(|_, p| p.is_live(now));
                if peers.len() >= MAX_UDP_PEERS
                    && let Some(lru_addr) = peers.iter().min_by_key(|(_, p)| p.seq).map(|(k, _)| *k)
                {
                    peers.remove(&lru_addr);
                }
            }

            let Ok(server_cfg) = build_peer_quic_server_config(&accepted.export, &transport_cfg)
            else {
                continue;
            };
            let Some(runtime) = quinn::default_runtime() else {
                continue;
            };

            let packets = Arc::new(Packets::new_server(
                &accepted.c2s,
                &accepted.s2c,
                accepted.export,
                accepted.layout,
                hs.padding_rate(),
            ));
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
            let virt_sock = Arc::new(PeerVirtualSocket {
                local: local_addr,
                peer: raw_from,
                packets: Arc::clone(&packets),
                out_tx: out_tx.clone(),
                in_rx: std::sync::Mutex::new(in_rx),
            });
            let Ok(endpoint) = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_cfg),
                virt_sock,
                runtime,
            ) else {
                continue;
            };

            let _ = out_tx.try_send((raw_from, accepted.reply.clone()));

            if !accepted.rest.is_empty()
                && let Some(first_quic) = packets.decode(&accepted.rest)
                && !first_quic.is_empty()
            {
                let _ = in_tx.try_send(first_quic);
            }

            let handshake_done = Arc::new(AtomicBool::new(false));
            let closed = Arc::new(AtomicBool::new(false));
            let hs_done_task = Arc::clone(&handshake_done);
            let closed_task = Arc::clone(&closed);
            let ep_accept = endpoint.clone();
            let inb_name = inbound_name.clone();
            let h_clone = Arc::clone(&handler);
            let user_idx = accepted.user_index;
            let accept_task = tokio::spawn(async move {
                let accepted_conn =
                    match tokio::time::timeout(DIAL_TIMEOUT, ep_accept.accept()).await {
                        Ok(Some(incoming)) => {
                            match tokio::time::timeout(DIAL_TIMEOUT, incoming).await {
                                Ok(Ok(conn)) => Some(conn),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                if let Some(conn) = accepted_conn {
                    hs_done_task.store(true, Ordering::Release);
                    serve_quic_connection(conn, raw_from, inb_name, user_idx, allow_udp, h_clone)
                        .await;
                }
                closed_task.store(true, Ordering::Release);
                ep_accept.close(0u32.into(), b"");
            });

            let seq = seq_gen.fetch_add(1, Ordering::Relaxed);
            peers.insert(
                key_addr,
                UdpPeerEntry {
                    hello_cache: Some((pkt, accepted.reply)),
                    hello_retries: 0,
                    created: now,
                    packets,
                    in_tx,
                    seen: now,
                    seq,
                    handshake_done,
                    closed,
                    endpoint,
                    accept_task,
                },
            );
        }
    }
    .await;

    writer_guard.abort();
    res
}

async fn serve_quic_connection(
    conn: quinn::Connection,
    peer: SocketAddr,
    inbound_name: String,
    user_index: usize,
    allow_udp: bool,
    handler: Arc<dyn Handler>,
) {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let inb = inbound_name.clone();
        let h = Arc::clone(&handler);
        tokio::spawn(async move {
            let mut kind = [0u8; 1];
            let Ok(Ok(())) =
                tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut kind)).await
            else {
                abort_quic_stream(&mut send, &mut recv);
                return;
            };
            match kind[0] {
                KIND_STREAM => {
                    let Ok(Ok(target)) = tokio::time::timeout(
                        Duration::from_secs(10),
                        AddressFormat::SOCKS.read(&mut recv),
                    )
                    .await
                    else {
                        abort_quic_stream(&mut send, &mut recv);
                        return;
                    };
                    let stream: Stream = Box::new(QuicStreamConn::new(send, recv, None));
                    crate::inbound::relay_inbound_tcp(stream, target, inb, peer, user_index, h)
                        .await;
                }
                KIND_DATAGRAM => {
                    if !allow_udp {
                        abort_quic_stream(&mut send, &mut recv);
                        return;
                    }
                    let dgrams = ServerQuicDatagrams::new(send, recv);
                    crate::inbound::relay_inbound_quic_udp(dgrams, inb, peer, user_index, h).await;
                }
                _ => {
                    let _ = KIND_EXPOSE;
                    abort_quic_stream(&mut send, &mut recv);
                }
            }
        });
    }
}
