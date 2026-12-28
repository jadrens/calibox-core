//! Clean-room NaiveProxy outbound client (`calibox_transport::Handler`) supporting
//! multiplexed HTTP/2 over TLS/TCP and HTTP/3 over Chrome-shaped QUIC, session pooling
//! (`insecure-concurrency`), soft session rotation, and `sing-uot` v1/v2 UDP tunneling.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use calibox_transport::net::tune_udp_socket;
use calibox_transport::udp::Association;
use calibox_transport::{ConnectOptions, Flow, Handler, Host, Stream, Target, Upstream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use rustls::pki_types::ServerName as TcpServerName;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::Proxy;
use crate::h2_stream::H2Stream;
use crate::h3_wire::{
    H3BidiStream, encode_h3_connect_request, init_h3_connection, parse_h3_response_headers,
    read_initial_headers_frame,
};
use crate::padding::{
    HEADER_PADDING, HEADER_PADDING_TYPE_REQUEST, PaddedStream, PaddingMode, client_padding_header,
    parse_response_padding,
};
use crate::tls::{
    EmptyCidGenerator, ShapedClientTlsConnector, TunnelUdpSocket, build_quic_client_config,
    build_tcp_client_config,
};
use crate::uot::{UotDatagram, target_for_version};

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_STREAM_TIMEOUT: Duration = Duration::from_secs(15);
const QUIC_UDP_BUF_SIZE: usize = 7 * 1024 * 1024;

enum TransportConfig {
    H2 {
        connector: ShapedClientTlsConnector,
        sni: TcpServerName<'static>,
        connect_opts: ConnectOptions,
    },
    H3 {
        quic_cfg: quinn::ClientConfig,
        sni: String,
        use_chrome_cid: bool,
    },
}

enum ActiveSession {
    H2 {
        sender: h2::client::SendRequest<Bytes>,
        closed: Arc<AtomicBool>,
        driver: JoinHandle<()>,
    },
    H3 {
        conn: quinn::Connection,
        _endpoint: quinn::Endpoint,
    },
}

struct PooledSession {
    inner: ActiveSession,
    created_at: Instant,
}

impl PooledSession {
    fn is_usable(&self, rotation: Option<Duration>) -> bool {
        if let Some(rot) = rotation
            && self.created_at.elapsed() >= rot
        {
            return false;
        }
        match &self.inner {
            ActiveSession::H2 { closed, .. } => !closed.load(Ordering::Acquire),
            ActiveSession::H3 { conn, .. } => conn.close_reason().is_none(),
        }
    }

    fn shutdown_immediately(&self) {
        match &self.inner {
            ActiveSession::H2 { closed, driver, .. } => {
                closed.store(true, Ordering::Release);
                driver.abort();
            }
            ActiveSession::H3 { conn, .. } => {
                conn.close(0x100u32.into(), b"network changed");
            }
        }
    }
}

struct SessionSlot {
    dial_lock: Mutex<()>,
    current: parking_lot::Mutex<Option<Arc<PooledSession>>>,
}

impl SessionSlot {
    fn new() -> Self {
        Self {
            dial_lock: Mutex::new(()),
            current: parking_lot::Mutex::new(None),
        }
    }

    fn clear_for_reset(&self) {
        if let Some(prev) = self.current.lock().take() {
            prev.shutdown_immediately();
        }
    }
}

/// NaiveProxy outbound handler.
pub struct Outbound {
    name: String,
    config: Proxy,
    upstream: Upstream,
    transport: TransportConfig,
    auth_header: Option<HeaderValue>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    slots: Vec<Arc<SessionSlot>>,
    rr_cursor: AtomicUsize,
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        Self::build(config, "naive".to_owned(), Upstream::default())
    }

    pub fn with_name(mut self, name: &str) -> Self {
        self.name = name.to_owned();
        if let TransportConfig::H2 { connect_opts, .. } = &mut self.transport {
            connect_opts.congestion = self
                .config
                .congestion
                .clone()
                .map(|c| c.with_name("outbound", name));
        }
        self
    }

    pub fn with_upstream(self, upstream: Upstream) -> Result<Self> {
        for slot in &self.slots {
            slot.clear_for_reset();
        }
        Self::build(self.config.clone(), self.name.clone(), upstream)
    }

    fn build(config: Proxy, name: String, upstream: Upstream) -> Result<Self> {
        config.check()?;
        let auth_header = config
            .resolved_auth()?
            .map(|a| a.basic_header_value())
            .transpose()?;
        let extra_headers = config.validated_extra_headers()?;

        let sni_str = config
            .tls
            .server_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| config.server.trim_matches(['[', ']']).to_owned());

        let transport = if config.quic {
            if let Some(alpn) = &config.tls.alpn {
                ensure!(
                    alpn.is_empty() || alpn.iter().any(|a| a == "h3"),
                    "naive QUIC outbound requires ALPN 'h3'"
                );
            }
            let quic_cfg = build_quic_client_config(
                &config.tls,
                config.quic_congestion_control,
                config.effective_stream_window(),
                config.effective_connection_window(),
            )?;
            let use_chrome_cid = config
                .tls
                .ech_config
                .as_ref()
                .is_none_or(|s| s.trim().is_empty())
                && !config.tls.disable_sni;
            TransportConfig::H3 {
                quic_cfg,
                sni: sni_str,
                use_chrome_cid,
            }
        } else {
            if let Some(alpn) = &config.tls.alpn {
                ensure!(
                    alpn.is_empty() || alpn.iter().any(|a| a == "h2"),
                    "naive HTTP/2 outbound requires ALPN 'h2'"
                );
            }
            let tls_cfg = build_tcp_client_config(&config.tls)?;
            let sni =
                TcpServerName::try_from(sni_str).context("invalid naive TLS server-name / SNI")?;
            let connect_opts = ConnectOptions {
                tfo: config.tfo,
                happy_eyeballs: config.happy_eyeballs.resolve(),
                congestion: config
                    .congestion
                    .clone()
                    .map(|c| c.with_name("outbound", &name)),
                udp_buffer: 0,
                ..Default::default()
            };
            TransportConfig::H2 {
                connector: ShapedClientTlsConnector::from(tls_cfg),
                sni,
                connect_opts,
            }
        };

        let concurrency = config.effective_concurrency();
        let slots = (0..concurrency)
            .map(|_| Arc::new(SessionSlot::new()))
            .collect();

        Ok(Self {
            name,
            config,
            upstream,
            transport,
            auth_header,
            extra_headers,
            slots,
            rr_cursor: AtomicUsize::new(0),
        })
    }

    fn pick_slot(&self) -> &Arc<SessionSlot> {
        if self.slots.len() == 1 {
            &self.slots[0]
        } else {
            let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();
            &self.slots[idx]
        }
    }

    async fn get_or_dial_session(&self, slot: &SessionSlot) -> Result<Arc<PooledSession>> {
        let rotation = self.config.connection_rotation_interval;
        if let Some(existing) = slot.current.lock().as_ref()
            && existing.is_usable(rotation)
        {
            return Ok(Arc::clone(existing));
        }

        let _guard = slot.dial_lock.lock().await;
        if let Some(existing) = slot.current.lock().as_ref()
            && existing.is_usable(rotation)
        {
            return Ok(Arc::clone(existing));
        }

        let fresh = Arc::new(PooledSession {
            inner: self.dial_transport().await?,
            created_at: Instant::now(),
        });
        // Old rotated sessions are dropped from the slot without aborting in-flight streams.
        *slot.current.lock() = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn evict_and_redial(
        &self,
        slot: &SessionSlot,
        failed: &Arc<PooledSession>,
    ) -> Result<Arc<PooledSession>> {
        let _guard = slot.dial_lock.lock().await;
        if let Some(cur) = slot.current.lock().as_ref()
            && !Arc::ptr_eq(cur, failed)
            && cur.is_usable(self.config.connection_rotation_interval)
        {
            return Ok(Arc::clone(cur));
        }
        let fresh = Arc::new(PooledSession {
            inner: self.dial_transport().await?,
            created_at: Instant::now(),
        });
        *slot.current.lock() = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn dial_transport(&self) -> Result<ActiveSession> {
        match &self.transport {
            TransportConfig::H2 {
                connector,
                sni,
                connect_opts,
            } => {
                let tcp = timeout(
                    DIAL_TIMEOUT,
                    self.upstream
                        .tcp(&self.config.server, self.config.port, connect_opts),
                )
                .await
                .context("naive TCP connect timed out")??;
                let tls = timeout(DIAL_TIMEOUT, connector.connect(sni.clone(), tcp))
                    .await
                    .context("naive TLS handshake timed out")?
                    .context("naive TLS handshake failed")?;
                let negotiated = tls.alpn_protocol();
                ensure!(
                    negotiated == Some(b"h2".as_slice()),
                    "naive server did not negotiate ALPN 'h2' (got {:?})",
                    negotiated.map(|b| String::from_utf8_lossy(b))
                );

                // Match Chrome / official NaiveProxy HTTP/2 connection preface SETTINGS
                // (1: 65536, 2: 0, 4: stream_window, 6: 262144) + connection WINDOW_UPDATE.
                let mut builder = h2::client::Builder::new();
                builder
                    .header_table_size(65_536)
                    .enable_push(false)
                    .initial_window_size(self.config.effective_stream_window())
                    .max_header_list_size(262_144)
                    .initial_connection_window_size(self.config.effective_connection_window());
                let (sender, conn) = timeout(DIAL_TIMEOUT, builder.handshake(tls))
                    .await
                    .context("naive HTTP/2 preface handshake timed out")?
                    .context("naive HTTP/2 handshake failed")?;
                let closed = Arc::new(AtomicBool::new(false));
                let closed_bg = Arc::clone(&closed);
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                    closed_bg.store(true, Ordering::Release);
                });
                Ok(ActiveSession::H2 {
                    sender,
                    closed,
                    driver,
                })
            }
            TransportConfig::H3 {
                quic_cfg,
                sni,
                use_chrome_cid,
            } => {
                let mut ep_cfg = quinn::EndpointConfig::default();
                if *use_chrome_cid {
                    ep_cfg.cid_generator(|| Box::new(EmptyCidGenerator));
                }
                let (endpoint, remote_addr) = if let Some(dialer) = &self.upstream.dialer {
                    let remote_addr = self
                        .config
                        .server
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .map(|ip| SocketAddr::new(ip, self.config.port))
                        .unwrap_or_else(|_| SocketAddr::from(([198, 18, 0, 1], self.config.port)));
                    let assoc = timeout(
                        DIAL_TIMEOUT,
                        dialer.udp(&self.config.server, self.config.port),
                    )
                    .await
                    .context("naive dialer-proxy UDP timed out")?
                    .context("naive dialer-proxy UDP failed")?;
                    let sock = Arc::new(TunnelUdpSocket::new(assoc, remote_addr));
                    let ep = quinn::Endpoint::new_with_abstract_socket(
                        ep_cfg,
                        None,
                        sock,
                        Arc::new(quinn::TokioRuntime),
                    )
                    .context("create naive QUIC endpoint over dialer-proxy")?;
                    (ep, remote_addr)
                } else {
                    let remote_addr = self.resolve_quic_remote().await?;
                    let std_sock = self
                        .upstream
                        .open_udp(remote_addr.is_ipv4(), QUIC_UDP_BUF_SIZE)
                        .context("open naive QUIC UDP socket")?;
                    tune_udp_socket(&std_sock, QUIC_UDP_BUF_SIZE);
                    let ep =
                        quinn::Endpoint::new(ep_cfg, None, std_sock, Arc::new(quinn::TokioRuntime))
                            .context("create naive QUIC endpoint")?;
                    (ep, remote_addr)
                };

                let connecting = endpoint
                    .connect_with(quic_cfg.clone(), remote_addr, sni)
                    .with_context(|| format!("naive QUIC connect to {remote_addr}"))?;
                let conn = timeout(DIAL_TIMEOUT, connecting)
                    .await
                    .context("naive QUIC handshake timed out")?
                    .context("naive QUIC handshake failed")?;
                init_h3_connection(&conn).await?;
                Ok(ActiveSession::H3 {
                    conn,
                    _endpoint: endpoint,
                })
            }
        }
    }

    async fn resolve_quic_remote(&self) -> Result<SocketAddr> {
        let host = self.config.server.trim_matches(['[', ']']);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, self.config.port));
        }
        let addrs = timeout(
            DIAL_TIMEOUT,
            self.upstream.addresses(host, self.config.port),
        )
        .await
        .context("naive server DNS lookup timed out")?
        .with_context(|| format!("resolve naive server '{host}:{}'", self.config.port))?;
        addrs
            .into_iter()
            .next()
            .with_context(|| format!("no address resolved for naive server '{host}'"))
    }

    fn build_connect_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::with_capacity(4 + self.extra_headers.len());
        if let Some(auth) = &self.auth_header {
            headers.insert(header::PROXY_AUTHORIZATION, auth.clone());
        }
        if self.config.padding {
            headers.insert(HEADER_PADDING, client_padding_header());
            headers.insert(
                HEADER_PADDING_TYPE_REQUEST,
                HeaderValue::from_static("1, 0"),
            );
        }
        for (name, val) in &self.extra_headers {
            headers.append(name.clone(), val.clone());
        }
        headers
    }

    async fn open_stream_on_session(
        &self,
        session: &PooledSession,
        authority: &str,
    ) -> std::result::Result<Stream, OpenStreamError> {
        let req_headers = self.build_connect_headers();
        match &session.inner {
            ActiveSession::H2 { sender, closed, .. } => {
                let mut ready_sender = match sender.clone().ready().await {
                    Ok(s) => s,
                    Err(e) => {
                        closed.store(true, Ordering::Release);
                        return Err(OpenStreamError::SessionDead(e.into()));
                    }
                };
                let mut builder = Request::builder().method(Method::CONNECT).uri(authority);
                if let Some(hmap) = builder.headers_mut() {
                    *hmap = req_headers;
                }
                let req = builder
                    .body(())
                    .map_err(|e| OpenStreamError::Fatal(e.into()))?;
                let (resp_fut, send_stream) = match ready_sender.send_request(req, false) {
                    Ok(pair) => pair,
                    Err(e) => {
                        closed.store(true, Ordering::Release);
                        return Err(OpenStreamError::SessionDead(e.into()));
                    }
                };
                let resp = match timeout(CONNECT_STREAM_TIMEOUT, resp_fut).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        if e.is_go_away() || e.is_io() {
                            closed.store(true, Ordering::Release);
                            return Err(OpenStreamError::SessionDead(e.into()));
                        }
                        return Err(OpenStreamError::Fatal(e.into()));
                    }
                    Err(_) => {
                        return Err(OpenStreamError::Fatal(anyhow::anyhow!(
                            "naive HTTP/2 CONNECT response timed out"
                        )));
                    }
                };
                if resp.status() != StatusCode::OK {
                    return Err(OpenStreamError::Fatal(anyhow::anyhow!(
                        "naive server rejected HTTP/2 CONNECT with status {}",
                        resp.status()
                    )));
                }
                let pad_mode = if self.config.padding {
                    parse_response_padding(resp.headers())
                        .map_err(|e| OpenStreamError::Fatal(e.into()))?
                } else {
                    PaddingMode::None
                };
                let h2_io = H2Stream::new(send_stream, resp.into_body());
                Ok(match pad_mode {
                    PaddingMode::Variant1 => Box::new(PaddedStream::new(h2_io)),
                    PaddingMode::None => Box::new(h2_io),
                })
            }
            ActiveSession::H3 { conn, .. } => {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| OpenStreamError::SessionDead(e.into()))?;
                let wire_req = encode_h3_connect_request(authority, &req_headers);
                send.write_all(&wire_req)
                    .await
                    .map_err(|e| OpenStreamError::SessionDead(e.into()))?;

                let resp_block = match timeout(
                    CONNECT_STREAM_TIMEOUT,
                    read_initial_headers_frame(&mut recv),
                )
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        if conn.close_reason().is_some() {
                            return Err(OpenStreamError::SessionDead(e));
                        }
                        return Err(OpenStreamError::Fatal(e));
                    }
                    Err(_) => {
                        return Err(OpenStreamError::Fatal(anyhow::anyhow!(
                            "naive HTTP/3 CONNECT response timed out"
                        )));
                    }
                };
                let (status, resp_headers) =
                    parse_h3_response_headers(&resp_block).map_err(OpenStreamError::Fatal)?;
                if status != StatusCode::OK {
                    return Err(OpenStreamError::Fatal(anyhow::anyhow!(
                        "naive server rejected HTTP/3 CONNECT with status {status}"
                    )));
                }
                let pad_mode = if self.config.padding {
                    parse_response_padding(&resp_headers)
                        .map_err(|e| OpenStreamError::Fatal(e.into()))?
                } else {
                    PaddingMode::None
                };
                let h3_io = H3BidiStream::new(send, recv);
                Ok(match pad_mode {
                    PaddingMode::Variant1 => Box::new(PaddedStream::new(h3_io)),
                    PaddingMode::None => Box::new(h3_io),
                })
            }
        }
    }

    pub async fn open_tunnel(&self, target: &Target) -> Result<Stream> {
        let authority = format_target_authority(target);
        let slot = self.pick_slot();
        let sess = self.get_or_dial_session(slot).await?;
        match self.open_stream_on_session(&sess, &authority).await {
            Ok(stream) => Ok(stream),
            Err(OpenStreamError::Fatal(err)) => Err(err),
            Err(OpenStreamError::SessionDead(_)) => {
                let fresh = self.evict_and_redial(slot, &sess).await?;
                self.open_stream_on_session(&fresh, &authority)
                    .await
                    .map_err(OpenStreamError::into_anyhow)
            }
        }
    }
}

enum OpenStreamError {
    SessionDead(anyhow::Error),
    Fatal(anyhow::Error),
}

impl OpenStreamError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::SessionDead(e) | Self::Fatal(e) => e,
        }
    }
}

fn format_target_authority(target: &Target) -> String {
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", target.port),
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", target.port),
        Host::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        if flow.target.port == 0 {
            bail!("naive outbound refuses TCP target with port 0");
        }
        self.open_tunnel(&flow.target).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.config.udp_enabled() {
            return Ok(None);
        }
        let ver = self.config.uot_version();
        let uot_stream = self.open_tunnel(&target_for_version(ver)).await?;
        let dgram = UotDatagram::connect(uot_stream, flow.target, ver).await?;
        Ok(Some(Box::new(dgram) as Association))
    }

    fn on_network_changed(&self) {
        for slot in &self.slots {
            slot.clear_for_reset();
        }
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        for slot in &self.slots {
            slot.clear_for_reset();
        }
    }
}
