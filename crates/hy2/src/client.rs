use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering as AtomicOrdering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Result, ensure};
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream};
use http::HeaderValue;
use quinn::{AsyncUdpSocket, Connection, Endpoint, Runtime};
use tokio::{
    io::{AsyncRead, ReadBuf, join},
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

use crate::{
    Proxy, TIMEOUT, auth, early,
    hop::{self, Ports},
    obfs::{self, Salamander},
    options::Tuning,
    tls, udp, wire,
};

/// HTTP/3 `H3_NO_ERROR` and `H3_GENERAL_PROTOCOL_ERROR`, as the reference closes.
const NO_ERROR: u32 = 0x100;
pub(crate) const PROTOCOL_ERROR: u32 = 0x101;
/// Bounded timeout for the detached single-flight session dial + auth task.
const CONNECT_TIMEOUT: Duration = TIMEOUT.saturating_mul(2);
/// Consecutive stream-establishment failures before a Ready session is evicted as a zombie.
const ZOMBIE_FAILURE_THRESHOLD: u32 = 2;

type DialResult = std::result::Result<Arc<Session>, Arc<str>>;

enum SessionSlot {
    Idle,
    Connecting {
        id: u64,
        rx: watch::Receiver<Option<DialResult>>,
        task: JoinHandle<()>,
    },
    Ready(Arc<Session>),
}

struct SlotState {
    next_id: u64,
    slot: SessionSlot,
}

struct DialConfig {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
    bind: calibox_transport::net::BindOptions,
    server: String,
    port: u16,
    sni: String,
    password: HeaderValue,
    udp: bool,
    early: bool,
    chrome: bool,
    brutal: Option<crate::brutal::Policy>,
    tuning: Tuning,
    obfs: Option<Salamander>,
    hop: Option<(Ports, Duration)>,
    tls: quinn::ClientConfig,
}

pub struct Outbound {
    config: Arc<DialConfig>,
    slot: Arc<std::sync::Mutex<SlotState>>,
}

impl Drop for Outbound {
    fn drop(&mut self) {
        let mut guard = self.slot.lock().unwrap();
        if let SessionSlot::Connecting { task, .. } =
            std::mem::replace(&mut guard.slot, SessionSlot::Idle)
        {
            task.abort();
        }
    }
}

pub(crate) struct Session {
    pub(crate) conn: Connection,
    pub(crate) state: watch::Receiver<State>,
    consecutive_failures: AtomicU32,
}

#[derive(Clone)]
pub(crate) enum State {
    /// Authentication left in 0-RTT and the handshake is still running.
    Early,
    /// The server refused the early data. Authentication is being repeated.
    Rejected,
    Ready(Arc<Live>),
    Failed(Arc<str>),
}

pub(crate) struct Live {
    udp: Option<udp::Client>,
    /// Whether the server took the early data of this connection.
    pub(crate) resumed: bool,
    // Dropping the last SendRequest closes the underlying QUIC connection.
    // That also holds for the one of a rejected 0-RTT attempt.
    _http: std::sync::Mutex<(auth::Sender, Option<auth::Pending>)>,
}

impl Session {
    pub(crate) async fn ready(&self) -> Result<Arc<Live>> {
        let mut state = self.state.clone();
        let state = state
            .wait_for(|s| matches!(s, State::Ready(_) | State::Failed(_)))
            .await
            .map_err(|_| anyhow::anyhow!("HY2 connection closed"))?
            .clone();
        match state {
            State::Ready(live) => Ok(live),
            State::Failed(error) => anyhow::bail!("{error}"),
            _ => unreachable!("waited for a final state"),
        }
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, AtomicOrdering::Relaxed);
    }

    fn record_failure(&self) -> u32 {
        self.consecutive_failures
            .fetch_add(1, AtomicOrdering::Relaxed)
            .saturating_add(1)
    }

    fn usable(&self) -> bool {
        self.conn.close_reason().is_none()
            && !matches!(*self.state.borrow(), State::Failed(_))
            && self.consecutive_failures.load(AtomicOrdering::Relaxed) < ZOMBIE_FAILURE_THRESHOLD
    }
}

fn is_connection_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.is::<quinn::ConnectionError>()
            || matches!(
                cause.downcast_ref::<quinn::WriteError>(),
                Some(quinn::WriteError::ConnectionLost(_))
            )
            || matches!(
                cause.downcast_ref::<quinn::ReadError>(),
                Some(quinn::ReadError::ConnectionLost(_))
            )
            || matches!(
                cause.downcast_ref::<quinn::SendDatagramError>(),
                Some(quinn::SendDatagramError::ConnectionLost(_))
            )
    })
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(NO_ERROR.into(), b"");
    }
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        ensure!(
            !config.server.is_empty() && config.port != 0,
            "invalid HY2 server address"
        );
        let use_simd = config.salamander_simd.unwrap_or(true);
        let obfs = config
            .obfs()
            .map(|o| o.salamander_with_simd(use_simd))
            .transpose()?;
        let tls = tls::client(&config)?;
        let hop = match &config.quic.hop_ports {
            Some(spec) => {
                let interval = config.quic.hop_interval.unwrap_or(hop::DEFAULT_INTERVAL);
                ensure!(
                    interval >= hop::MIN_INTERVAL,
                    "HY2 hop-interval must be at least 5 seconds"
                );
                Some((Ports::parse(spec)?, Duration::from_secs(interval)))
            }
            None => {
                ensure!(
                    config.quic.hop_interval.is_none(),
                    "hop-interval requires hop-ports"
                );
                None
            }
        };
        if config.tls.skip_cert_verify {
            tracing::warn!(
                server = %config.server,
                pinned = config.tls.pin_sha256.is_some(),
                "HY2 disable-cert-verify: the server certificate chain and name are not verified"
            );
        }
        let chrome_suppressed = config.chrome_suppressed();
        if config.quic.idle_timeout_overridden(chrome_suppressed) {
            tracing::warn!(
                server = %config.server,
                "HY2 max-idle-timeout is replaced by Chrome Parrot's 30 seconds"
            );
        }
        if config
            .quic
            .keep_alive_exceeds_chrome_idle(chrome_suppressed)
        {
            tracing::warn!(
                server = %config.server,
                "HY2 keep-alive-period >= 30s will not prevent Chrome Parrot's 30s idle timeout"
            );
        }
        let chrome = config.chrome_enabled();
        Ok(Self {
            config: Arc::new(DialConfig {
                tls,
                sni: config
                    .tls
                    .server_name
                    .unwrap_or_else(|| config.server.clone()),
                server: config.server,
                port: config.port,
                password: auth::credential(&config.password)?,
                udp: config.udp,
                early: config.quic.enable_zero_rtt,
                brutal: config.quic.brutal()?,
                tuning: config.quic.tuning(true, chrome_suppressed)?,
                chrome,
                obfs,
                hop,
                dialer: None,
                resolver: None,
                bind: calibox_transport::net::BindOptions::default(),
            }),
            slot: Arc::new(std::sync::Mutex::new(SlotState {
                next_id: 0,
                slot: SessionSlot::Idle,
            })),
        })
    }

    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Self {
        Arc::get_mut(&mut self.config)
            .expect("HY2 outbound config exclusively owned")
            .resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: calibox_transport::net::BindOptions) -> Self {
        Arc::get_mut(&mut self.config)
            .expect("HY2 outbound config exclusively owned")
            .bind = bind;
        self
    }

    pub fn with_dialer(mut self, dialer: Option<calibox_transport::Dialer>) -> Result<Self> {
        ensure!(
            dialer.is_none() || self.config.hop.is_none(),
            "HY2 port hopping needs a direct UDP socket"
        );
        Arc::get_mut(&mut self.config)
            .expect("HY2 outbound config exclusively owned")
            .dialer = dialer;
        Ok(self)
    }

    fn evict_session(&self, target: &Arc<Session>) {
        // Detach from the slot so new requests dial a fresh session, while
        // letting existing healthy streams and UDP associations finish
        // naturally. `Session::drop` closes `conn` once the last holder drops.
        let mut guard = self.slot.lock().unwrap();
        if matches!(&guard.slot, SessionSlot::Ready(current) if Arc::ptr_eq(current, target)) {
            guard.slot = SessionSlot::Idle;
        }
    }

    /// Immediately evict and close any pooled or in-flight QUIC session when the physical
    /// network changes or wakes from sleep so blocked streams fail fast and reconnect cleanly.
    pub fn invalidate_session(&self) {
        let displaced = {
            let mut guard = self.slot.lock().unwrap();
            std::mem::replace(&mut guard.slot, SessionSlot::Idle)
        };
        match displaced {
            SessionSlot::Idle => {}
            SessionSlot::Connecting { task, .. } => {
                task.abort();
            }
            SessionSlot::Ready(session) => {
                session.conn.close(NO_ERROR.into(), b"network changed");
            }
        }
    }

    fn handle_session_error(&self, session: &Arc<Session>, err: &anyhow::Error) {
        if err.downcast_ref::<wire::RejectedError>().is_some() {
            // A clean server refusal proves the QUIC session is alive.
            session.record_success();
            return;
        }
        let failures = session.record_failure();
        if failures >= ZOMBIE_FAILURE_THRESHOLD || is_connection_error(err) || !session.usable() {
            tracing::debug!(failures, %err, "evicting unresponsive HY2 session");
            self.evict_session(session);
        }
    }

    fn handle_session_timeout(&self, session: &Arc<Session>) {
        let failures = session.record_failure();
        if failures >= ZOMBIE_FAILURE_THRESHOLD || !session.usable() {
            tracing::debug!(failures, "evicting timed-out HY2 session");
            self.evict_session(session);
        }
    }

    async fn session(&self) -> Result<(Arc<Session>, bool)> {
        let mut rx = {
            let mut guard = self.slot.lock().unwrap();
            match &guard.slot {
                SessionSlot::Ready(session) if session.usable() => {
                    return Ok((session.clone(), true));
                }
                SessionSlot::Connecting { rx, task, .. }
                    if !task.is_finished() || rx.borrow().is_some() =>
                {
                    rx.clone()
                }
                _ => {
                    guard.next_id = guard.next_id.wrapping_add(1);
                    let attempt_id = guard.next_id;
                    let (tx, rx) = watch::channel(None);
                    let config = self.config.clone();
                    let slot = self.slot.clone();
                    let task = tokio::spawn(async move {
                        let outcome: DialResult =
                            match timeout(CONNECT_TIMEOUT, config.establish()).await {
                                Ok(Ok(session)) => Ok(session),
                                Ok(Err(err)) => Err(format!("{err:#}").into()),
                                Err(_) => Err("HY2 connect timeout".into()),
                            };
                        {
                            let mut guard = slot.lock().unwrap();
                            if matches!(
                                &guard.slot,
                                SessionSlot::Connecting { id, .. } if *id == attempt_id
                            ) {
                                guard.slot = match &outcome {
                                    Ok(session) => SessionSlot::Ready(session.clone()),
                                    Err(_) => SessionSlot::Idle,
                                };
                            }
                        }
                        let _ = tx.send(Some(outcome));
                    });
                    guard.slot = SessionSlot::Connecting {
                        id: attempt_id,
                        rx: rx.clone(),
                        task,
                    };
                    rx
                }
            }
        };
        let result = rx
            .wait_for(|v| v.is_some())
            .await
            .map_err(|_| anyhow::anyhow!("HY2 session dial cancelled"))?
            .clone()
            .expect("waited for dial result");
        match result {
            Ok(session) => Ok((session, false)),
            Err(error) => anyhow::bail!("{error}"),
        }
    }
}

impl DialConfig {
    async fn dial(&self) -> Result<(Connection, Option<quinn::ZeroRttAccepted>)> {
        // The abstract socket uses a stable peer label. The dialer receives the
        // original domain, so it can resolve it on the far side of the tunnel.
        let peers = if let Some(dialer) = &self.dialer {
            let ip = self
                .server
                .parse()
                .unwrap_or_else(|_| [192, 0, 2, 1].into());
            let remote = SocketAddr::new(ip, self.port);
            let association = dialer.udp(&self.server, self.port).await?;
            vec![(
                remote,
                Some(crate::tunnel::Tunnel::new(remote, association)),
            )]
        } else {
            let addresses = calibox_transport::net::resolve_host(
                &self.server,
                self.port,
                self.resolver.as_deref(),
            )
            .await?;
            self.bind
                .filter_addresses(&addresses)?
                .into_iter()
                .map(|remote| (remote, None))
                .collect()
        };
        let mut attempts = JoinSet::new();
        for (i, (remote, tunnel)) in peers.into_iter().enumerate() {
            let early = self.early;
            let chrome = self.chrome;
            let tls = self.tls.clone();
            let sni = self.sni.clone();
            let obfs = self.obfs.clone();
            let hop = self.hop.clone();
            let bind_opts = self.bind.clone();
            attempts.spawn(async move {
                if i > 0 {
                    sleep(Duration::from_millis(250 * i as u64)).await;
                }
                let is_v4 = remote.is_ipv4();
                let runtime = Arc::new(quinn::TokioRuntime);
                let mut socket: Arc<dyn AsyncUdpSocket> = match tunnel {
                    Some(tunnel) => Arc::new(tunnel),
                    None => {
                        let raw = calibox_transport::net::udp_socket_with_bind(is_v4, &bind_opts)?;
                        calibox_transport::net::tune_udp_socket(&raw, 7 * 1024 * 1024);
                        runtime.wrap_udp_socket(raw)?
                    }
                };
                if let Some((ports, interval)) = hop {
                    let factory_runtime = runtime.clone();
                    let hop_bind = bind_opts.clone();
                    let make_socket =
                        Arc::new(move || -> std::io::Result<Arc<dyn AsyncUdpSocket>> {
                            let raw =
                                calibox_transport::net::udp_socket_with_bind(is_v4, &hop_bind)?;
                            calibox_transport::net::tune_udp_socket(&raw, 7 * 1024 * 1024);
                            factory_runtime.wrap_udp_socket(raw)
                        });
                    socket = Arc::new(hop::Client::new(
                        socket,
                        remote,
                        ports,
                        interval,
                        make_socket,
                    ));
                }
                if let Some(obfs) = obfs {
                    socket = Arc::new(obfs::Socket {
                        inner: socket,
                        obfs,
                    });
                }

                let mut endpoint_config = quinn::EndpointConfig::default();
                if chrome {
                    endpoint_config.cid_generator(|| Box::new(crate::chrome::EmptyConnectionId));
                }
                let endpoint =
                    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)?;
                let connecting = endpoint.connect_with(tls, remote, &sni)?;
                let connecting = if early {
                    match connecting.into_0rtt() {
                        Ok((conn, accepted)) => {
                            return Ok::<_, anyhow::Error>((conn, Some(accepted)));
                        }
                        Err(connecting) => connecting,
                    }
                } else {
                    connecting
                };
                Ok((connecting.await?, None))
            });
        }
        let mut error = anyhow::anyhow!("no address for HY2 server");
        while let Some(result) = attempts.join_next().await {
            match result? {
                Ok(conn) => return Ok(conn),
                Err(err) => error = err,
            }
        }
        Err(error.context("HY2 TLS/QUIC connection failed"))
    }

    fn live(&self, conn: &Connection, sender: auth::Sender, udp: bool, resumed: bool) -> Live {
        Live {
            udp: (self.udp && udp && conn.max_datagram_size().is_some())
                .then(|| udp::Client::new(conn.clone())),
            resumed,
            _http: std::sync::Mutex::new((sender, None)),
        }
    }

    async fn establish(&self) -> Result<Arc<Session>> {
        let (conn, early) = self.dial().await?;
        let state = if let Some(accepted) = early {
            // The request is queued before any stream of user data, in the
            // order the server reads them.
            let pending = auth::begin(&conn, self.password.clone(), self.brutal).await?;
            let (tx, state) = watch::channel(State::Early);
            tokio::spawn(confirm(
                conn.clone(),
                accepted,
                pending,
                tx,
                (self.password.clone(), self.brutal, self.tuning, self.udp),
            ));
            state
        } else {
            self.tuning.apply(&conn);
            let auth = auth::client(&conn, self.password.clone(), self.brutal).await;
            let (sender, udp) = auth.inspect_err(|_| conn.close(PROTOCOL_ERROR.into(), b""))?;
            let live = self.live(&conn, sender, udp, false);
            watch::channel(State::Ready(Arc::new(live))).1
        };
        Ok(Arc::new(Session {
            conn,
            state,
            consecutive_failures: AtomicU32::new(0),
        }))
    }
}

/// Finishes an authentication that was sent in 0-RTT, repeating it after the
/// handshake if the server refused the early data.
async fn confirm(
    conn: Connection,
    accepted: quinn::ZeroRttAccepted,
    pending: auth::Pending,
    state: watch::Sender<State>,
    (password, brutal, tuning, want_udp): (
        HeaderValue,
        Option<crate::brutal::Policy>,
        Tuning,
        bool,
    ),
) {
    let result = timeout(TIMEOUT, async {
        let resumed = accepted.await;
        tuning.apply(&conn);
        if resumed {
            let (sender, udp) = pending.finish(&conn).await?;
            return Ok((sender, None, udp, true));
        }
        state.send_replace(State::Rejected);
        let (sender, udp) = auth::client(&conn, password, brutal).await?;
        Ok::<_, anyhow::Error>((sender, Some(pending), udp, false))
    })
    .await
    .map_err(|_| anyhow::anyhow!("HY2 authentication timeout"))
    .flatten();
    state.send_replace(match result {
        Ok((sender, stale, udp, resumed)) => State::Ready(Arc::new(Live {
            udp: (want_udp && udp && conn.max_datagram_size().is_some())
                .then(|| udp::Client::new(conn.clone())),
            resumed,
            _http: std::sync::Mutex::new((sender, stale)),
        })),
        Err(error) => {
            tracing::debug!(%error, "HY2 0-RTT authentication failed");
            conn.close(PROTOCOL_ERROR.into(), b"");
            State::Failed(error.to_string().into())
        }
    });
}

// The stream can outlive the outbound that created it.
struct Reader {
    recv: quinn::RecvStream,
    _session: Arc<Session>,
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let address = wire::target(&flow)?;
        for attempt in 0..2 {
            let mut active: Option<(Arc<Session>, bool)> = None;
            // Leave headroom above the server's dial TIMEOUT so a rejection frame arrives cleanly.
            let result = timeout(TIMEOUT + Duration::from_secs(2), async {
                let (mut session, reused) = self.session().await?;
                active = Some((session.clone(), reused));
                if matches!(*session.state.borrow(), State::Early) {
                    match early::open(&session, &address).await? {
                        early::Opened::Stream(stream) => {
                            session.record_success();
                            return Ok(Box::new(stream) as Stream);
                        }
                        early::Opened::Rejected => {}
                        early::Opened::Displaced => {
                            self.evict_session(&session);
                            let (fresh, _) = self.session().await?;
                            session = fresh;
                            active = Some((session.clone(), false));
                        }
                    }
                }
                session.ready().await?;
                let (send, recv) = session.conn.open_bi().await?;
                let mut io = join(
                    Reader {
                        recv,
                        _session: session.clone(),
                    },
                    send,
                );
                wire::request(&mut io, &address).await?;
                session.record_success();
                Ok(Box::new(io) as Stream)
            })
            .await;
            match result {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => {
                    let mut should_retry = false;
                    if let Some((session, reused)) = &active {
                        self.handle_session_error(session, &err);
                        should_retry = attempt == 0 && *reused && is_connection_error(&err);
                    }
                    if should_retry {
                        tracing::debug!(%err, "retrying HY2 TCP connect on fresh session");
                        continue;
                    }
                    return Err(err);
                }
                Err(_) => {
                    if let Some((session, _)) = &active {
                        self.handle_session_timeout(session);
                    }
                    anyhow::bail!("HY2 TCP connect timeout")
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        ensure!(self.config.udp, "HY2 UDP disabled");
        let address = wire::target(&flow)?;
        let source = (flow.inbound, flow.user, flow.source);
        let mut active: Option<Arc<Session>> = None;
        let result = timeout(TIMEOUT, async {
            let (session, _) = self.session().await?;
            active = Some(session.clone());
            let live = session.ready().await?;
            let Some(udp) = live.udp.as_ref() else {
                session.record_success();
                return Ok::<_, anyhow::Error>(None);
            };
            let assoc = udp.associate(session.clone(), address, source)?;
            session.record_success();
            Ok(Some(assoc))
        })
        .await;
        match result {
            Ok(Ok(Some(assoc))) => Ok(Some(assoc)),
            Ok(Ok(None)) => anyhow::bail!("HY2 server does not support UDP"),
            Ok(Err(err)) => {
                if let Some(session) = &active {
                    self.handle_session_error(session, &err);
                }
                Err(err)
            }
            Err(_) => {
                if let Some(session) = &active {
                    self.handle_session_timeout(session);
                }
                anyhow::bail!("HY2 UDP association timeout")
            }
        }
    }

    fn on_network_changed(&self) {
        self.invalidate_session();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_error_classifier_matches_quinn_and_ignores_refusals() {
        let conn_err: anyhow::Error = quinn::ConnectionError::TimedOut.into();
        assert!(is_connection_error(&conn_err));

        let write_lost: anyhow::Error =
            quinn::WriteError::ConnectionLost(quinn::ConnectionError::Reset).into();
        assert!(is_connection_error(&write_lost));

        let read_lost: anyhow::Error =
            quinn::ReadError::ConnectionLost(quinn::ConnectionError::TimedOut).into();
        assert!(is_connection_error(&read_lost));

        let refusal: anyhow::Error = wire::RejectedError(1).into();
        assert!(!is_connection_error(&refusal));
        assert!(refusal.downcast_ref::<wire::RejectedError>().is_some());
    }
}
