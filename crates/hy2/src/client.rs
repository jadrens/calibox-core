use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream};
use http::HeaderValue;
use quinn::{AsyncUdpSocket, Connection, Endpoint, Runtime};
use tokio::{
    io::{AsyncRead, ReadBuf, join},
    sync::{Mutex, watch},
    task::JoinSet,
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

pub struct Outbound {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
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
    session: Mutex<Option<Arc<Session>>>,
}

pub(crate) struct Session {
    pub(crate) conn: Connection,
    pub(crate) state: watch::Receiver<State>,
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

    fn usable(&self) -> bool {
        self.conn.close_reason().is_none() && !matches!(*self.state.borrow(), State::Failed(_))
    }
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
        ensure!(config.version.unwrap_or(2) == 2, "expected HY2 version 2");
        let tls = tls::client(&config)?;
        let hop = match &config.ports {
            Some(spec) => {
                let interval = config.hop_interval.unwrap_or(hop::DEFAULT_INTERVAL);
                ensure!(
                    interval >= hop::MIN_INTERVAL,
                    "HY2 hop-interval must be at least 5 seconds"
                );
                Some((Ports::parse(spec)?, Duration::from_secs(interval)))
            }
            None => {
                ensure!(config.hop_interval.is_none(), "hop-interval requires ports");
                None
            }
        };
        if config.skip_cert_verify {
            tracing::warn!(
                server = %config.server,
                pinned = config.pin_sha256.is_some(),
                "HY2 skip-cert-verify: the server certificate chain and name are not verified"
            );
        }
        if config.quic.idle_timeout_overridden(config.enable_zero_rtt) {
            tracing::warn!(
                server = %config.server,
                "HY2 max-idle-timeout is replaced by Chrome Parrot's 30 seconds"
            );
        }
        if config
            .quic
            .keep_alive_exceeds_chrome_idle(config.enable_zero_rtt)
        {
            tracing::warn!(
                server = %config.server,
                "HY2 keep-alive-period >= 30s will not prevent Chrome Parrot's 30s idle timeout"
            );
        }
        Ok(Self {
            tls,
            sni: config.sni.unwrap_or_else(|| config.server.clone()),
            server: config.server,
            port: config.port,
            password: auth::credential(&config.password)?,
            udp: config.udp,
            early: config.enable_zero_rtt,
            brutal: config.quic.brutal()?,
            tuning: config.quic.tuning(true, config.enable_zero_rtt)?,
            chrome: config.quic.chrome(config.enable_zero_rtt),
            obfs: config
                .obfs
                .as_ref()
                .map(obfs::Obfs::salamander)
                .transpose()?,
            hop,
            session: Mutex::new(None),
            dialer: None,
            resolver: None,
        })
    }

    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_dialer(mut self, dialer: Option<calibox_transport::Dialer>) -> Result<Self> {
        ensure!(
            dialer.is_none() || self.hop.is_none(),
            "HY2 port hopping needs a direct UDP socket"
        );
        self.dialer = dialer;
        Ok(self)
    }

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
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?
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
            attempts.spawn(async move {
                if i > 0 {
                    sleep(Duration::from_millis(250 * i as u64)).await;
                }
                let bind = if remote.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 16], 0))
                };
                let runtime = Arc::new(quinn::TokioRuntime);
                let mut socket: Arc<dyn AsyncUdpSocket> = match tunnel {
                    Some(tunnel) => Arc::new(tunnel),
                    None => runtime.wrap_udp_socket(calibox_transport::net::udp_socket(bind)?)?,
                };
                if let Some((ports, interval)) = hop {
                    let factory_runtime = runtime.clone();
                    let make_socket =
                        Arc::new(move || -> std::io::Result<Arc<dyn AsyncUdpSocket>> {
                            let raw = calibox_transport::net::udp_socket(bind)?;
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

    async fn session(&self) -> Result<Arc<Session>> {
        let mut cached = self.session.lock().await;
        if let Some(session) = cached.as_ref().filter(|s| s.usable()) {
            return Ok(session.clone());
        }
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
        let session = Arc::new(Session { conn, state });
        *cached = Some(session.clone());
        Ok(session)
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
        timeout(TIMEOUT, async {
            let mut session = self.session().await?;
            if matches!(*session.state.borrow(), State::Early) {
                match early::open(&session, &address).await? {
                    early::Opened::Stream(stream) => return Ok(Box::new(stream) as Stream),
                    early::Opened::Rejected => {}
                    early::Opened::Displaced => session = self.session().await?,
                }
            }
            session.ready().await?;
            let (send, recv) = session.conn.open_bi().await?;
            let mut io = join(
                Reader {
                    recv,
                    _session: session,
                },
                send,
            );
            wire::request(&mut io, &address).await?;
            Ok(Box::new(io) as Stream)
        })
        .await
        .context("HY2 TCP connect timeout")?
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        ensure!(self.udp, "HY2 UDP disabled");
        let address = wire::target(&flow)?;
        let source = (flow.inbound, flow.user, flow.source);
        timeout(TIMEOUT, async {
            let session = self.session().await?;
            let live = session.ready().await?;
            let udp = live
                .udp
                .as_ref()
                .context("HY2 server does not support UDP")?;
            udp.associate(session, address, source).map(Some)
        })
        .await
        .context("HY2 UDP association timeout")?
    }
}
