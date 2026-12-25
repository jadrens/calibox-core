use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{Notify, mpsc, watch};

use crate::carrier::{PacketCarrier, bind_carrier_for_client};
use crate::cc::RateCap;
use crate::config::{CarrierKind, ClientConfig};
use crate::error::{AdtpError, Result};
use crate::mux::AdtpStream;
use crate::optimizer::PathProfileCache;

use super::connection::AdtpConnection;
use super::driver::{ConnDriver, ConnInitParams};
use super::handshake::Handshake;
use super::liveness::{Doubt, watch_over};
use super::types::{
    ConnectionStats, DATAGRAM_RX_QUEUE, InboundPkt, RecvErrorAction, classify_recv_error,
};

/// Factory opening a fresh client-side `PacketCarrier` targeting `server_addr`
/// (used by multi-socket `sockets > 1` and port-hopping `hop-interval-sec > 0`).
pub type CarrierFactory = Arc<
    dyn Fn(SocketAddr) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PacketCarrier>>> + Send>>
        + Send
        + Sync,
>;

/// Spawn an RX reader loop feeding `inbound_tx`, exiting cleanly when either `inbound_tx`
/// closes or `stop_rx` flips to `true`.
pub(super) fn spawn_client_rx_loop(
    carrier: Arc<dyn PacketCarrier>,
    local_id: u16,
    cid: u32,
    inbound_tx: mpsc::UnboundedSender<InboundPkt>,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 65_535];
        let mut recv_errors = 0u32;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = inbound_tx.closed() => break,
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = carrier.recv_packet_bytes(&mut rbuf) => {
                    match res {
                        Ok((pkt, rsrc)) => {
                            recv_errors = 0;
                            if inbound_tx.send(InboundPkt { local_id, src: rsrc, pkt }).is_err() {
                                break;
                            }
                            while let Some((pkt2, rsrc2)) = carrier.try_recv_packet_bytes() {
                                if inbound_tx.send(InboundPkt { local_id, src: rsrc2, pkt: pkt2 }).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            recv_errors += 1;
                            match classify_recv_error(&e, recv_errors) {
                                RecvErrorAction::Retry(backoff) => {
                                    if recv_errors.is_power_of_two() {
                                        tracing::warn!(
                                            cid,
                                            local_id,
                                            error = %e,
                                            consecutive = recv_errors,
                                            "adtp client carrier recv failed; continuing"
                                        );
                                    }
                                    if !backoff.is_zero() {
                                        tokio::time::sleep(backoff).await;
                                    }
                                }
                                RecvErrorAction::Fatal => {
                                    tracing::error!(
                                        cid,
                                        local_id,
                                        error = %e,
                                        "adtp client carrier recv failed; closing path"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

#[derive(Clone)]
pub(super) struct Pooled {
    conn: AdtpConnection,
    /// Streams open on it.
    streams: Arc<AtomicUsize>,
    doubt: Doubt,
}

impl Pooled {
    fn load(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    fn is_trusted(&self) -> bool {
        self.doubt.borrow().is_none()
    }
}

#[derive(Default)]
struct PoolState {
    conns: Vec<Pooled>,
    /// Handshakes currently in flight; they count against `max_pool_connections`.
    connecting: usize,
    /// Bumped every time a pooled handshake fails, so callers that were waiting on it share
    /// the failure instead of each running their own full handshake timeout in turn.
    failed_connects: u64,
    last_connect_error: Option<String>,
}

/// Releases a pool slot reserved for an in-flight handshake (also when the caller is
/// cancelled) and wakes callers waiting for the pool to change.
struct ConnectingGuard<'a> {
    pool: &'a PoolInner,
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.pool.state.lock().unwrap();
        st.connecting = st.connecting.saturating_sub(1);
        drop(st);
        self.pool.changed();
    }
}

enum PoolPick {
    Use(Pooled),
    Connect,
    Wait(u64),
}

pub struct AdtpClientPool {
    inner: Arc<PoolInner>,
}

pub(super) struct PoolInner {
    pub(super) config: ClientConfig,
    custom_carrier: Option<Arc<dyn PacketCarrier>>,
    carrier_factory: Option<CarrierFactory>,
    /// Never held across an `.await`: a handshake to an unreachable server must not block
    /// other callers behind the lock.
    state: std::sync::Mutex<PoolState>,
    pool_changed: Notify,
    next_rr: AtomicUsize,
    path_cache: Arc<PathProfileCache>,
    rate_cap: Option<Arc<RateCap>>,
}

impl AdtpClientPool {
    pub fn new(config: ClientConfig) -> Result<Self> {
        let carrier_kind = config.carrier;
        let opts = config.carrier_options();
        let bind_ip = config.bind_addr.map(|a| SocketAddr::new(a.ip(), 0));
        let factory: CarrierFactory = Arc::new(move |server_addr: SocketAddr| {
            let opts = opts.clone();
            let bind_addr = bind_ip.unwrap_or_else(|| {
                if server_addr.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                }
            });
            Box::pin(async move {
                bind_carrier_for_client(carrier_kind, bind_addr, server_addr, &opts).await
            })
        });
        Self::build(config, None, Some(factory))
    }

    pub fn with_carrier(config: ClientConfig, carrier: Arc<dyn PacketCarrier>) -> Result<Self> {
        Self::build(config, Some(carrier), None)
    }

    /// Build a pool using a custom carrier factory (enables multi-socket & port-hopping tests
    /// across simulated UDP or Fake-TCP handshake-gated carriers).
    pub fn with_carrier_factory(config: ClientConfig, factory: CarrierFactory) -> Result<Self> {
        Self::build(config, None, Some(factory))
    }

    fn build(
        config: ClientConfig,
        custom_carrier: Option<Arc<dyn PacketCarrier>>,
        carrier_factory: Option<CarrierFactory>,
    ) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        Ok(Self {
            inner: Arc::new(PoolInner {
                rate_cap: RateCap::new(config.max_rate_bps),
                config,
                custom_carrier,
                carrier_factory,
                state: std::sync::Mutex::new(PoolState::default()),
                pool_changed: Notify::new(),
                next_rr: AtomicUsize::new(0),
                path_cache,
            }),
        })
    }

    pub fn path_cache(&self) -> Arc<PathProfileCache> {
        Arc::clone(&self.inner.path_cache)
    }

    /// Open a connection that does not belong to the pool.
    pub async fn connect(&self) -> Result<AdtpConnection> {
        Ok(self.inner.connect().await?.conn)
    }

    /// Return a live pooled connection (reusing an existing connection when available)
    /// without opening a stream. Intended for multiplexed native datagram sessions.
    pub async fn get_connection(&self) -> Result<AdtpConnection> {
        Ok(self.inner.acquire(false).await?.conn)
    }

    pub async fn open_stream(&self) -> Result<AdtpStream> {
        // A connection can die right before its stream opens; bound the retries.
        for _ in 0..8 {
            let pooled = self.inner.acquire(true).await?;
            match pooled.conn.open_stream().await {
                Ok(mut stream) => {
                    stream.attach_live_counter(pooled.streams);
                    return Ok(stream);
                }
                Err(e) if !pooled.conn.is_closed() => return Err(e),
                Err(_) => {}
            }
        }
        Err(no_usable_connection())
    }

    /// The network of this device changed, or it woke up. Find out at once which connections
    /// still work.
    pub fn on_network_changed(&self) {
        for pooled in &self.inner.state.lock().unwrap().conns {
            pooled.conn.probe();
        }
    }
}

fn no_usable_connection() -> AdtpError {
    AdtpError::Closed {
        code: 0,
        reason: "no usable pooled connection".into(),
    }
}

impl PoolInner {
    /// Whether every connection needs the same carrier or TUN device, so that only one can
    /// exist at a time.
    pub(super) fn has_fixed_carrier(&self) -> bool {
        self.custom_carrier.is_some()
            || (self.config.carrier == CarrierKind::FtcpTun
                && (self.config.tun_name.is_some() || self.config.tun_ip.is_some()))
    }

    pub(super) async fn open_carrier(&self, server: SocketAddr) -> Result<Arc<dyn PacketCarrier>> {
        match (&self.custom_carrier, &self.carrier_factory) {
            (Some(carrier), _) => Ok(Arc::clone(carrier)),
            (None, Some(factory)) => factory(server).await,
            (None, None) => unreachable!("a pool has a carrier or a factory"),
        }
    }

    pub(super) fn changed(&self) {
        self.pool_changed.notify_waiters();
    }

    /// A pooled connection whose server is not known to be silent.
    pub(super) fn trusted(&self) -> Option<AdtpConnection> {
        let st = self.state.lock().unwrap();
        st.conns
            .iter()
            .find(|p| p.is_trusted() && !p.conn.is_closed())
            .map(|p| p.conn.clone())
    }

    /// A connection to use now, new if necessary. A `stream` prefers a connection of its own
    /// while the pool may grow, so that parallel transfers get independent congestion windows.
    async fn acquire(self: &Arc<Self>, stream: bool) -> Result<Pooled> {
        let fixed = self.has_fixed_carrier();
        let max_pool = if fixed {
            1
        } else {
            self.config.max_pool_connections.max(1)
        };
        for _ in 0..8 {
            let notified = self.pool_changed.notified();
            tokio::pin!(notified);
            let pick = {
                let mut st = self.state.lock().unwrap();
                st.conns.retain(|p| !p.conn.is_closed());
                let good: Vec<Pooled> = st
                    .conns
                    .iter()
                    .filter(|p| fixed || p.is_trusted())
                    .cloned()
                    .collect();
                let may_dial = st.connecting + good.len() < max_pool;
                if let Some(idle) = good.iter().find(|p| stream && p.load() == 0) {
                    PoolPick::Use(idle.clone())
                } else if may_dial && (stream || good.is_empty()) {
                    st.connecting += 1;
                    PoolPick::Connect
                } else if !good.is_empty() {
                    // Least-loaded connection, tie-broken round-robin.
                    let start = self.next_rr.fetch_add(1, Ordering::Relaxed);
                    let best = (0..good.len())
                        .map(|step| &good[(start + step) % good.len()])
                        .min_by_key(|p| p.load());
                    PoolPick::Use(best.unwrap().clone())
                } else {
                    // Every slot is taken by a handshake another caller is running.
                    notified.as_mut().enable();
                    PoolPick::Wait(st.failed_connects)
                }
            };

            match pick {
                PoolPick::Use(pooled) => return Ok(pooled),
                PoolPick::Connect => {
                    let guard = ConnectingGuard { pool: self };
                    let dialed = tokio::select! {
                        biased;
                        () = self.regained_trust() => None,
                        dialed = self.dial() => Some(dialed),
                    };
                    match dialed {
                        None => {}
                        Some(Ok(pooled)) => return Ok(pooled),
                        Some(Err(e)) => {
                            let mut st = self.state.lock().unwrap();
                            st.failed_connects += 1;
                            st.last_connect_error = Some(e.to_string());
                            // The outage may end before a silent connection is given up.
                            let silent = st.conns.iter().find(|p| !p.conn.is_closed()).cloned();
                            drop(st);
                            drop(guard);
                            return silent.ok_or(e);
                        }
                    }
                }
                PoolPick::Wait(seen_failures) => {
                    notified.await;
                    let st = self.state.lock().unwrap();
                    if st.failed_connects != seen_failures && st.conns.is_empty() {
                        let reason = st.last_connect_error.clone().unwrap_or_default();
                        return Err(AdtpError::Io(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            format!("adtp pooled connect failed: {reason}"),
                        )));
                    }
                }
            }
        }
        Err(no_usable_connection())
    }

    /// Resolves when a pooled connection that was in doubt hears from the server again.
    async fn regained_trust(&self) {
        let doubted: Vec<Doubt> = {
            let st = self.state.lock().unwrap();
            let silent = st.conns.iter().filter(|p| !p.is_trusted());
            silent.map(|p| p.doubt.clone()).collect()
        };
        loop {
            let changed = self.pool_changed.notified();
            // A closed connection leaves its last doubt behind.
            if doubted.iter().any(|d| d.borrow().is_none()) {
                return;
            }
            changed.await;
        }
    }

    /// Open a connection and add it to the pool.
    pub(super) async fn dial(self: &Arc<Self>) -> Result<Pooled> {
        let pooled = self.connect().await?;
        self.add(pooled.clone());
        Ok(pooled)
    }

    fn add(self: &Arc<Self>, pooled: Pooled) {
        let watch = watch_over(
            Arc::downgrade(self),
            pooled.conn.clone(),
            pooled.doubt.clone(),
        );
        tokio::spawn(watch);
        self.state.lock().unwrap().conns.push(pooled);
        self.changed();
    }

    async fn connect(&self) -> Result<Pooled> {
        Ok(self.start(self.handshake(None).await?))
    }

    fn start(&self, done: Handshake) -> Pooled {
        let Handshake {
            cid,
            server_hello: sh,
            peer_addr,
            carrier,
            tx_keys,
            rx_keys,
            hop_ports,
        } = done;
        let config = &self.config;
        let mode = sh.selected_mode;
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);
        let (doubt_tx, doubt) = watch::channel(None);

        let stats = Arc::new(RwLock::new(ConnectionStats {
            cid,
            mode,
            dial: sh.selected_dial,
            negotiated_version: sh.selected_version,
            cipher_suite: sh.selected_cipher,
            fec_allocated: mode.is_fec(),
            zero_rtt_accepted: sh.zero_rtt_accepted,
            peer_addr,
            current_mtu: config.mtu.initial,
            ..ConnectionStats::default()
        }));

        // Spawn client RX reader loop
        let (stop_tx, stop_rx) = watch::channel(false);
        spawn_client_rx_loop(Arc::clone(&carrier), 0, cid, inbound_tx.clone(), stop_rx);

        let driver = ConnDriver::new(ConnInitParams {
            cid,
            is_client: true,
            mode,
            dial: sh.selected_dial,
            peer_addr,
            carrier,
            tx_keys,
            rx_keys,
            fec_cfg: config.fec,
            startup: config.startup,
            startup_overrides: config.startup_overrides,
            cc_cfg: config.congestion,
            mtu_cfg: config.mtu,
            perf: config.perf,
            peer_caps: sh.capabilities,
            keepalive: config.keepalive_interval(),
            idle_timeout: config.idle_timeout(),
            initial_frames_in: sh.initial_frames,
            stats: Arc::clone(&stats),
            accept_stream_tx,
            datagram_tx,
            local_max_streams: config.max_streams,
            on_close: None,
            path_cache: Some(Arc::clone(&self.path_cache)),
            rate_cap: self.rate_cap.clone(),
            inbound_tx_mp: Some(inbound_tx),
            carrier_factory: self.carrier_factory.clone(),
            initial_stop_tx: Some(stop_tx),
            target_sockets: config.sockets,
            hop_interval: (config.hop_interval_sec > 0)
                .then(|| Duration::from_secs(u64::from(config.hop_interval_sec))),
            hop_ports,
            local_max_paths: 8,
            doubt: Some(doubt_tx),
        });
        tokio::spawn(driver.run(inbound_rx, cmd_rx));

        Pooled {
            conn: AdtpConnection {
                cid,
                mode,
                cmd_tx,
                accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
                datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
                dgram_mux: Arc::new(std::sync::OnceLock::new()),
                stats,
            },
            streams: Arc::default(),
            doubt,
        }
    }
}
