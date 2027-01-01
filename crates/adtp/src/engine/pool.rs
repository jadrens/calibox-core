use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::{Notify, mpsc, watch};

use crate::carrier::{PacketCarrier, bind_carrier_for_client};
use crate::cc::RateCap;
use crate::config::{ClientConfig, Fingerprint};
use crate::error::{AdtpError, Result};
use crate::mux::{AdtpStream, Lease, StreamMuxer};
use crate::path_cache::PathProfileCache;

use super::connection::AdtpConnection;
use super::datagram::DatagramQueue;
use super::driver::{ConnDriver, ConnInitParams};
use super::handshake::Handshake;
use super::liveness::{Doubt, watch_over};
use super::opening::Opening;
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

/// How the handshake ended, if it did.
type Outcome = Option<std::result::Result<(), Arc<AdtpError>>>;

#[derive(Clone)]
pub(super) struct Pooled {
    pub(super) conn: AdtpConnection,
    outcome: watch::Receiver<Outcome>,
    /// Streams open on it.
    streams: Arc<AtomicUsize>,
    doubt: Doubt,
    /// Whether it stays if a silent connection comes back before it is open.
    needed: Arc<AtomicBool>,
}

impl Pooled {
    fn load(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    fn is_open(&self) -> bool {
        matches!(*self.outcome.borrow(), Some(Ok(())))
    }

    fn is_trusted(&self) -> bool {
        self.doubt.borrow().is_none()
    }

    /// Wait for the handshake. All who wait for the same one share its result.
    pub(super) async fn opened(&self) -> Result<()> {
        let mut outcome = self.outcome.clone();
        let ended = outcome.wait_for(Option::is_some).await;
        match ended.as_deref() {
            Ok(Some(Ok(()))) => Ok(()),
            Ok(Some(Err(e))) => Err(e.share()),
            _ => Err(no_usable_connection()),
        }
    }
}

#[derive(Default)]
struct PoolState {
    /// Including those whose handshake is not complete.
    conns: Vec<Pooled>,
    /// The last handshake failed. The next flow waits for the result of its own, so that it can
    /// tell its caller at once.
    failed: bool,
}

pub(super) struct Picked {
    pub(super) pooled: Pooled,
    lease: Lease,
    /// Whether a flow can start before the handshake is complete.
    early: bool,
    /// The connections that were silent at that time.
    silent: Vec<Pooled>,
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
        // Better now than when the first connection fails.
        if config.fingerprint == Fingerprint::Cronet {
            crate::carrier::quic::check_cronet()?;
        }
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
        let pooled = self.inner.open();
        pooled.opened().await?;
        Ok(pooled.conn)
    }

    /// Return a live pooled connection (reusing an existing connection when available)
    /// without opening a stream. Intended for multiplexed native datagram sessions.
    ///
    /// With `send_earlydata` its handshake may still be going on. Datagrams go out at once.
    pub async fn get_connection(&self) -> Result<AdtpConnection> {
        let picked = self.inner.pick(false);
        if picked.early {
            return Ok(picked.pooled.conn);
        }
        Ok(self.inner.usable(&picked).await?.conn)
    }

    /// Open a stream, on a new connection if necessary. With `send_earlydata` it returns before
    /// the handshake of that connection is complete, and a later failure ends the stream.
    pub async fn open_stream(&self) -> Result<AdtpStream> {
        // A connection can die right before its stream opens; bound the retries.
        for _ in 0..8 {
            let mut picked = self.inner.pick(true);
            if !picked.early {
                picked.pooled = self.inner.usable(&picked).await?;
                picked.lease = Lease::new(&picked.pooled.streams);
            }
            match picked.pooled.conn.open_stream().await {
                Ok(mut stream) => {
                    stream.hold(picked.lease);
                    return Ok(stream);
                }
                Err(e) if !picked.pooled.conn.is_closed() => return Err(e),
                Err(_) => {}
            }
        }
        Err(no_usable_connection())
    }

    /// The network of this device changed, or it woke up. Find out at once which connections
    /// still work.
    pub fn on_network_changed(&self) {
        crate::carrier::ftcp::forget_losses();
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
            || self.config.tun_name.is_some()
            || self.config.tun_ip.is_some()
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

    /// An open connection whose server is not known to be silent.
    pub(super) fn trusted(&self) -> Option<AdtpConnection> {
        let st = self.state.lock().unwrap();
        st.conns
            .iter()
            .find(|p| p.is_open() && p.is_trusted() && !p.conn.is_closed())
            .map(|p| p.conn.clone())
    }

    /// Choose a connection, new if necessary. A `stream` prefers a connection of its own while
    /// the pool may grow, so that parallel transfers get independent congestion windows.
    pub(super) fn pick(self: &Arc<Self>, stream: bool) -> Picked {
        let fixed = self.has_fixed_carrier();
        let max_pool = if fixed {
            1
        } else {
            self.config.max_pool_connections.max(1)
        };
        let mut st = self.state.lock().unwrap();
        st.conns.retain(|p| !p.conn.is_closed());
        let silent: Vec<Pooled> = {
            let silent = st.conns.iter().filter(|p| !fixed && !p.is_trusted());
            silent.cloned().collect()
        };
        // If the server cannot be reached, a flow must not depend on a handshake alone while
        // there is a connection that can survive the outage.
        let early = self.config.zero_rtt() && !st.failed && !st.conns.iter().any(Pooled::is_open);
        let good: Vec<&Pooled> = st
            .conns
            .iter()
            .filter(|p| fixed || p.is_trusted())
            .collect();
        let idle = |p: &&&Pooled| p.load() == 0 && (early || p.is_open());
        let pooled = if let Some(idle) = good.iter().find(idle).filter(|_| stream) {
            (*idle).clone()
        } else if good.is_empty() || (stream && good.len() < max_pool) {
            let new = self.open();
            let watch = watch_over(Arc::downgrade(self), new.conn.clone(), new.doubt.clone());
            tokio::spawn(watch);
            st.conns.push(new.clone());
            new
        } else {
            // Least-loaded connection, tie-broken round-robin. Better one that is open.
            let start = self.next_rr.fetch_add(1, Ordering::Relaxed);
            let best = (0..good.len())
                .map(|step| good[(start + step) % good.len()])
                .min_by_key(|p| (!p.is_open(), p.load()));
            best.unwrap().clone()
        };
        if early || silent.is_empty() {
            pooled.needed.store(true, Ordering::Relaxed);
        }
        Picked {
            lease: Lease::new(&pooled.streams),
            early: early || pooled.is_open(),
            silent,
            pooled,
        }
    }

    /// A silent connection hears from the server again. Give up what was to replace it.
    pub(super) fn regained(&self) {
        let mut st = self.state.lock().unwrap();
        st.conns.retain(|p| {
            let keep = p.is_open() || p.needed.load(Ordering::Relaxed);
            if !keep {
                p.conn.abandon("the previous connection works again");
            }
            keep
        });
        drop(st);
        self.changed();
    }

    /// Wait until the connection is open, or another one hears from the server again.
    async fn usable(&self, picked: &Picked) -> Result<Pooled> {
        let back = async {
            loop {
                let changed = self.pool_changed.notified();
                // A closed connection leaves its last doubt behind.
                if let Some(back) = picked.silent.iter().find(|p| p.is_trusted()) {
                    return back.clone();
                }
                changed.await;
            }
        };
        tokio::select! {
            biased;
            back = back => Ok(back),
            opened = picked.pooled.opened() => match opened {
                Ok(()) => Ok(picked.pooled.clone()),
                Err(e) => {
                    let st = self.state.lock().unwrap();
                    let open = st.conns.iter().filter(|p| p.is_open() && !p.conn.is_closed());
                    // The outage may end before a silent connection is given up.
                    open.min_by_key(|p| !p.is_trusted()).cloned().ok_or(e)
                }
            },
        }
    }

    /// Start a new connection. Its handle can be used at once.
    fn open(self: &Arc<Self>) -> Pooled {
        let config = &self.config;
        let cid = config
            .mode
            .apply_to_cid(rand::thread_rng().next_u32().max(2));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);
        let (doubt_tx, doubt) = watch::channel(None);
        let (outcome_tx, outcome) = watch::channel(None);
        let stats = Arc::new(RwLock::new(ConnectionStats {
            cid,
            mode: config.mode,
            dial: config.dial,
            fec_allocated: config.mode.is_fec(),
            peer_addr: config.server_addr,
            current_mtu: config.mtu.initial,
            ..ConnectionStats::default()
        }));
        let tx_notify = Arc::new(Notify::new());
        let datagram_queue = Arc::new(DatagramQueue::new(
            config.perf.conn_window,
            Arc::clone(&tx_notify),
        ));
        // The windows of the server are not known yet. The smallest ones are enough.
        let mut mux = StreamMuxer::new(
            true,
            config.perf.conn_window as u64,
            0,
            config.perf.stream_window as u64,
            0,
            Arc::clone(&tx_notify),
            accept_stream_tx.clone(),
        );
        mux.set_stream_limits(config.max_streams, config.max_streams);
        if config.sockets > 1 {
            mux.grow_windows_slowly();
        }
        let mut opening = Opening::new(
            cid,
            config.zero_rtt(),
            cmd_rx,
            mux,
            tx_notify,
            Arc::clone(&datagram_queue),
        );

        let pool = Arc::clone(self);
        let client = ClientEnds {
            stats: Arc::clone(&stats),
            accept_stream_tx,
            datagram_tx,
            datagram_queue: Arc::clone(&datagram_queue),
            doubt: doubt_tx,
        };
        tokio::spawn(async move {
            let done = pool.handshake(cid, Some(&mut opening)).await;
            match &done {
                Ok(_) => pool.state.lock().unwrap().failed = false,
                // Nobody needs it any more. That says nothing about the server.
                Err(AdtpError::Closed { .. }) => {}
                Err(_) => pool.state.lock().unwrap().failed = true,
            }
            match done {
                Ok(done) => {
                    let running = pool.start(cid, done, opening, client);
                    let _ = outcome_tx.send(Some(Ok(())));
                    pool.changed();
                    drop(pool);
                    running.await;
                }
                Err(e) => {
                    tracing::debug!(cid, error = %e, "adtp handshake failed");
                    opening.fail(match e {
                        AdtpError::HandshakeTimeout => "the server does not answer",
                        _ => "the connection could not be opened",
                    });
                    let _ = outcome_tx.send(Some(Err(Arc::new(e))));
                    pool.changed();
                }
            }
        });

        Pooled {
            conn: AdtpConnection {
                cid,
                mode: config.mode,
                cmd_tx,
                datagram_tx: datagram_queue,
                accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
                datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
                dgram_mux: Arc::new(std::sync::OnceLock::new()),
                stats,
            },
            outcome,
            streams: Arc::default(),
            doubt,
            needed: Arc::default(),
        }
    }

    /// Continue an opened connection with its driver.
    fn start(
        &self,
        cid: u32,
        done: Handshake,
        opening: Opening,
        client: ClientEnds,
    ) -> impl Future<Output = ()> + Send + use<> {
        let config = &self.config;
        let sh = done.server_hello;
        let mode = sh.selected_mode;
        let (opened, cmd_rx, later) = opening.finish(done.early_accepted);
        {
            let mut stats = client.stats.write().unwrap();
            stats.dial = sh.selected_dial;
            stats.negotiated_version = sh.selected_version;
            stats.cipher_suite = sh.selected_cipher;
            stats.zero_rtt_accepted = !opened.sent.is_empty();
            stats.peer_addr = done.peer_addr;
        }
        let mut driver = ConnDriver::new(ConnInitParams {
            cid,
            is_client: true,
            mode,
            dial: sh.selected_dial,
            peer_addr: done.peer_addr,
            carrier: done.carrier,
            tx_keys: done.tx_keys,
            rx_keys: done.rx_keys,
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
            stats: client.stats,
            accept_stream_tx: client.accept_stream_tx,
            datagram_tx: client.datagram_tx,
            datagram_queue: client.datagram_queue,
            local_max_streams: config.max_streams,
            on_close: None,
            path_cache: Some(Arc::clone(&self.path_cache)),
            rate_cap: self.rate_cap.clone(),
            inbound_tx_mp: Some(done.inbound_tx),
            carrier_factory: self.carrier_factory.clone(),
            initial_stop_tx: Some(done.stop_tx),
            target_sockets: config.sockets,
            hop_interval: (config.hop_interval_sec > 0)
                .then(|| Duration::from_secs(u64::from(config.hop_interval_sec))),
            hop_ports: done.hop_ports,
            local_max_paths: 8,
            doubt: Some(client.doubt),
            opened: Some(opened),
            early_rx: None,
            initial_rtt_us: Some(done.rtt_us),
        });
        for cmd in later {
            driver.handle_command(cmd);
        }
        driver.run(done.inbound_rx, cmd_rx)
    }
}

/// The ends of the channels to a client's handle.
struct ClientEnds {
    stats: Arc<RwLock<ConnectionStats>>,
    accept_stream_tx: mpsc::UnboundedSender<AdtpStream>,
    datagram_tx: mpsc::Sender<Bytes>,
    datagram_queue: Arc<DatagramQueue>,
    doubt: watch::Sender<Option<Duration>>,
}
