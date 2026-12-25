use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::clock::Instant;

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::{Notify, mpsc, watch};

use crate::carrier::{PacketCarrier, bind_carrier_for_client};
use crate::cc::RateCap;
use crate::config::{ClientConfig, HopPorts};
use crate::crypto::{
    BASE_HDR_LEN, DirectionKeys, EarlyKeys, SessionKeys, compute_transcript_hash,
    derive_handshake_mac_keys, derive_psk_id, generate_x25519_keypair,
};
use crate::error::{AdtpError, Result};
use crate::mux::AdtpStream;
use crate::optimizer::PathProfileCache;
use crate::wire::{
    ClientHello, Frame, PacketHeader, PacketType, open_retry_packet, open_server_hello,
    open_version_negotiation, seal_client_hello,
};

use super::connection::AdtpConnection;
use super::driver::{ConnDriver, ConnInitParams};
use super::types::{
    ConnectionStats, DATAGRAM_RX_QUEUE, InboundPkt, RecvErrorAction, classify_recv_error,
    client_capabilities, now_ms,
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

type PooledConn = (AdtpConnection, Arc<std::sync::atomic::AtomicUsize>);

#[derive(Default)]
struct PoolState {
    conns: Vec<PooledConn>,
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
    pool: &'a AdtpClientPool,
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.pool.pool.lock().unwrap();
        st.connecting = st.connecting.saturating_sub(1);
        drop(st);
        self.pool.pool_changed.notify_waiters();
    }
}

enum PoolPick {
    Use(PooledConn),
    Connect,
    Wait(u64),
}

pub struct AdtpClientPool {
    config: ClientConfig,
    custom_carrier: Option<Arc<dyn PacketCarrier>>,
    carrier_factory: Option<CarrierFactory>,
    /// Never held across an `.await`: a handshake to an unreachable server must not block
    /// other callers behind the lock.
    pool: std::sync::Mutex<PoolState>,
    pool_changed: Notify,
    next_rr: std::sync::atomic::AtomicUsize,
    path_cache: Arc<PathProfileCache>,
    rate_cap: Option<Arc<RateCap>>,
}

impl AdtpClientPool {
    pub fn new(config: ClientConfig) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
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
        Ok(Self {
            rate_cap: RateCap::new(config.max_rate_bps),
            config,
            custom_carrier: None,
            carrier_factory: Some(factory),
            pool: std::sync::Mutex::new(PoolState::default()),
            pool_changed: Notify::new(),
            next_rr: std::sync::atomic::AtomicUsize::new(0),
            path_cache,
        })
    }

    pub fn with_carrier(config: ClientConfig, carrier: Arc<dyn PacketCarrier>) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        Ok(Self {
            rate_cap: RateCap::new(config.max_rate_bps),
            config,
            custom_carrier: Some(carrier),
            carrier_factory: None,
            pool: std::sync::Mutex::new(PoolState::default()),
            pool_changed: Notify::new(),
            next_rr: std::sync::atomic::AtomicUsize::new(0),
            path_cache,
        })
    }

    /// Build a pool using a custom carrier factory (enables multi-socket & port-hopping tests
    /// across simulated UDP or Fake-TCP handshake-gated carriers).
    pub fn with_carrier_factory(config: ClientConfig, factory: CarrierFactory) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        Ok(Self {
            rate_cap: RateCap::new(config.max_rate_bps),
            config,
            custom_carrier: None,
            carrier_factory: Some(factory),
            pool: std::sync::Mutex::new(PoolState::default()),
            pool_changed: Notify::new(),
            next_rr: std::sync::atomic::AtomicUsize::new(0),
            path_cache,
        })
    }

    pub fn path_cache(&self) -> Arc<PathProfileCache> {
        Arc::clone(&self.path_cache)
    }

    pub async fn connect(&self) -> Result<AdtpConnection> {
        self.connect_with_early_frames(Vec::new()).await
    }

    /// Return a live pooled connection (reusing an existing connection when available)
    /// without opening a stream. Intended for multiplexed native datagram sessions.
    pub async fn get_connection(&self) -> Result<AdtpConnection> {
        let fixed_carrier_resource = self.custom_carrier.is_some()
            || self.config.bind_addr.is_some_and(|a| a.port() != 0)
            || (self.config.carrier == crate::config::CarrierKind::FtcpTun
                && (self.config.tun_name.is_some() || self.config.tun_ip.is_some()));
        let max_pool = if fixed_carrier_resource {
            1
        } else {
            self.config.max_pool_connections.max(1)
        };

        for _ in 0..8 {
            let notified = self.pool_changed.notified();
            tokio::pin!(notified);
            let pick = {
                let mut st = self.pool.lock().unwrap();
                st.conns.retain(|(c, _)| !c.is_closed());
                if !st.conns.is_empty() {
                    let n = st.conns.len();
                    let start = self
                        .next_rr
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        % n;
                    let mut best_idx = start;
                    let mut best_load = usize::MAX;
                    for step in 0..n {
                        let idx = (start + step) % n;
                        let load = st.conns[idx].1.load(std::sync::atomic::Ordering::Relaxed);
                        if load < best_load {
                            best_load = load;
                            best_idx = idx;
                        }
                    }
                    PoolPick::Use(st.conns[best_idx].clone())
                } else if st.connecting < max_pool {
                    st.connecting += 1;
                    PoolPick::Connect
                } else {
                    notified.as_mut().enable();
                    PoolPick::Wait(st.failed_connects)
                }
            };

            match pick {
                PoolPick::Use((conn, _)) => {
                    if !conn.is_closed() {
                        return Ok(conn);
                    }
                }
                PoolPick::Connect => {
                    let guard = ConnectingGuard { pool: self };
                    let conn = match self.connect().await {
                        Ok(conn) => conn,
                        Err(e) => {
                            let mut st = self.pool.lock().unwrap();
                            st.failed_connects += 1;
                            st.last_connect_error = Some(e.to_string());
                            drop(st);
                            drop(guard);
                            return Err(e);
                        }
                    };
                    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    self.pool
                        .lock()
                        .unwrap()
                        .conns
                        .push((conn.clone(), counter));
                    drop(guard);
                    return Ok(conn);
                }
                PoolPick::Wait(seen_failures) => {
                    notified.await;
                    let st = self.pool.lock().unwrap();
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
        Err(AdtpError::Closed {
            code: 0,
            reason: "no usable pooled connection".into(),
        })
    }

    pub async fn open_stream(&self) -> Result<AdtpStream> {
        let fixed_carrier_resource = self.custom_carrier.is_some()
            || self.config.bind_addr.is_some_and(|a| a.port() != 0)
            || (self.config.carrier == crate::config::CarrierKind::FtcpTun
                && (self.config.tun_name.is_some() || self.config.tun_ip.is_some()));
        let max_pool = if fixed_carrier_resource {
            1
        } else {
            self.config.max_pool_connections.max(1)
        };

        // A dead connection can be picked a few times in a row; bound the retries.
        for _ in 0..8 {
            let notified = self.pool_changed.notified();
            tokio::pin!(notified);
            let pick = {
                let mut st = self.pool.lock().unwrap();
                st.conns.retain(|(c, _)| !c.is_closed());
                // 1) Reuse an idle live connection immediately (preserves 1-RTT warm TTFB
                //    for sequential streams).
                if let Some(idle) = st
                    .conns
                    .iter()
                    .find(|(_, cnt)| cnt.load(std::sync::atomic::Ordering::Relaxed) == 0)
                {
                    PoolPick::Use(idle.clone())
                } else if st.conns.len() + st.connecting < max_pool {
                    // 2) All pooled connections are busy and the pool has capacity: expand
                    //    so concurrent traffic scales across independent congestion windows.
                    st.connecting += 1;
                    PoolPick::Connect
                } else if !st.conns.is_empty() {
                    // 3) Pool is at capacity: least-loaded connection (tie-broken round-robin).
                    let n = st.conns.len();
                    let start = self
                        .next_rr
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        % n;
                    let mut best_idx = start;
                    let mut best_load = usize::MAX;
                    for step in 0..n {
                        let idx = (start + step) % n;
                        let load = st.conns[idx].1.load(std::sync::atomic::Ordering::Relaxed);
                        if load < best_load {
                            best_load = load;
                            best_idx = idx;
                        }
                    }
                    PoolPick::Use(st.conns[best_idx].clone())
                } else {
                    // 4) Every slot is taken by a handshake another caller is running.
                    notified.as_mut().enable();
                    PoolPick::Wait(st.failed_connects)
                }
            };

            match pick {
                PoolPick::Use((conn, counter)) => match conn.open_stream().await {
                    Ok(mut stream) => {
                        stream.attach_live_counter(counter);
                        return Ok(stream);
                    }
                    Err(e) => {
                        if !conn.is_closed() {
                            return Err(e);
                        }
                        // The connection died right before open_stream: drop it and retry.
                        let mut st = self.pool.lock().unwrap();
                        st.conns.retain(|(c, _)| c.cid() != conn.cid());
                    }
                },
                PoolPick::Connect => {
                    let guard = ConnectingGuard { pool: self };
                    let conn = match self.connect().await {
                        Ok(conn) => conn,
                        Err(e) => {
                            let mut st = self.pool.lock().unwrap();
                            st.failed_connects += 1;
                            st.last_connect_error = Some(e.to_string());
                            drop(st);
                            drop(guard);
                            return Err(e);
                        }
                    };
                    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    self.pool
                        .lock()
                        .unwrap()
                        .conns
                        .push((conn.clone(), Arc::clone(&counter)));
                    drop(guard);
                    let mut stream = conn.open_stream().await?;
                    stream.attach_live_counter(counter);
                    return Ok(stream);
                }
                PoolPick::Wait(seen_failures) => {
                    notified.await;
                    let st = self.pool.lock().unwrap();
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
        Err(AdtpError::Closed {
            code: 0,
            reason: "no usable pooled connection".into(),
        })
    }

    async fn connect_with_early_frames(&self, early_frames: Vec<Frame>) -> Result<AdtpConnection> {
        let hop_ports = self
            .config
            .hop_ports
            .as_deref()
            .map(HopPorts::parse)
            .transpose()?;
        let target_addr = if let Some(ref hp) = hop_ports {
            SocketAddr::new(
                self.config.server_addr.ip(),
                hp.pick_different(self.config.server_addr.port()),
            )
        } else {
            self.config.server_addr
        };
        let carrier: Arc<dyn PacketCarrier> = if let Some(ref c) = self.custom_carrier {
            Arc::clone(c)
        } else if let Some(ref factory) = self.carrier_factory {
            factory(target_addr).await?
        } else {
            let bind_addr = self.config.bind_addr.unwrap_or_else(|| {
                if target_addr.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                }
            });
            let opts = self.config.carrier_options();
            bind_carrier_for_client(self.config.carrier, bind_addr, target_addr, &opts).await?
        };

        let mut proposed_ver = self.config.protocol_version;
        let mut retry_token = Vec::new();
        let mut ts_offset_ms: i64 = 0;

        let psk_id = self.config.psk.map(|p| derive_psk_id(&p)).unwrap_or(0);

        let deadline = Instant::now() + self.config.handshake_timeout();
        let mut buf = vec![0u8; 65_535];

        struct PendingAttempt {
            cid: u32,
            c_sk: x25519_dalek::StaticSecret,
            early_keys: Option<EarlyKeys>,
            mac_keys: Option<([u8; 32], [u8; 32])>,
            ch_pkt: Vec<u8>,
        }

        let retry_delays_ms: [u64; 7] = [200, 350, 600, 900, 1200, 1600, 2000];
        let mut attempts: Vec<PendingAttempt> = Vec::with_capacity(retry_delays_ms.len());
        for &retry_ms in &retry_delays_ms {
            if Instant::now() >= deadline {
                break;
            }
            let raw_cid = loop {
                let v = rand::thread_rng().next_u32();
                if v > 1 {
                    break v;
                }
            };
            let cid = self.config.mode.apply_to_cid(raw_cid);
            let mut client_nonce = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut client_nonce);
            let (c_sk, c_pk) = generate_x25519_keypair();
            let ts_ms = (now_ms() as i64 + ts_offset_ms).max(0) as u64;

            let ch = ClientHello {
                psk_id,
                client_nonce,
                timestamp_ms: ts_ms,
                client_ephemeral_pk: c_pk,
                client_version: proposed_ver,
                supported_versions: self.config.supported_versions.clone(),
                mode: self.config.mode,
                capabilities: client_capabilities(&self.config),
                retry_token: retry_token.clone(),
                early_frames: early_frames.clone(),
            };

            let early_keys = self
                .config
                .psk
                .filter(|_| !self.config.cipher.is_none())
                .map(|p| EarlyKeys::derive(&p, &client_nonce, proposed_ver));
            let mac_keys = self
                .config
                .psk
                .filter(|_| self.config.cipher.is_none())
                .map(|p| derive_handshake_mac_keys(&p, &client_nonce, proposed_ver));

            let ch_pkt = seal_client_hello(
                cid,
                &ch,
                early_keys.as_ref().map(|e| &e.c2s_early),
                mac_keys.as_ref().map(|(c2s, _)| c2s),
            )?;
            carrier.send_inner(target_addr, &ch_pkt).await?;
            attempts.push(PendingAttempt {
                cid,
                c_sk,
                early_keys,
                mac_keys,
                ch_pkt,
            });

            let attempt_deadline =
                (Instant::now() + Duration::from_millis(retry_ms)).min(deadline);
            while Instant::now() < attempt_deadline {
                let rem = attempt_deadline.saturating_duration_since(Instant::now());
                let recv_res = tokio::time::timeout(rem, carrier.recv_inner(&mut buf)).await;
                let Ok(Ok((n, src))) = recv_res else {
                    break;
                };
                let pkt = &buf[..n];
                let Ok(hdr) = PacketHeader::decode(pkt) else {
                    continue;
                };

                let cid_matches = attempts
                    .iter()
                    .any(|a| a.cid == hdr.cid || (a.cid & !1) == (hdr.cid & !1));

                match hdr.pkt_type {
                    PacketType::VersionNeg if cid_matches => {
                        if let Ok((_, vn)) = open_version_negotiation(pkt) {
                            if let Some(&v) = self
                                .config
                                .supported_versions
                                .iter()
                                .find(|v| vn.supported_versions.contains(v))
                            {
                                proposed_ver = v;
                                break;
                            } else {
                                return Err(AdtpError::VersionNegotiation(vn.supported_versions));
                            }
                        }
                    }
                    PacketType::Retry if cid_matches => {
                        if let Ok((_, retry)) = open_retry_packet(pkt) {
                            retry_token = retry.retry_token;
                            ts_offset_ms = retry.server_timestamp_ms as i64 - now_ms() as i64;
                            break;
                        }
                    }
                    PacketType::Init if hdr.is_server_hello() => {
                        let Some(att) = attempts
                            .iter()
                            .rev()
                            .find(|a| a.cid == hdr.cid || (a.cid & !1) == (hdr.cid & !1))
                        else {
                            continue;
                        };
                        let Ok((sh_hdr, sh)) = open_server_hello(
                            pkt,
                            att.early_keys.as_ref().map(|e| &e.s2c_hs),
                            att.mac_keys.as_ref().map(|(_, s2c)| s2c),
                        ) else {
                            continue;
                        };
                        let final_cid = sh_hdr.cid;
                        let final_mode = sh_hdr.mode();

                        let (tx_keys, rx_keys) = if sh.selected_cipher.is_none() {
                            (DirectionKeys::none(), DirectionKeys::none())
                        } else {
                            let psk = self.config.psk.ok_or_else(|| {
                                AdtpError::Crypto("missing PSK for encrypted session".into())
                            })?;
                            let transcript = compute_transcript_hash(
                                &att.ch_pkt[..BASE_HDR_LEN],
                                &att.ch_pkt[BASE_HDR_LEN..],
                                &pkt[..BASE_HDR_LEN],
                                &pkt[BASE_HDR_LEN..],
                            );
                            let sess = SessionKeys::derive(
                                &psk,
                                &att.c_sk,
                                &sh.server_ephemeral_pk,
                                &transcript,
                                sh.selected_cipher,
                            );
                            (sess.c2s_app, sess.s2c_app)
                        };

                        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
                        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
                        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
                        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);

                        let stats = Arc::new(RwLock::new(ConnectionStats {
                            cid: final_cid,
                            mode: final_mode,
                            dial: sh.selected_dial,
                            negotiated_version: sh.selected_version,
                            cipher_suite: sh.selected_cipher,
                            fec_allocated: final_mode.is_fec(),
                            zero_rtt_accepted: sh.zero_rtt_accepted,
                            peer_addr: src,
                            current_mtu: self.config.mtu.initial,
                            ..ConnectionStats::default()
                        }));

                        // Spawn client RX reader loop
                        let (stop_tx, stop_rx) = watch::channel(false);
                        spawn_client_rx_loop(
                            Arc::clone(&carrier),
                            0,
                            final_cid,
                            inbound_tx.clone(),
                            stop_rx,
                        );

                        let driver = ConnDriver::new(ConnInitParams {
                            cid: final_cid,
                            is_client: true,
                            mode: final_mode,
                            dial: sh.selected_dial,
                            peer_addr: src,
                            carrier: Arc::clone(&carrier),
                            tx_keys,
                            rx_keys,
                            fec_cfg: self.config.fec,
                            startup: self.config.startup,
                            startup_overrides: self.config.startup_overrides,
                            cc_cfg: self.config.congestion,
                            mtu_cfg: self.config.mtu,
                            perf: self.config.perf,
                            peer_caps: sh.capabilities,
                            keepalive: self.config.keepalive_interval(),
                            idle_timeout: self.config.idle_timeout(),
                            initial_frames_in: sh.initial_frames,
                            stats: Arc::clone(&stats),
                            accept_stream_tx,
                            datagram_tx,
                            local_max_streams: self.config.max_streams,
                            on_close: None,
                            path_cache: Some(Arc::clone(&self.path_cache)),
                            rate_cap: self.rate_cap.clone(),
                            inbound_tx_mp: Some(inbound_tx),
                            carrier_factory: self.carrier_factory.clone(),
                            initial_stop_tx: Some(stop_tx),
                            target_sockets: self.config.sockets,
                            hop_interval: (self.config.hop_interval_sec > 0)
                                .then(|| Duration::from_secs(u64::from(self.config.hop_interval_sec))),
                            hop_ports: hop_ports.clone(),
                            local_max_paths: 8,
                        });
                        tokio::spawn(driver.run(inbound_rx, cmd_rx));

                        return Ok(AdtpConnection {
                            cid: final_cid,
                            mode: final_mode,
                            cmd_tx,
                            accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
                            datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
                            dgram_mux: Arc::new(std::sync::OnceLock::new()),
                            stats,
                        });
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }

        Err(AdtpError::HandshakeTimeout)
    }
}
