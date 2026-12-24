// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! UDP outbound client for `calibox-tsubasa` implementing `calibox_transport::Handler`.
//!
//! Supports plain, AES-CTR obfuscation (with prefix modes and loss-based autotune),
//! QUIC mimicry (`look: quic`), two-step in-session ML-KEM-768 upgrade, drop-window
//! sizing & calibration (`PROBEREQ`/`PROBE`), server failover & multi-port selection,
//! multi-path transmission, seamless session rotation (`hop` / `force_hop`),
//! Careful Resume path memory, carry-relay chaining (`via` / `via_password`),
//! and periodic scorecard logging.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_transport::net::{BindOptions, HostResolver};
use calibox_transport::{Flow, Handler, Stream, udp};
use parking_lot::{Mutex as SyncMutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::crypto::{
    CAP_CARRY, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, Psk, Session, client_hello, is_handshake_init,
};
use crate::link::{
    DEFAULT_MAX_UDP_PAYLOAD, Link, LinkEvent, STREAM_HDR, WireShaper, format_host_port,
    make_rate_reserve, parse_host_port,
};
use crate::mimic::{MimicDialer, Shape};
use crate::obfs::{Mode as ObfsMode, Obfuscator};
use crate::pathmemory::PathMemory;
use crate::ports::{BatchSocket, PortSelector};
use crate::pq::{PathJoin, PqInitiator};
use crate::sizing::{self, Calibrator, Window, WindowSpec};
use crate::stream::{Config as StreamConfig, StreamConn, TsubasaStream};
use crate::{LookMode, Proxy};

const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const HANDSHAKE_TRIES: usize = 4;
const HANDSHAKE_TRY_TIMEOUT: Duration = Duration::from_secs(1);
const PQ_UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
const PQ_TICK_INTERVAL: Duration = Duration::from_millis(80);
const CALIB_MAX_TOTAL: Duration = Duration::from_millis(1500);
const CALIB_ROUND_TIMEOUT: Duration = Duration::from_millis(200);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const REPORT_TICK: Duration = Duration::from_millis(20);
const PATH_MEMORY_SAVE_INTERVAL: Duration = Duration::from_secs(5);
const HOP_DRAIN_GRACE: Duration = Duration::from_secs(2);
const UDP_PREFIX: &str = "udp:";

struct CarryBridge {
    local_addr: SocketAddr,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
}

impl Drop for CarryBridge {
    fn drop(&mut self) {
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
    }
}

struct ActiveHop {
    link: Arc<Link>,
    sockets: Vec<Arc<UdpSocket>>,
    token: u32,
    remote: SocketAddr,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
}

impl Drop for ActiveHop {
    fn drop(&mut self) {
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
    }
}

struct ClientState {
    active: Arc<RwLock<Arc<ActiveHop>>>,
    stream_conn: Arc<StreamConn>,
    port_selector: Arc<PortSelector>,
    path_memory: Arc<PathMemory>,
    target_ip: IpAddr,
    candidates: Vec<(String, u16)>,
    carry_bridge: SyncMutex<Option<CarryBridge>>,
    bg_tasks: SyncMutex<Vec<JoinHandle<()>>>,
    token: u32,
}

impl Drop for ClientState {
    fn drop(&mut self) {
        for task in self.bg_tasks.lock().drain(..) {
            task.abort();
        }
        self.stream_conn.close();
        drop(self.carry_bridge.lock().take());
    }
}

/// Multiplexed UDP `calibox-tsubasa` outbound client.
pub struct Outbound {
    proxy: Proxy,
    psk: Arc<Psk>,
    obfs: Option<Arc<Obfuscator>>,
    via_psk: Option<Arc<Psk>>,
    max_rate_bps: Option<f64>,
    resolver: Option<Arc<HostResolver>>,
    bind: BindOptions,
    path_memory: Arc<PathMemory>,
    state: AsyncMutex<Option<Arc<ClientState>>>,
    hop_lock: AsyncMutex<()>,
}

impl Outbound {
    /// Validates `proxy`, pre-derives Argon2id PSKs once, and constructs the outbound client.
    pub fn new(proxy: Proxy) -> Result<Self> {
        proxy.check()?;
        let max_rate_bps = proxy.max_rate_bps()?;
        let psk = Arc::new(Psk::derive(&proxy.password)?);
        let obfs = (proxy.obfs && proxy.look != LookMode::Quic)
            .then(|| Arc::new(Obfuscator::with_mode(&psk, proxy.obfs_prefix.to_mode())));
        let via_psk = match &proxy.via_password {
            Some(pw) => Some(Arc::new(Psk::derive(pw)?)),
            None => None,
        };
        Ok(Self {
            proxy,
            psk,
            obfs,
            via_psk,
            max_rate_bps,
            resolver: None,
            bind: BindOptions::default(),
            path_memory: Arc::new(PathMemory::new()),
            state: AsyncMutex::new(None),
            hop_lock: AsyncMutex::new(()),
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

    /// Reports whether the active session has completed post-quantum key upgrade.
    pub fn is_pq_upgraded(&self) -> bool {
        self.state
            .try_lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .map(|st| st.active.read().link.session().is_upgraded())
            })
            .unwrap_or(false)
    }

    /// Forces an immediate seamless session rotation, preserving all open streams.
    pub async fn force_hop(&self) -> Result<()> {
        let state = self.ensure_connected().await?;
        self.perform_hop(&state).await
    }

    fn client_caps(&self) -> u64 {
        let mut caps = CAP_STREAM;
        if self.proxy.enable_udp {
            caps |= CAP_DATAGRAM;
        }
        if self.proxy.pq || self.proxy.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        caps
    }

    fn base_mtu(&self) -> usize {
        self.proxy
            .mtu
            .unwrap_or(DEFAULT_MAX_UDP_PAYLOAD)
            .min(sizing::MAX_UDP_PAYLOAD)
    }

    fn initial_window_and_calib(&self) -> Result<(Window, bool)> {
        let spec = match self.proxy.window.as_deref() {
            Some(raw) => sizing::parse_window(raw)?,
            None => WindowSpec::None,
        };
        let win = match spec {
            WindowSpec::Fixed(w) => w,
            WindowSpec::Auto | WindowSpec::None => Window::default(),
        };
        let should_calibrate = self.proxy.calibrate || matches!(spec, WindowSpec::Auto);
        Ok((win, should_calibrate))
    }

    fn build_candidates(&self) -> Result<Vec<(String, u16)>> {
        let mut list = Vec::with_capacity(1 + self.proxy.servers.len());
        list.push((self.proxy.server.clone(), self.proxy.port));
        for raw in &self.proxy.servers {
            let hp = parse_host_port(raw)?;
            if !list.contains(&hp) {
                list.push(hp);
            }
        }
        Ok(list)
    }

    fn effective_keepalive(&self) -> Duration {
        match self.proxy.keepalive {
            Some(0) => Duration::ZERO,
            Some(secs) => Duration::from_secs(secs),
            None => KEEPALIVE_INTERVAL,
        }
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
        let raw_candidates = self.build_candidates()?;
        let (initial_win, should_calibrate) = self.initial_window_and_calib()?;
        let mtu = self.base_mtu();
        let initial_ports: Vec<u16> = raw_candidates.iter().map(|(_, p)| *p).collect();
        let port_selector = Arc::new(PortSelector::new(initial_ports));

        let (carry_bridge, candidates) = if let (Some(via), Some(via_psk)) =
            (self.proxy.via.as_deref(), self.via_psk.as_ref())
        {
            let bridge = self.establish_carry(via, via_psk).await?;
            let addr = bridge.local_addr;
            (Some(bridge), vec![(addr.ip().to_string(), addr.port())])
        } else {
            (None, raw_candidates)
        };

        let token = loop {
            let t = OsRng.next_u32();
            if t != 0 {
                break t;
            }
        };

        let initial_sizing = sizing::Params {
            overhead: 0,
            data_hdr: STREAM_HDR,
            frag_hdr: STREAM_HDR,
            max_wire: mtu,
            win: initial_win,
            policy: self.proxy.policy,
        };

        let use_carry = carry_bridge.is_some();
        let initial_hop = self
            .dial_hop(
                &candidates,
                &port_selector,
                token,
                use_carry,
                initial_sizing,
                should_calibrate,
            )
            .await?;

        let target_ip = initial_hop.remote.ip();
        let overhead = initial_hop.link.stream_overhead();
        let active = Arc::new(RwLock::new(Arc::clone(&initial_hop)));

        let send_active = Arc::clone(&active);
        let send_fn = Arc::new(move |pkt: &[u8], filler: bool| -> Result<()> {
            let hop = Arc::clone(&send_active.read());
            let path = hop.link.active_path();
            let wire = hop
                .link
                .seal_stream_on(path, hop.token, pkt, filler, Instant::now())?;
            let sock = &hop.sockets[(path as usize) % hop.sockets.len()];
            let _ = sock.try_send(&wire);
            Ok(())
        });

        let path_active = Arc::clone(&active);
        let rep_active = Arc::clone(&active);
        let mp_active = Arc::clone(&active);
        let reserve = self
            .max_rate_bps
            .map(|bps| make_rate_reserve(bps, overhead));

        let idle_timeout = self
            .proxy
            .idle_timeout
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_IDLE_TIMEOUT);
        let keepalive = self.effective_keepalive();
        let resume = self
            .path_memory
            .recall(0, target_ip, Instant::now())
            .map(|(r, _)| r);

        let stream_conn = StreamConn::new(StreamConfig {
            client: true,
            send: send_fn,
            overhead,
            path: Arc::new(move || path_active.read().link.steady()),
            reporting: Some(Arc::new(move |again| {
                rep_active.read().link.report_now(again);
            })),
            max_packet: Arc::new(move || mp_active.read().link.max_stream_payload()),
            stream_window: self.proxy.stream_window.unwrap_or(0),
            conn_window: self.proxy.conn_window.unwrap_or(0),
            send_buffer: self.proxy.send_buffer.unwrap_or(0),
            max_ack_delay: Duration::ZERO,
            max_streams: self.proxy.max_streams.unwrap_or(0),
            reserve,
            tail_repair: self.proxy.tail_repair,
            idle_timeout,
            keepalive,
            resume,
        });

        self.attach_hop_tasks(&initial_hop, &stream_conn, &port_selector, keepalive);

        let state = Arc::new(ClientState {
            active,
            stream_conn: Arc::clone(&stream_conn),
            port_selector,
            path_memory: Arc::clone(&self.path_memory),
            target_ip,
            candidates,
            carry_bridge: SyncMutex::new(carry_bridge),
            bg_tasks: SyncMutex::new(Vec::new()),
            token,
        });

        let mut bg = Vec::new();

        // Periodically save measurements for Careful Resume.
        {
            let mem = Arc::clone(&state.path_memory);
            let conn = Arc::clone(&state.stream_conn);
            let ip = state.target_ip;
            bg.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(PATH_MEMORY_SAVE_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        () = conn.wait_closed() => break,
                        _ = tick.tick() => {
                            let stats = conn.stats();
                            mem.remember(0, ip, &stats, Instant::now());
                        }
                    }
                }
            }));
        }

        // Optional obfs prefix autotune (Plain vs TLS based on observed loss delta).
        if let (Some(obfs), Some(secs)) = (&self.obfs, self.proxy.autotune)
            && secs > 0
        {
            let obfs = Arc::clone(obfs);
            let active = Arc::clone(&state.active);
            let conn = Arc::clone(&state.stream_conn);
            let interval = Duration::from_secs(secs);
            bg.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut first_sample: Option<(ObfsMode, f64)> = None;
                let init_est = active.read().link.steady();
                init_est.mark(0);
                tick.tick().await;
                loop {
                    tokio::select! {
                        () = conn.wait_closed() => break,
                        _ = tick.tick() => {
                            let est = active.read().link.steady();
                            let (sent, lost) = est.loss_since(0);
                            let loss = if sent > 0.0 { lost / sent } else { 0.0 };
                            let cur_mode = obfs.mode();
                            match first_sample.take() {
                                None => {
                                    first_sample = Some((cur_mode, loss));
                                    let alt = if cur_mode == ObfsMode::Plain {
                                        ObfsMode::Tls
                                    } else {
                                        ObfsMode::Plain
                                    };
                                    obfs.set_mode(alt);
                                }
                                Some((prev_mode, prev_loss)) => {
                                    if sent > 0.0 && prev_loss + 0.005 < loss {
                                        obfs.set_mode(prev_mode);
                                    }
                                }
                            }
                            est.mark(0);
                        }
                    }
                }
            }));
        }

        // Optional periodic scorecard logging.
        if let Some(secs) = self.proxy.report_interval
            && secs > 0
        {
            let conn = Arc::clone(&state.stream_conn);
            let active = Arc::clone(&state.active);
            let interval = Duration::from_secs(secs);
            bg.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        () = conn.wait_closed() => break,
                        _ = tick.tick() => {
                            let st = conn.stats();
                            let sizing = active.read().link.sizing();
                            tracing::info!(
                                srtt_ms = st.srtt.as_millis() as u64,
                                bw_bps = st.bw as u64,
                                window = st.window,
                                loss = st.loss,
                                pkt_loss = st.packet_loss,
                                repaired = st.repaired,
                                open_streams = st.open_streams,
                                mode = st.mode,
                                resume = st.resume,
                                mtu = sizing.max_wire,
                                drop_lo = sizing.win.lo,
                                drop_hi = sizing.win.hi,
                                "tsubasa client scorecard"
                            );
                        }
                    }
                }
            }));
        }

        // Optional automatic session rotation (hop ± hop/3 jitter).
        if let Some(hop_secs) = self.proxy.hop
            && hop_secs > 0
        {
            let weak_state = Arc::downgrade(&state);
            let proxy = self.proxy.clone();
            let psk = Arc::clone(&self.psk);
            let obfs = self.obfs.clone();
            let resolver = self.resolver.clone();
            let bind = self.bind.clone();
            bg.push(tokio::spawn(async move {
                loop {
                    let base = Duration::from_secs(hop_secs).max(Duration::from_secs(1));
                    let jitter_span = (base.as_millis() as u64 / 3).max(1);
                    let offset = (OsRng.next_u64() % (2 * jitter_span + 1)) as i64
                        - jitter_span as i64;
                    let delay_ms = (base.as_millis() as i64 + offset).max(1000) as u64;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;

                    let Some(st) = weak_state.upgrade() else {
                        break;
                    };
                    if st.stream_conn.is_closed() {
                        break;
                    }
                    let use_carry = st.carry_bridge.lock().is_some();
                    let old_sizing = st.active.read().link.sizing();
                    let temp = Outbound {
                        proxy: proxy.clone(),
                        psk: Arc::clone(&psk),
                        obfs: obfs.clone(),
                        via_psk: None,
                        max_rate_bps: None,
                        resolver: resolver.clone(),
                        bind: bind.clone(),
                        path_memory: Arc::clone(&st.path_memory),
                        state: AsyncMutex::new(None),
                        hop_lock: AsyncMutex::new(()),
                    };
                    let keepalive = temp.effective_keepalive();
                    if let Ok(new_hop) = temp
                        .dial_hop(
                            &st.candidates,
                            &st.port_selector,
                            st.token,
                            use_carry,
                            old_sizing,
                            false,
                        )
                        .await
                    {
                        temp.attach_hop_tasks(&new_hop, &st.stream_conn, &st.port_selector, keepalive);
                        let old_hop = {
                            let mut w = st.active.write();
                            std::mem::replace(&mut *w, new_hop)
                        };
                        st.stream_conn.ping();
                        tokio::spawn(async move {
                            tokio::time::sleep(HOP_DRAIN_GRACE).await;
                            drop(old_hop);
                        });
                    }
                }
            }));
        }

        *state.bg_tasks.lock() = bg;
        Ok(state)
    }

    async fn perform_hop(&self, state: &Arc<ClientState>) -> Result<()> {
        let _guard = self.hop_lock.lock().await;
        if state.stream_conn.is_closed() {
            bail!("tsubasa: connection closed");
        }
        let use_carry = state.carry_bridge.lock().is_some();
        let old_sizing = state.active.read().link.sizing();
        let new_hop = self
            .dial_hop(
                &state.candidates,
                &state.port_selector,
                state.token,
                use_carry,
                old_sizing,
                false,
            )
            .await?;
        self.attach_hop_tasks(
            &new_hop,
            &state.stream_conn,
            &state.port_selector,
            self.effective_keepalive(),
        );
        let old_hop = {
            let mut w = state.active.write();
            std::mem::replace(&mut *w, new_hop)
        };
        // Immediately notify the server so idle streams migrate to the new session.
        state.stream_conn.ping();
        tokio::spawn(async move {
            tokio::time::sleep(HOP_DRAIN_GRACE).await;
            drop(old_hop);
        });
        Ok(())
    }

    async fn establish_carry(&self, via: &str, via_psk: &Arc<Psk>) -> Result<CarryBridge> {
        let (via_host, via_port) = parse_host_port(via)?;
        let addrs = calibox_transport::net::resolve_host(
            &via_host,
            via_port,
            self.resolver.as_deref(),
        )
        .await?;
        let filtered = self.bind.filter_addresses(&addrs)?;
        let remote = *filtered
            .first()
            .ok_or_else(|| anyhow::anyhow!("tsubasa: no carry relay address resolved"))?;

        let std_sock = calibox_transport::net::udp_socket_with_bind(remote.is_ipv4(), &self.bind)?;
        calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
        let _ = BatchSocket::enable_gro(&std_sock);
        let outer_sock = Arc::new(UdpSocket::from_std(std_sock)?);
        outer_sock.connect(remote).await?;

        let outer_obfs = (self.proxy.obfs && self.proxy.look != LookMode::Quic)
            .then(|| Arc::new(Obfuscator::with_mode(via_psk, self.proxy.obfs_prefix.to_mode())));
        let mut caps = CAP_CARRY | CAP_STREAM;
        if self.proxy.enable_udp {
            caps |= CAP_DATAGRAM;
        }
        if self.proxy.pq || self.proxy.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        let (session, shaper, hs_rtt) = if self.proxy.look == LookMode::Quic {
            let look_name = self.proxy.look_name.as_deref().unwrap_or(&via_host);
            let (s, sh, rtt) = handshake_mimic(&outer_sock, via_psk, caps, look_name).await?;
            (s, WireShaper::QuicShort(Arc::new(sh)), rtt)
        } else {
            let (s, rtt) =
                handshake_plain(&outer_sock, via_psk, outer_obfs.as_ref(), caps).await?;
            let shaper = match outer_obfs {
                Some(o) => WireShaper::Obfs(o),
                None => WireShaper::None,
            };
            (s, shaper, rtt)
        };
        let mtu = self.base_mtu();
        let params = sizing::Params {
            overhead: 0,
            data_hdr: STREAM_HDR,
            frag_hdr: STREAM_HDR,
            max_wire: mtu,
            win: Window::default(),
            policy: sizing::Policy::Auto,
        };
        let outer_link = Arc::new(Link::new_with_shaper(Arc::new(session), shaper, mtu, params));
        outer_link.steady().seed(hs_rtt);

        if outer_link.session().has_cap(CAP_PQ) && !outer_link.session().is_upgraded() {
            pq_upgrade_client(&outer_sock, &outer_link).await?;
        }

        let bridge_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let local_addr = bridge_sock.local_addr()?;
        let client_addr: Arc<RwLock<Option<SocketAddr>>> = Arc::new(RwLock::new(None));
        let use_bare = outer_link.session().has_cap(CAP_CARRY);

        let mut tasks = Vec::with_capacity(2);

        // Inner -> Outer forwarding (bare FRAME_STREAM when CAP_CARRY is negotiated, else 2B+DATA).
        {
            let b_sock = Arc::clone(&bridge_sock);
            let o_sock = Arc::clone(&outer_sock);
            let o_link = Arc::clone(&outer_link);
            let c_addr = Arc::clone(&client_addr);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut seq = 0u32;
                while let Ok((n, src)) = b_sock.recv_from(&mut buf).await {
                    *c_addr.write() = Some(src);
                    let now = Instant::now();
                    if use_bare
                        && let Ok(wire) = o_link.seal_stream(0, &buf[..n], false, now)
                    {
                        let _ = o_sock.try_send(&wire);
                        continue;
                    }
                    seq = seq.wrapping_add(1);
                    // Prepend 2-byte BE channel ID matching Go `relay/carry.go` (`carryHdr = 2`).
                    let mut carried = Vec::with_capacity(2 + n);
                    carried.extend_from_slice(&0u16.to_be_bytes());
                    carried.extend_from_slice(&buf[..n]);
                    if let Ok(wire) = o_link.seal_data(0, seq, &carried, now) {
                        let _ = o_sock.try_send(&wire);
                    }
                }
            }));
        }

        // Outer -> Inner forwarding (UDP_GRO aware).
        {
            let b_sock = Arc::clone(&bridge_sock);
            let o_sock = Arc::clone(&outer_sock);
            let o_link = Arc::clone(&outer_link);
            let c_addr = Arc::clone(&client_addr);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, seg)) = BatchSocket::recv_gro_async(&o_sock, &mut buf).await {
                    let step = if seg > 0 && seg < n { seg } else { n };
                    for pkt in buf[..n].chunks(step) {
                        let now = Instant::now();
                        let Ok(outcome) = o_link.open_packet_outcome(pkt, now) else {
                            continue;
                        };
                        match outcome.event {
                            LinkEvent::Stream { data, .. } => {
                                if let Some(dest) = *c_addr.read() {
                                    let _ = b_sock.try_send_to(&data, dest);
                                }
                            }
                            LinkEvent::Data { data, .. } if data.len() >= 2 => {
                                if let Some(dest) = *c_addr.read() {
                                    let _ = b_sock.try_send_to(&data[2..], dest);
                                }
                            }
                            _ => {}
                        }
                        if outcome.report_due
                            && let Ok(Some(rep)) = o_link.seal_report(now)
                        {
                            let _ = o_sock.try_send(&rep);
                        }
                    }
                }
            }));
        }

        Ok(CarryBridge {
            local_addr,
            tasks: SyncMutex::new(tasks),
        })
    }

    async fn dial_hop(
        &self,
        candidates: &[(String, u16)],
        port_selector: &Arc<PortSelector>,
        token: u32,
        use_carry: bool,
        sizing_params: sizing::Params,
        should_calibrate: bool,
    ) -> Result<Arc<ActiveHop>> {
        let caps = self.client_caps();
        let mut order: Vec<(String, u16)> = Vec::with_capacity(candidates.len() + 1);
        if let Some(preferred_port) = port_selector.pick() {
            if let Some(pos) = candidates.iter().position(|(_, p)| *p == preferred_port) {
                order.push(candidates[pos].clone());
            } else if !use_carry && let Some((primary_host, _)) = candidates.first() {
                order.push((primary_host.clone(), preferred_port));
            }
        }
        for c in candidates {
            if !order.contains(c) {
                order.push(c.clone());
            }
        }

        let mut last_err: Option<anyhow::Error> = None;
        for (host, port) in order {
            let addrs = match if use_carry {
                Ok(vec![SocketAddr::new(host.parse()?, port)])
            } else {
                calibox_transport::net::resolve_host(&host, port, self.resolver.as_deref()).await
            } {
                Ok(a) => a,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            let filtered = if use_carry {
                addrs
            } else {
                match self.bind.filter_addresses(&addrs) {
                    Ok(f) => f,
                    Err(e) => {
                        last_err = Some(e.into());
                        continue;
                    }
                }
            };
            let Some(&remote) = filtered.first() else {
                last_err = Some(anyhow::anyhow!("tsubasa: no server address resolved for {host}:{port}"));
                continue;
            };

            let std_sock = if use_carry {
                calibox_transport::net::udp_socket_with_bind(remote.is_ipv4(), &BindOptions::default())?
            } else {
                calibox_transport::net::udp_socket_with_bind(remote.is_ipv4(), &self.bind)?
            };
            calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
            let _ = BatchSocket::enable_gro(&std_sock);
            let socket = Arc::new(UdpSocket::from_std(std_sock)?);
            socket.connect(remote).await?;

            let hs_res: Result<(Session, WireShaper, Duration)> = if self.proxy.look == LookMode::Quic {
                let look_name = self.proxy.look_name.as_deref().unwrap_or(&host);
                handshake_mimic(&socket, &self.psk, caps, look_name)
                    .await
                    .map(|(s, sh, rtt)| (s, WireShaper::QuicShort(Arc::new(sh)), rtt))
            } else {
                handshake_plain(&socket, &self.psk, self.obfs.as_ref(), caps)
                    .await
                    .map(|(s, rtt)| {
                        let shaper = match &self.obfs {
                            Some(o) => WireShaper::Obfs(Arc::clone(o)),
                            None => WireShaper::None,
                        };
                        (s, shaper, rtt)
                    })
            };

            let (session, shaper, hs_rtt) = match hs_res {
                Ok(v) => v,
                Err(e) => {
                    port_selector.record_outcome(port, 1.0, false);
                    last_err = Some(e);
                    continue;
                }
            };
            port_selector.record_outcome(port, 0.0, true);

            let link = Arc::new(Link::new_with_shaper(
                Arc::new(session),
                shaper,
                sizing_params.max_wire,
                sizing_params,
            ));
            link.steady().seed(hs_rtt);

            if link.session().has_cap(CAP_PQ)
                && !link.session().is_upgraded()
                && let Err(e) = pq_upgrade_client(&socket, &link).await
            {
                last_err = Some(e);
                continue;
            }

            if should_calibrate {
                run_calibration(&socket, &link, self.proxy.pmtu, sizing_params.max_wire).await;
            }

            let num_paths = if use_carry {
                1
            } else {
                self.proxy.paths.unwrap_or(1).clamp(1, crate::crypto::MAX_PATHS)
            };
            let mut sockets = vec![socket];
            let sid_for_join = link.session().id();
            let look_name_for_join = self.proxy.look_name.as_deref().unwrap_or(&host).to_owned();
            for path_idx in 1..num_paths {
                let extra_std =
                    calibox_transport::net::udp_socket_with_bind(remote.is_ipv4(), &self.bind)?;
                calibox_transport::net::tune_udp_socket(&extra_std, UDP_SOCKET_BUFFER);
                let _ = BatchSocket::enable_gro(&extra_std);
                let extra_sock = Arc::new(UdpSocket::from_std(extra_std)?);
                if extra_sock.connect(remote).await.is_ok() {
                    if self.proxy.look == LookMode::Quic {
                        let join = PathJoin {
                            sid: sid_for_join,
                            path: path_idx as u8,
                        };
                        if handshake_mimic_for_path(
                            &extra_sock,
                            &self.psk,
                            caps,
                            &look_name_for_join,
                            join,
                        )
                        .await
                        .is_err()
                        {
                            continue;
                        }
                    }
                    sockets.push(extra_sock);
                }
            }
            link.set_active_paths(sockets.len());

            return Ok(Arc::new(ActiveHop {
                link,
                sockets,
                token,
                remote,
                tasks: SyncMutex::new(Vec::new()),
            }));
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("tsubasa: all server candidates failed")))
    }

    fn attach_hop_tasks(
        &self,
        hop: &Arc<ActiveHop>,
        stream_conn: &Arc<StreamConn>,
        port_selector: &Arc<PortSelector>,
        keepalive: Duration,
    ) {
        let wake_conn = Arc::downgrade(stream_conn);
        hop.link.on_report(Arc::new(move || {
            if let Some(conn) = wake_conn.upgrade() {
                conn.wake();
            }
        }));

        let mut tasks = Vec::with_capacity(hop.sockets.len());
        let token = hop.token;
        for (path_idx, sock) in hop.sockets.iter().enumerate() {
            let recv_sock = Arc::clone(sock);
            let recv_link = Arc::clone(&hop.link);
            let recv_conn = Arc::clone(stream_conn);
            let sel = Arc::clone(port_selector);
            let primary_port = hop.remote.port();
            let is_secondary = path_idx > 0;
            let ka_interval = if !keepalive.is_zero() {
                keepalive.min(Duration::from_secs(5))
            } else {
                Duration::ZERO
            };

            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut report_tick = tokio::time::interval(REPORT_TICK);
                report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut ka_tick = if is_secondary && !ka_interval.is_zero() {
                    let mut t = tokio::time::interval(ka_interval);
                    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    Some(t)
                } else {
                    None
                };

                loop {
                    tokio::select! {
                        () = recv_conn.wait_closed() => break,
                        _ = report_tick.tick(), if path_idx == 0 => {
                            if let Ok(Some(rep)) = recv_link.seal_report(Instant::now()) {
                                let _ = recv_sock.try_send(&rep);
                            }
                        }
                        _ = async {
                            if let Some(t) = ka_tick.as_mut() {
                                t.tick().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            if let Ok(ka) = recv_link.seal_keepalive_on(path_idx as u8, true, Instant::now()) {
                                let _ = recv_sock.try_send(&ka);
                            }
                        }
                        res = BatchSocket::recv_gro_async(&recv_sock, &mut buf) => {
                            let Ok((n, seg)) = res else {
                                break;
                            };
                            let step = if seg > 0 && seg < n { seg } else { n };
                            for pkt in buf[..n].chunks(step) {
                                let now = Instant::now();
                                let Ok(outcome) = recv_link.open_packet_outcome(pkt, now) else {
                                    continue;
                                };
                                if let Some(ports) = outcome.declared_ports {
                                    sel.set_ports(ports);
                                }
                                if let Some((win, largest)) = outcome.declared_sizes {
                                    let mut params = recv_link.sizing();
                                    if largest > 0 {
                                        params.max_wire = params.max_wire.min(largest as usize);
                                    }
                                    if win.is_active() {
                                        params.win = win;
                                    }
                                    recv_link.set_sizing(params);
                                }
                                let (loss, known) = recv_link.path_estimator(outcome.path).loss();
                                if known {
                                    sel.record_outcome(primary_port, loss, true);
                                }
                                match outcome.event {
                                    LinkEvent::Stream { token: t, data } if t == token => {
                                        recv_conn.receive(&data);
                                    }
                                    LinkEvent::ProbeReq { round, specs } => {
                                        let mut burst = Vec::new();
                                        for spec in specs {
                                            for _ in 0..spec.count {
                                                if let Ok(probe) = recv_link.seal_probe(round, spec.size as usize, Instant::now()) {
                                                    burst.push(probe);
                                                }
                                            }
                                        }
                                        if !burst.is_empty() {
                                            let refs: Vec<&[u8]> = burst.iter().map(Vec::as_slice).collect();
                                            let _ = BatchSocket::send_batch_async(&recv_sock, &refs, None, true).await;
                                        }
                                    }
                                    LinkEvent::Keepalive
                                    | LinkEvent::None
                                    | LinkEvent::Stream { .. }
                                    | LinkEvent::Data { .. }
                                    | LinkEvent::Probe { .. }
                                    | LinkEvent::Kem(_) => {}
                                }
                                if outcome.report_due
                                    && let Ok(Some(rep)) = recv_link.seal_report(now)
                                {
                                    let _ = recv_sock.try_send(&rep);
                                }
                            }
                        }
                    }
                }
            }));
        }
        *hop.tasks.lock() = tasks;
    }
}

async fn handshake_plain(
    socket: &UdpSocket,
    psk: &Psk,
    obfs: Option<&Arc<Obfuscator>>,
    caps: u64,
) -> Result<(Session, Duration)> {
    let mut buf = vec![0u8; 2048];
    let mut last_err: Option<anyhow::Error> = None;

    for _ in 0..HANDSHAKE_TRIES {
        let init = client_hello(psk, caps)?;
        let wire = match obfs {
            Some(o) => o.wrap(&init.bytes),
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
            let inner = if let Some(o) = obfs {
                let Some(u) = o.unwrap(&buf[..n]) else {
                    continue;
                };
                inner_owned = u;
                inner_owned.as_slice()
            } else {
                &buf[..n]
            };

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

async fn handshake_mimic(
    socket: &UdpSocket,
    psk: &Psk,
    caps: u64,
    look_name: &str,
) -> Result<(Session, crate::mimic::ShortHeader, Duration)> {
    let mut dialer = MimicDialer::new(psk, caps, look_name, Shape::default())?;
    let mut buf = vec![0u8; 4096];

    for _ in 0..HANDSHAKE_TRIES {
        let flight = dialer.initial_datagrams()?;
        let sent_at = Instant::now();
        let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
        BatchSocket::send_batch_async(socket, &refs, None, true).await?;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TRY_TIMEOUT;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(res) = timeout(rem, socket.recv(&mut buf)).await else {
                break;
            };
            let n = res?;
            if let Ok(Some((sess, short_hdr))) = dialer.on_datagram(&buf[..n]) {
                return Ok((sess, short_hdr, sent_at.elapsed()));
            }
        }
    }

    bail!("tsubasa QUIC mimic handshake timed out after {HANDSHAKE_TRIES} attempts")
}

async fn handshake_mimic_for_path(
    socket: &UdpSocket,
    psk: &Psk,
    caps: u64,
    look_name: &str,
    join: PathJoin,
) -> Result<()> {
    let mut dialer = MimicDialer::new_for_path(psk, caps, look_name, Shape::default(), join)?;
    let mut buf = vec![0u8; 4096];

    for _ in 0..HANDSHAKE_TRIES {
        let flight = dialer.initial_datagrams()?;
        let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
        BatchSocket::send_batch_async(socket, &refs, None, true).await?;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TRY_TIMEOUT;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(res) = timeout(rem, socket.recv(&mut buf)).await else {
                break;
            };
            let n = res?;
            if matches!(dialer.on_datagram_path(&buf[..n]), Ok(true)) {
                return Ok(());
            }
        }
    }

    bail!("tsubasa QUIC mimic path-join timed out after {HANDSHAKE_TRIES} attempts")
}

async fn pq_upgrade_client(socket: &UdpSocket, link: &Link) -> Result<()> {
    let mut init = PqInitiator::new(Arc::clone(link.session()))?;
    let mut initial_burst = Vec::new();
    for frame in init.initial_frames() {
        initial_burst.push(link.seal_kem(&frame, Instant::now())?);
    }
    if !initial_burst.is_empty() {
        let refs: Vec<&[u8]> = initial_burst.iter().map(Vec::as_slice).collect();
        let _ = BatchSocket::send_batch_async(socket, &refs, None, true).await;
    }

    let deadline = tokio::time::Instant::now() + PQ_UPGRADE_TIMEOUT;
    let mut tick = tokio::time::interval(PQ_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    let mut buf = vec![0u8; 2048];

    while !init.is_done() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("tsubasa PQ upgrade timed out");
        }
        tokio::select! {
            _ = tick.tick() => {
                let mut burst = Vec::new();
                for frame in init.on_tick() {
                    if let Ok(wire) = link.seal_kem(&frame, Instant::now()) {
                        burst.push(wire);
                    }
                }
                if !burst.is_empty() {
                    let refs: Vec<&[u8]> = burst.iter().map(Vec::as_slice).collect();
                    let _ = BatchSocket::send_batch_async(socket, &refs, None, true).await;
                }
            }
            res = timeout(rem, socket.recv(&mut buf)) => {
                let Ok(Ok(n)) = res else {
                    continue;
                };
                if let Ok(outcome) = link.open_packet_outcome(&buf[..n], Instant::now())
                    && let LinkEvent::Kem(kf) = outcome.event
                    && init.on_frame(&kf)?
                {
                    // Send phase-1 FRAME_NONE confirmation so responder can free cached KEM replies.
                    if init.should_confirm_upgrade()
                        && let Ok(confirm) = link.seal_empty(Instant::now())
                    {
                        let _ = socket.send(&confirm).await;
                    }
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

async fn run_calibration(socket: &UdpSocket, link: &Link, discover_pmtu: bool, target_mtu: usize) {
    let mut cal = Calibrator::new(target_mtu, discover_pmtu);
    let overall_deadline = tokio::time::Instant::now() + CALIB_MAX_TOTAL;
    let mut buf = vec![0u8; 65535];

    while let Some((round, specs)) = cal.next_batch() {
        let now_tok = tokio::time::Instant::now();
        if now_tok >= overall_deadline {
            break;
        }
        if let Ok(req) = link.seal_probe_req(round, &specs, Instant::now()) {
            let _ = socket.send(&req).await;
        }
        let round_deadline = (now_tok + CALIB_ROUND_TIMEOUT).min(overall_deadline);
        loop {
            let rem = round_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(Ok(n)) = timeout(rem, socket.recv(&mut buf)).await else {
                break;
            };
            if let Ok(outcome) = link.open_packet_outcome(&buf[..n], Instant::now())
                && let LinkEvent::Probe { round: r, wire_size } = outcome.event
            {
                cal.record_probe(r, wire_size as u16);
            }
        }
        if cal.finish_round(round) {
            break;
        }
    }

    let (win, pmtu) = cal.result();
    let mut params = link.sizing();
    if pmtu > 0 {
        params.max_wire = pmtu.min(sizing::MAX_UDP_PAYLOAD);
    }
    if win.is_active() {
        params.win = win;
    }
    link.set_sizing(params);
    link.declare_sizes(params.win, params.max_wire as u16);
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
