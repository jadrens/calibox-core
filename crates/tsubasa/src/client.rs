// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Outbound client for `calibox-tsubasa` implementing `calibox_transport::Handler`.
//!
//! Supports `transport: udp | faketcp | auto`, plain, AES-CTR obfuscation (with
//! wire-aware `auto` prefix and loss-based autotune), QUIC mimicry (`look: quic`,
//! two-key browser ClientHello negotiation via [`Hellos`], post-handshake completion
//! flight, and greeting padding), TLS 1.3 segment mimicry (`look: tls` / FakeTCP look),
//! two-step in-session ML-KEM-768 upgrade, Don't-Fragment marking & Path MTU clamping,
//! drop-window sizing & calibration (`PROBEREQ`/`PROBE`), server failover & multi-port
//! selection, multi-path transmission, `AutoWire` adaptive UDP <-> FakeTCP switching,
//! seamless session rotation (`hop` / `force_hop`), Careful Resume path memory,
//! carry-relay chaining (`via` / `via_password`), and periodic scorecard logging.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use calibox_transport::{ConnectOptions, Flow, Handler, Stream, Upstream, udp};
use parking_lot::{Mutex as SyncMutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::autowire::{AUTO_EVERY, AutoAct, AutoIn, AutoWire};
use crate::crypto::{
    CAP_312, CAP_ALL_STRIPES, CAP_ANY_CUT, CAP_BRIEF, CAP_CARRY, CAP_DATAGRAM, CAP_PQ, CAP_RESUME,
    CAP_STREAM, CAP_TWO_KEYS, MAX_PATHS, Psk, Session, client_hello, is_handshake_init,
};
use crate::faketcp::{self, ClientConn};
use crate::hellos::Hellos;
use crate::link::{
    CARRY_ALONE, DEFAULT_MAX_UDP_PAYLOAD, Link, LinkEvent, STREAM_HDR, WireShaper,
    format_host_port, make_rate_reserve, parse_host_port,
};
use crate::mimic::{
    DEFAULT_DATAGRAM_SIZE, MimicDialer, RecordShaper, SegClient, Shape, ShortHeader,
};
use crate::mtu;
use crate::obfs::{Mode as ObfsMode, Obfuscator};
use crate::pathmemory::PathMemory;
use crate::ports::{BatchSocket, PortSelector};
use crate::pq::{PathJoin, PqInitiator};
use crate::sites::Sites;
use crate::sizing::{self, Calibrator, Window, WindowSpec};
use crate::stream::{Config as StreamConfig, PeerReads, StreamConn, TsubasaStream};
use crate::tickets::{self, TICKET_LEN, Ticket};
use crate::{HelloMode, LookMode, Proxy, Transport};

const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const HANDSHAKE_TRIES: usize = 4;
const HANDSHAKE_TRY_TIMEOUT: Duration = Duration::from_secs(1);
/// Each further path of a session opens within this time of the one before it.
const FURTHER_PATH_WITHIN: Duration = Duration::from_millis(100);
const LOOK_RESEND: Duration = Duration::from_millis(300);
const LOOK_TOTAL_TIMEOUT: Duration = Duration::from_millis(4500);
const SYN_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const PQ_UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
const PQ_TICK_INTERVAL: Duration = Duration::from_millis(80);
/// How long the answers to one round of probes may take. Those that come later do not count, so
/// this has to be more than the round trip of any path.
const CALIB_ROUND_TIMEOUT: Duration = Duration::from_millis(600);
/// Probes that arrived and were not looked at yet.
const CALIB_QUEUE: usize = 256;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const KEEPALIVE_PLAIN: Duration = Duration::from_secs(20);
const KEEPALIVE_QUIC: Duration = Duration::from_secs(27);
const KEEPALIVE_TLS: Duration = Duration::from_secs(45);
const REPORT_TICK: Duration = Duration::from_millis(20);
const PATH_MEMORY_SAVE_INTERVAL: Duration = Duration::from_secs(5);
const HOP_DRAIN_GRACE: Duration = Duration::from_secs(2);
const SILENCE_THRESHOLD: Duration = Duration::from_millis(3500);
const SILENCE_TICK: Duration = Duration::from_millis(100);
/// How long what was sent may go unanswered before the server is asked, how often it is,
/// and how long it has to answer.
const SILENCE_PATIENCE: Duration = Duration::from_secs(1);
/// The least time that the server has to answer early data.
const EARLY_PATIENCE: Duration = Duration::from_millis(100);
const SILENCE_ASKS: usize = 2;
const SILENCE_ASK_WAIT: Duration = Duration::from_millis(300);
/// Rest after a failed attempt to go on by another session, doubled each time.
const SILENCE_REST_MIN: Duration = Duration::from_secs(1);
const SILENCE_REST_MAX: Duration = Duration::from_secs(30);
/// A session that falls silent so soon after its hello may have been cut for its name.
const SITE_CUT_WITHIN: Duration = Duration::from_secs(10);
const UDP_PROBE_REPLY_WAIT: Duration = Duration::from_millis(500);
const LOOK_SETTINGS_PAD: usize = 73;
const UDP_PREFIX: &str = "udp:";

struct ProbeFlagGuard<'a>(&'a AtomicBool);

impl<'a> ProbeFlagGuard<'a> {
    fn try_enter(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for ProbeFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone)]
enum PathSocket {
    Udp(Arc<UdpSocket>),
    FakeTcp { conn: Arc<ClientConn>, joined: bool },
}

impl PathSocket {
    fn try_send(&self, wire: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp(sock) => sock.try_send(wire).map(|_| ()),
            Self::FakeTcp { conn, .. } => conn.send_datagram(wire),
        }
    }

    async fn send_async(&self, wire: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp(sock) => sock.send(wire).await.map(|_| ()),
            Self::FakeTcp { conn, .. } => conn.send_datagram(wire),
        }
    }

    async fn send_batch_async(&self, pkts: &[&[u8]], use_gso: bool) -> io::Result<()> {
        if pkts.is_empty() {
            return Ok(());
        }
        match self {
            Self::Udp(sock) => BatchSocket::send_batch_async(sock, pkts, None, use_gso)
                .await
                .map(|_| ()),
            Self::FakeTcp { conn, joined } => conn.send_batch(pkts, *joined),
        }
    }

    async fn recv_one(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Udp(sock) => recv_udp_resilient(sock, buf).await,
            Self::FakeTcp { conn, .. } => conn.recv_datagram(buf).await,
        }
    }

    fn route_mtu(&self, ipv6: bool) -> Option<usize> {
        match self {
            Self::Udp(sock) => mtu::route_mtu(&**sock, ipv6),
            Self::FakeTcp { conn, .. } => conn.route_mtu(),
        }
    }
}

async fn recv_udp_resilient(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match sock.recv(buf).await {
            Err(err) if mtu::is_msg_size_err(&err) => continue,
            other => return other,
        }
    }
}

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
    sockets: Vec<RwLock<Option<PathSocket>>>,
    path_tasks: Vec<SyncMutex<Option<JoinHandle<()>>>>,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
    token: u32,
    remote: SocketAddr,
    /// The site that the session's hellos ask for under a look.
    look_name: String,
    began: Instant,
    udp_max_wire: AtomicUsize,
    tcp_max_wire: AtomicUsize,
    /// Whether to find out behind the session which sizes the path takes.
    calibrate: AtomicBool,
    probes: SyncMutex<Option<mpsc::Sender<(u32, u16)>>>,
    started_on_faketcp: bool,
    udp_paths: AtomicU8,
    /// How many paths the session is to have. Those after the first are opened behind it.
    wanted_paths: AtomicUsize,
    probing_tcp: AtomicBool,
    probing_udp: AtomicBool,
}

impl ActiveHop {
    fn new(
        link: Arc<Link>,
        initial_socket: PathSocket,
        token: u32,
        remote: SocketAddr,
        look_name: String,
        wire_mtus: (usize, usize),
        started_on_faketcp: bool,
    ) -> Self {
        let (udp_max_wire, tcp_max_wire) = wire_mtus;
        let mut sockets = Vec::with_capacity(MAX_PATHS);
        let mut path_tasks = Vec::with_capacity(MAX_PATHS);
        for idx in 0..MAX_PATHS {
            sockets.push(RwLock::new((idx == 0).then(|| initial_socket.clone())));
            path_tasks.push(SyncMutex::new(None));
        }
        Self {
            link,
            sockets,
            path_tasks,
            tasks: SyncMutex::new(Vec::new()),
            token,
            remote,
            look_name,
            began: Instant::now(),
            udp_max_wire: AtomicUsize::new(udp_max_wire),
            tcp_max_wire: AtomicUsize::new(tcp_max_wire),
            calibrate: AtomicBool::new(false),
            probes: SyncMutex::new(None),
            started_on_faketcp,
            udp_paths: AtomicU8::new(u8::from(!started_on_faketcp)),
            wanted_paths: AtomicUsize::new(1),
            probing_tcp: AtomicBool::new(false),
            probing_udp: AtomicBool::new(false),
        }
    }

    fn socket_for_path(&self, path: u8) -> Option<PathSocket> {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.sockets[idx].read().clone()
    }

    fn try_send_on(&self, path: u8, wire: &[u8]) {
        if let Some(sock) = self.socket_for_path(path) {
            let _ = sock.try_send(wire);
        }
    }

    fn install_path(&self, path: u8, sock: PathSocket, shaper: WireShaper) {
        let idx = (path as usize).min(MAX_PATHS - 1);
        if let Some(old) = self.path_tasks[idx].lock().take() {
            old.abort();
        }
        self.link.set_path_shaper(path, shaper);
        *self.sockets[idx].write() = Some(sock);
        self.link.set_path_active(path, true);
    }

    fn close_path(&self, path: u8) {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.link.set_path_active(path, false);
        if let Some(task) = self.path_tasks[idx].lock().take() {
            task.abort();
        }
        self.sockets[idx].write().take();
    }

    fn apply_wire_mtu(&self, under_tcp: bool) {
        let target = if under_tcp {
            self.tcp_max_wire.load(Ordering::Acquire)
        } else {
            self.udp_max_wire.load(Ordering::Acquire)
        };
        let mut params = self.link.sizing();
        params.max_wire = target;
        self.link.set_sizing(params);
        let updated = self.link.sizing();
        self.link
            .declare_sizes(updated.win, updated.max_wire as u16);
    }

    /// Takes over what calibration found: `max_wire` is of the first path's wire.
    fn calibrated(&self, win: Window, max_wire: usize) {
        let under_tcp = matches!(self.socket_for_path(0), Some(PathSocket::FakeTcp { .. }));
        let (udp, tcp) = if under_tcp {
            (max_wire + mtu::WIRE_OVERHEAD_OVER_UDP, max_wire)
        } else {
            (
                max_wire,
                max_wire
                    .saturating_sub(mtu::WIRE_OVERHEAD_OVER_UDP)
                    .max(256),
            )
        };
        self.udp_max_wire.fetch_min(udp, Ordering::AcqRel);
        self.tcp_max_wire.fetch_min(tcp, Ordering::AcqRel);
        if win.is_active() {
            let mut params = self.link.sizing();
            params.win = win;
            self.link.set_sizing(params);
        }
        self.apply_wire_mtu(under_tcp || self.link.apart_path().is_some());
    }

    fn send_immediate_report(&self) {
        let path = self.link.active_path();
        if let Ok(Some(rep)) = self.link.seal_report_on(path, Instant::now()) {
            self.try_send_on(path, &rep);
        }
    }
}

impl Drop for ActiveHop {
    fn drop(&mut self) {
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
        for slot in &self.path_tasks {
            if let Some(task) = slot.lock().take() {
                task.abort();
            }
        }
    }
}

fn connect_udp(upstream: &Upstream, remote: SocketAddr) -> Result<Arc<UdpSocket>> {
    let socket = upstream.connect_tunnel_to(remote, UDP_SOCKET_BUFFER)?;
    if remote.is_ipv4() {
        mtu::set_dont_fragment(&socket, false);
    }
    let _ = BatchSocket::enable_gro(&socket);
    Ok(Arc::new(socket))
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

/// Multiplexed `calibox-tsubasa` outbound client (`udp`, `faketcp`, or `auto`).
pub struct Outbound {
    proxy: Proxy,
    psk: Arc<Psk>,
    udp_obfs: Option<Arc<Obfuscator>>,
    tcp_obfs: Option<Arc<Obfuscator>>,
    via_psk: Option<Arc<Psk>>,
    max_rate_bps: Option<f64>,
    upstream: Upstream,
    path_memory: Arc<PathMemory>,
    hellos: Arc<Hellos>,
    sites: Arc<Sites>,
    visited: Arc<RwLock<HashSet<String>>>,
    /// For the next connection, with `ext.send-earlydata`.
    ticket: Arc<SyncMutex<Option<Ticket>>>,
    state: AsyncMutex<Option<Arc<ClientState>>>,
    hop_lock: AsyncMutex<()>,
}

impl Outbound {
    /// Validates `proxy`, pre-derives Argon2id PSKs once, and constructs the outbound client.
    pub fn new(proxy: Proxy) -> Result<Self> {
        proxy.check()?;
        let max_rate_bps = proxy.max_rate_bps()?;
        let psk = Arc::new(Psk::derive(&proxy.password)?);
        let udp_obfs = (proxy.obfs && proxy.look != LookMode::Quic).then(|| {
            Arc::new(Obfuscator::with_mode(
                &psk,
                proxy.obfs_prefix.to_mode_for(false),
            ))
        });
        let tcp_obfs = (proxy.obfs && proxy.look == LookMode::None).then(|| {
            Arc::new(Obfuscator::with_mode(
                &psk,
                proxy.obfs_prefix.to_mode_for(true),
            ))
        });
        let via_psk = match &proxy.via_password {
            Some(pw) => Some(Arc::new(Psk::derive(pw)?)),
            None => None,
        };
        let sites = Arc::new(Sites::new(proxy.look_name.as_deref()));
        Ok(Self {
            proxy,
            psk,
            udp_obfs,
            tcp_obfs,
            via_psk,
            max_rate_bps,
            upstream: Upstream::default(),
            path_memory: Arc::new(PathMemory::new()),
            hellos: Arc::new(Hellos::new()),
            sites,
            visited: Arc::new(RwLock::new(HashSet::new())),
            ticket: Arc::default(),
            state: AsyncMutex::new(None),
            hop_lock: AsyncMutex::new(()),
        })
    }

    /// `dialer` is not supported: hopping and batching need sockets of our own.
    pub fn with_upstream(mut self, upstream: Upstream) -> Result<Self> {
        ensure!(
            upstream.dialer.is_none(),
            "tsubasa does not support dialer-proxy"
        );
        self.upstream = upstream;
        Ok(self)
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

    fn helper_clone(&self, path_memory: Arc<PathMemory>) -> Self {
        Self {
            proxy: self.proxy.clone(),
            psk: Arc::clone(&self.psk),
            udp_obfs: self.udp_obfs.clone(),
            tcp_obfs: self.tcp_obfs.clone(),
            via_psk: self.via_psk.clone(),
            max_rate_bps: self.max_rate_bps,
            upstream: self.upstream.clone(),
            path_memory,
            hellos: Arc::clone(&self.hellos),
            sites: Arc::clone(&self.sites),
            visited: Arc::clone(&self.visited),
            ticket: Arc::clone(&self.ticket),
            state: AsyncMutex::new(None),
            hop_lock: AsyncMutex::new(()),
        }
    }

    fn client_caps(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_ALL_STRIPES | CAP_TWO_KEYS | CAP_ANY_CUT | CAP_BRIEF;
        if self.proxy.allow_udp {
            caps |= CAP_DATAGRAM;
        }
        if self.proxy.pq || self.proxy.look != LookMode::None {
            caps |= CAP_PQ;
        }
        if self.proxy.ext.send_earlydata {
            caps |= CAP_RESUME;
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
            None => {
                if self.proxy.look == LookMode::Tls
                    || (self.proxy.look == LookMode::Quic
                        && self.proxy.transport == Transport::Faketcp)
                {
                    KEEPALIVE_TLS
                } else if self.proxy.look == LookMode::Quic {
                    KEEPALIVE_QUIC
                } else {
                    KEEPALIVE_PLAIN
                }
            }
        }
    }

    fn prefers_browser_hello(&self, server_key: &str) -> bool {
        self.hellos
            .take(server_key, self.proxy.hello == Some(HelloMode::Browser))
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
        let early = if use_carry {
            None
        } else {
            self.early_hop(token, initial_sizing).await
        };
        let (initial_hop, early) = match early {
            Some((hop, rtt)) => {
                hop.calibrate.store(should_calibrate, Ordering::Release);
                (hop, Some(rtt))
            }
            None => {
                let hop = self
                    .dial_hop(
                        &candidates,
                        &port_selector,
                        token,
                        use_carry,
                        initial_sizing,
                        should_calibrate,
                    )
                    .await?;
                (hop, None)
            }
        };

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
            hop.try_send_on(path, &wire);
            Ok(())
        });

        let path_active = Arc::clone(&active);
        let rep_active = Arc::clone(&active);
        let mp_active = Arc::clone(&active);
        let reads_active = Arc::clone(&active);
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
            peer_reads: Arc::new(move || PeerReads::of(reads_active.read().link.session())),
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

        if self.proxy.ext.send_earlydata && !use_carry {
            let weak_state = Arc::downgrade(&state);
            let helper = self.helper_clone(Arc::clone(&state.path_memory));
            bg.push(tokio::spawn(run_early_data(weak_state, helper, early)));
        }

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

        if let (Some(obfs), Some(secs)) = (&self.udp_obfs, self.proxy.autotune)
            && secs > 0
            && self.proxy.transport != Transport::Faketcp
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

        if self.proxy.transport == Transport::Auto && !use_carry {
            let weak_state = Arc::downgrade(&state);
            let helper = Arc::new(self.helper_clone(Arc::clone(&state.path_memory)));
            let keepalive_dur = keepalive;
            bg.push(tokio::spawn(async move {
                run_autowire_loop(weak_state, helper, keepalive_dur).await;
            }));
        }

        if self.proxy.transport != Transport::Faketcp && !use_carry {
            let weak_state = Arc::downgrade(&state);
            let helper = self.helper_clone(Arc::clone(&state.path_memory));
            bg.push(tokio::spawn(run_silence_loop(weak_state, helper)));
        }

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

        if let Some(hop_secs) = self.proxy.hop
            && hop_secs > 0
        {
            let weak_state = Arc::downgrade(&state);
            let helper = self.helper_clone(Arc::clone(&state.path_memory));
            bg.push(tokio::spawn(async move {
                loop {
                    let base = Duration::from_secs(hop_secs).max(Duration::from_secs(1));
                    let jitter_span = (base.as_millis() as u64 / 3).max(1);
                    let offset =
                        (OsRng.next_u64() % (2 * jitter_span + 1)) as i64 - jitter_span as i64;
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
                    let keepalive = helper.effective_keepalive();
                    if let Ok(new_hop) = helper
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
                        helper.attach_hop_tasks(
                            &new_hop,
                            &st.stream_conn,
                            &st.port_selector,
                            keepalive,
                        );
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
        state.stream_conn.ping();
        tokio::spawn(async move {
            tokio::time::sleep(HOP_DRAIN_GRACE).await;
            drop(old_hop);
        });
        Ok(())
    }

    async fn establish_carry(&self, via: &str, via_psk: &Arc<Psk>) -> Result<CarryBridge> {
        let (via_host, via_port) = parse_host_port(via)?;
        let options = ConnectOptions {
            udp_buffer: UDP_SOCKET_BUFFER,
            ..Default::default()
        };
        let outer_sock = self
            .upstream
            .connect_udp(&via_host, via_port, &options)
            .await?;
        let via_remote = outer_sock.peer_addr()?;
        if via_remote.is_ipv4() {
            mtu::set_dont_fragment(&outer_sock, false);
        }
        let _ = BatchSocket::enable_gro(&outer_sock);
        let outer_sock = Arc::new(outer_sock);
        let path_sock = PathSocket::Udp(Arc::clone(&outer_sock));

        let outer_obfs = (self.proxy.obfs && self.proxy.look != LookMode::Quic).then(|| {
            Arc::new(Obfuscator::with_mode(
                via_psk,
                self.proxy.obfs_prefix.to_mode_for(false),
            ))
        });
        let mut caps =
            CAP_CARRY | CAP_STREAM | CAP_ALL_STRIPES | CAP_TWO_KEYS | CAP_ANY_CUT | CAP_BRIEF;
        if self.proxy.allow_udp {
            caps |= CAP_DATAGRAM;
        }
        if self.proxy.pq || self.proxy.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        let server_key = format_host_port(&via_host, via_port);
        let (session, shaper, hs_rtt) = if self.proxy.look == LookMode::Quic {
            let look_name = &self.sites.name_for(via_psk, via_remote);
            let one_key = !self.prefers_browser_hello(&server_key);
            let answer = self
                .handshake_mimic(&outer_sock, via_psk, caps, look_name, &server_key, one_key)
                .await;
            self.sites.heard(via_remote, answer.is_ok());
            let (s, sh, rtt) = answer?;
            (s, WireShaper::QuicShort(Arc::new(sh)), rtt)
        } else {
            let (s, rtt) = handshake_plain_over(
                &path_sock,
                via_psk,
                outer_obfs.as_ref(),
                caps,
                HANDSHAKE_TRY_TIMEOUT,
            )
            .await?;
            let shaper = match outer_obfs {
                Some(o) => WireShaper::Obfs(o),
                None => WireShaper::None,
            };
            (s, shaper, rtt)
        };
        if via_remote.is_ipv6() {
            mtu::set_dont_fragment(&outer_sock, true);
        }

        let is_quic = matches!(&shaper, WireShaper::QuicShort(_));
        let route_mtu = mtu::route_mtu(&*outer_sock, via_remote.is_ipv6());
        let mtu = mtu::max_payload_for_mtu(
            self.base_mtu(),
            route_mtu,
            mtu::is_over_ipv6(via_remote),
            false,
        );
        let params = sizing::Params {
            overhead: 0,
            data_hdr: STREAM_HDR,
            frag_hdr: STREAM_HDR,
            max_wire: mtu,
            win: Window::default(),
            policy: sizing::Policy::Auto,
        };
        let outer_link = Arc::new(Link::new_with_shaper(
            Arc::new(session),
            shaper,
            mtu,
            params,
        ));
        if is_quic {
            outer_link.set_pad_words(LOOK_SETTINGS_PAD);
        }
        outer_link.steady().seed(hs_rtt);

        if outer_link.session().has_cap(CAP_PQ) && !outer_link.session().is_upgraded() {
            pq_upgrade_client(&path_sock, &outer_link).await?;
        }

        let bridge_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let local_addr = bridge_sock.local_addr()?;
        let client_addr: Arc<RwLock<Option<SocketAddr>>> = Arc::new(RwLock::new(None));
        let use_bare = outer_link.session().has_cap(CAP_CARRY);

        let mut tasks = Vec::with_capacity(2);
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
                    if use_bare && let Ok(wire) = o_link.seal_stream(0, &buf[..n], false, now) {
                        let _ = o_sock.try_send(&wire);
                        continue;
                    }
                    seq = seq.wrapping_add(1);
                    let mut carried = Vec::with_capacity(2 + n);
                    carried.extend_from_slice(&0u16.to_be_bytes());
                    carried.extend_from_slice(&buf[..n]);
                    if let Ok(wire) = o_link.seal_data(0, seq, &carried, now) {
                        let _ = o_sock.try_send(&wire);
                    }
                }
            }));
        }

        {
            let b_sock = Arc::clone(&bridge_sock);
            let o_sock = Arc::clone(&outer_sock);
            let o_link = Arc::clone(&outer_link);
            let c_addr = Arc::clone(&client_addr);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut own = Vec::new();
                while let Ok((n, seg)) = BatchSocket::recv_gro_async(&o_sock, &mut buf).await {
                    let step = if seg > 0 && seg < n { seg } else { n };
                    for pkt in buf[..n].chunks_mut(step) {
                        let now = Instant::now();
                        let Ok(outcome) = o_link.open_packet(pkt, &mut own, now) else {
                            continue;
                        };
                        match outcome.event {
                            LinkEvent::Stream { data, .. } => {
                                if let Some(dest) = *c_addr.read() {
                                    let _ = b_sock.try_send_to(data, dest);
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
                            && let Ok(Some(rep)) = o_link.seal_report_on(outcome.path, now)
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

        if use_carry || self.proxy.transport == Transport::Udp {
            return self
                .dial_udp_candidates(
                    &order,
                    port_selector,
                    token,
                    use_carry,
                    sizing_params,
                    should_calibrate,
                )
                .await;
        }

        if self.proxy.transport == Transport::Faketcp {
            return self
                .dial_faketcp_candidates(
                    &order,
                    port_selector,
                    token,
                    sizing_params,
                    should_calibrate,
                    false,
                )
                .await;
        }

        // `Transport::Auto`: try UDP first (zero raw sockets / zero WinDivert while UDP works);
        // fall back to FakeTCP only when no UDP candidate answers.
        match self
            .dial_udp_candidates(
                &order,
                port_selector,
                token,
                false,
                sizing_params,
                should_calibrate,
            )
            .await
        {
            Ok(hop) => Ok(hop),
            Err(udp_err) => {
                tracing::info!(
                    error = %udp_err,
                    "tsubasa: transport=auto UDP handshake failed; trying FakeTCP fallback"
                );
                self.dial_faketcp_candidates(
                    &order,
                    port_selector,
                    token,
                    sizing_params,
                    should_calibrate,
                    true,
                )
                .await
            }
        }
    }

    async fn dial_udp_candidates(
        &self,
        order: &[(String, u16)],
        port_selector: &Arc<PortSelector>,
        token: u32,
        use_carry: bool,
        sizing_params: sizing::Params,
        should_calibrate: bool,
    ) -> Result<Arc<ActiveHop>> {
        let caps = self.client_caps();
        let mut last_err: Option<anyhow::Error> = None;

        for (host, port) in order {
            let upstream = if use_carry {
                &Upstream::default()
            } else {
                &self.upstream
            };
            let addrs = match upstream.addresses(host, *port).await {
                Ok(addrs) => addrs,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            let Some(&remote) = addrs.first() else {
                last_err = Some(anyhow::anyhow!(
                    "tsubasa: no server address resolved for {host}:{port}"
                ));
                continue;
            };

            let socket = match connect_udp(upstream, remote) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let path_sock = PathSocket::Udp(Arc::clone(&socket));

            let server_key = format_host_port(host, *port);
            let look_name = self.sites.name_for(&self.psk, remote);
            let hs_res: Result<(Session, WireShaper, Duration)> =
                if self.proxy.look == LookMode::Quic {
                    let one_key = !self.prefers_browser_hello(&server_key);
                    self.handshake_mimic(&socket, &self.psk, caps, &look_name, &server_key, one_key)
                        .await
                        .map(|(s, sh, rtt)| (s, WireShaper::QuicShort(Arc::new(sh)), rtt))
                } else {
                    handshake_plain_over(
                        &path_sock,
                        &self.psk,
                        self.udp_obfs.as_ref(),
                        caps,
                        HANDSHAKE_TRY_TIMEOUT,
                    )
                    .await
                    .map(|(s, rtt)| {
                        let shaper = match &self.udp_obfs {
                            Some(o) => WireShaper::Obfs(Arc::clone(o)),
                            None => WireShaper::None,
                        };
                        (s, shaper, rtt)
                    })
                };

            let (session, shaper, hs_rtt) = match hs_res {
                Ok(v) => v,
                Err(e) => {
                    port_selector.record_outcome(*port, 1.0, false);
                    self.sites.heard(remote, false);
                    last_err = Some(e);
                    continue;
                }
            };
            port_selector.record_outcome(*port, 0.0, true);
            self.sites.heard(remote, true);

            match self
                .hop_over_udp(
                    path_sock,
                    session,
                    shaper,
                    hs_rtt,
                    token,
                    remote,
                    look_name,
                    use_carry,
                    sizing_params,
                )
                .await
            {
                Ok(hop) => {
                    hop.calibrate.store(should_calibrate, Ordering::Release);
                    return Ok(hop);
                }
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("tsubasa: all server candidates failed")))
    }

    async fn dial_faketcp_candidates(
        &self,
        order: &[(String, u16)],
        port_selector: &Arc<PortSelector>,
        token: u32,
        sizing_params: sizing::Params,
        should_calibrate: bool,
        auto_fallback: bool,
    ) -> Result<Arc<ActiveHop>> {
        let caps = self.client_caps();
        let mut last_err: Option<anyhow::Error> = None;

        for (host, port) in order {
            let addrs = match self.upstream.addresses(host, *port).await {
                Ok(addrs) => addrs,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            let Some(&remote) = addrs.first() else {
                last_err = Some(anyhow::anyhow!(
                    "tsubasa: no server address resolved for {host}:{port}"
                ));
                continue;
            };

            let server_key = format_host_port(host, *port);
            let look_name = self.sites.name_for(&self.psk, remote);
            let hs_res = self
                .connect_and_handshake_faketcp(remote, caps, &look_name, &server_key)
                .await;

            let (conn, session, shaper, hs_rtt, joined) = match hs_res {
                Ok(v) => v,
                Err(e) => {
                    port_selector.record_outcome(*port, 1.0, false);
                    self.sites.heard(remote, false);
                    last_err = Some(e);
                    continue;
                }
            };
            port_selector.record_outcome(*port, 0.0, true);
            self.sites.heard(remote, true);

            match self
                .hop_over_faketcp(
                    PathSocket::FakeTcp { conn, joined },
                    session,
                    shaper,
                    hs_rtt,
                    token,
                    remote,
                    look_name,
                    sizing_params,
                    auto_fallback,
                )
                .await
            {
                Ok(hop) => {
                    hop.calibrate.store(should_calibrate, Ordering::Release);
                    return Ok(hop);
                }
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("tsubasa: all FakeTCP candidates failed")))
    }

    /// A session over UDP that is ready for streams.
    #[allow(clippy::too_many_arguments)]
    async fn hop_over_udp(
        &self,
        path_sock: PathSocket,
        session: Session,
        shaper: WireShaper,
        hs_rtt: Duration,
        token: u32,
        remote: SocketAddr,
        look_name: String,
        use_carry: bool,
        sizing_params: sizing::Params,
    ) -> Result<Arc<ActiveHop>> {
        if remote.is_ipv6()
            && let PathSocket::Udp(socket) = &path_sock
        {
            mtu::set_dont_fragment(socket, true);
        }

        let over_v6 = !use_carry && mtu::is_over_ipv6(remote);
        let route_mtu = path_sock.route_mtu(remote.is_ipv6());
        let udp_max_wire =
            mtu::max_payload_for_mtu(sizing_params.max_wire, route_mtu, over_v6, false);
        let tcp_max_wire =
            mtu::max_payload_for_mtu(sizing_params.max_wire, route_mtu, over_v6, true);
        let mut hop_sizing = sizing_params;
        hop_sizing.max_wire = udp_max_wire;

        let is_quic = matches!(&shaper, WireShaper::QuicShort(_));
        let link = Arc::new(Link::new_with_shaper(
            Arc::new(session),
            shaper.clone(),
            udp_max_wire,
            hop_sizing,
        ));
        if is_quic {
            link.set_pad_words(LOOK_SETTINGS_PAD);
            link.never_longer(DEFAULT_DATAGRAM_SIZE);
        }
        link.steady().seed(hs_rtt);

        if link.session().has_cap(CAP_PQ) && !link.session().is_upgraded() {
            pq_upgrade_client(&path_sock, &link).await?;
        }

        if udp_max_wire < self.base_mtu() || hop_sizing.win.is_active() {
            link.declare_sizes(hop_sizing.win, udp_max_wire as u16);
        }

        let tcp_max_wire = udp_max_wire
            .saturating_sub(mtu::WIRE_OVERHEAD_OVER_UDP)
            .min(tcp_max_wire)
            .max(256);

        let max_udp_paths = if use_carry {
            1
        } else if self.proxy.transport == Transport::Auto {
            MAX_PATHS - 1
        } else {
            MAX_PATHS
        };
        let num_paths = self.proxy.paths.unwrap_or(1).clamp(1, max_udp_paths);

        let hop = Arc::new(ActiveHop::new(
            Arc::clone(&link),
            path_sock,
            token,
            remote,
            look_name,
            (udp_max_wire, tcp_max_wire),
            false,
        ));
        hop.wanted_paths.store(num_paths, Ordering::Release);

        Ok(hop)
    }

    /// A session over FakeTCP that is ready for streams.
    #[allow(clippy::too_many_arguments)]
    async fn hop_over_faketcp(
        &self,
        path_sock: PathSocket,
        session: Session,
        shaper: WireShaper,
        hs_rtt: Duration,
        token: u32,
        remote: SocketAddr,
        look_name: String,
        sizing_params: sizing::Params,
        auto_fallback: bool,
    ) -> Result<Arc<ActiveHop>> {
        let over_v6 = mtu::is_over_ipv6(remote);
        let route_mtu = path_sock.route_mtu(remote.is_ipv6());
        let udp_max_wire =
            mtu::max_payload_for_mtu(sizing_params.max_wire, route_mtu, over_v6, false);
        let tcp_max_wire =
            mtu::max_payload_for_mtu(sizing_params.max_wire, route_mtu, over_v6, true);
        let mut hop_sizing = sizing_params;
        hop_sizing.max_wire = tcp_max_wire;

        let link = Arc::new(Link::new_with_shaper(
            Arc::new(session),
            shaper.clone(),
            tcp_max_wire,
            hop_sizing,
        ));
        if self.proxy.look == LookMode::Quic {
            link.never_longer(DEFAULT_DATAGRAM_SIZE); // for a path over UDP later
        }
        link.steady().seed(hs_rtt);

        if link.session().has_cap(CAP_PQ) && !link.session().is_upgraded() {
            pq_upgrade_client(&path_sock, &link).await?;
        }

        link.declare_sizes(hop_sizing.win, tcp_max_wire as u16);
        let udp_max_wire = (tcp_max_wire + mtu::WIRE_OVERHEAD_OVER_UDP).min(udp_max_wire);

        let hop = Arc::new(ActiveHop::new(
            Arc::clone(&link),
            path_sock,
            token,
            remote,
            look_name,
            (udp_max_wire, tcp_max_wire),
            auto_fallback,
        ));

        if auto_fallback {
            link.set_apart(Some(0), true);
            link.declare_carry(CARRY_ALONE | 1);
        } else {
            let num_paths = self.proxy.paths.unwrap_or(1).clamp(1, MAX_PATHS);
            hop.wanted_paths.store(num_paths, Ordering::Release);
        }

        Ok(hop)
    }

    /// Begins a session by a ticket of an earlier one, if there is one: what is sent over it from
    /// now on needs no handshake.
    async fn early_hop(
        &self,
        token: u32,
        sizing_params: sizing::Params,
    ) -> Option<(Arc<ActiveHop>, Duration)> {
        let ticket = self.ticket.lock().take()?;
        if !ticket.is_good() {
            return None;
        }
        let (remote, rtt, look_name) = (ticket.remote, ticket.rtt, ticket.look_name.clone());
        let hop = if ticket.under_tcp {
            let isn = faketcp::syn_isn(&self.psk, unix_now_secs());
            let bind = &self.upstream.bind;
            let conn = ClientConn::connect(remote, bind, isn, SYN_CONNECT_TIMEOUT).await;
            let session = ticket.into_session();
            let (shaper, joined) = match &self.tcp_obfs {
                Some(obfs) => (
                    WireShaper::Obfs(Arc::clone(obfs)),
                    obfs.mode() == ObfsMode::Tls && session.peer_announced(CAP_312),
                ),
                None => (WireShaper::None, false),
            };
            let conn = Arc::new(conn.ok()?);
            let sock = PathSocket::FakeTcp { conn, joined };
            self.hop_over_faketcp(
                sock,
                session,
                shaper,
                rtt,
                token,
                remote,
                look_name,
                sizing_params,
                false,
            )
            .await
        } else {
            let shaper = match (&self.udp_obfs, self.proxy.look) {
                (_, LookMode::Quic) => {
                    WireShaper::QuicShort(Arc::new(ShortHeader::new(&self.psk, true)))
                }
                (Some(obfs), _) => WireShaper::Obfs(Arc::clone(obfs)),
                (None, _) => WireShaper::None,
            };
            let sock = PathSocket::Udp(connect_udp(&self.upstream, remote).ok()?);
            let session = ticket.into_session();
            self.hop_over_udp(
                sock,
                session,
                shaper,
                rtt,
                token,
                remote,
                look_name,
                false,
                sizing_params,
            )
            .await
        };
        Some((hop.ok()?, rtt))
    }

    async fn connect_and_handshake_faketcp(
        &self,
        remote: SocketAddr,
        caps: u64,
        look_name: &str,
        server_key: &str,
    ) -> Result<(Arc<ClientConn>, Session, WireShaper, Duration, bool)> {
        let isn = faketcp::syn_isn(&self.psk, unix_now_secs());
        let conn = Arc::new(
            ClientConn::connect(remote, &self.upstream.bind, isn, SYN_CONNECT_TIMEOUT).await?,
        );
        let first_wait = LOOK_RESEND
            .min(conn.syn_rtt().saturating_mul(2) + Duration::from_millis(20))
            .max(Duration::from_millis(40));

        if self.proxy.look != LookMode::None {
            let one_key = !self.prefers_browser_hello(server_key);
            let returns = self.visited.read().contains(server_key);
            let (sess, rs, rtt) = self
                .handshake_tls_segments(
                    &conn, caps, look_name, server_key, one_key, returns, first_wait,
                )
                .await?;
            let joined = sess.peer_announced(CAP_312);
            return Ok((conn, sess, WireShaper::TlsRecord(Arc::new(rs)), rtt, joined));
        }

        let has_tls_obfs = self
            .tcp_obfs
            .as_ref()
            .is_some_and(|o| o.mode() == ObfsMode::Tls);
        let path_sock = PathSocket::FakeTcp {
            conn: Arc::clone(&conn),
            joined: false,
        };
        let (sess, rtt) = handshake_plain_over(
            &path_sock,
            &self.psk,
            self.tcp_obfs.as_ref(),
            caps,
            first_wait,
        )
        .await?;
        let shaper = match &self.tcp_obfs {
            Some(o) => WireShaper::Obfs(Arc::clone(o)),
            None => WireShaper::None,
        };
        let joined = has_tls_obfs && sess.peer_announced(CAP_312);
        Ok((conn, sess, shaper, rtt, joined))
    }

    async fn handshake_mimic(
        &self,
        socket: &UdpSocket,
        psk: &Psk,
        caps: u64,
        look_name: &str,
        server_key: &str,
        one_key: bool,
    ) -> Result<(Session, ShortHeader, Duration)> {
        let mut dialer =
            MimicDialer::new_with_mode(psk, caps, look_name, Shape::default(), one_key)?;
        let mut buf = vec![0u8; 4096];
        let start = Instant::now();
        let overall_end = tokio::time::Instant::now() + LOOK_TOTAL_TIMEOUT;
        let mut wait = LOOK_RESEND;

        loop {
            let flight = dialer.initial_datagrams()?;
            let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
            BatchSocket::send_batch_async(socket, &refs, None, false).await?;

            let try_deadline = (tokio::time::Instant::now() + wait).min(overall_end);
            loop {
                let rem = try_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let Ok(res) = timeout(rem, recv_udp_resilient(socket, &mut buf)).await else {
                    break;
                };
                let n = res?;
                match dialer.on_datagram(&buf[..n]) {
                    Ok(Some((sess, short_hdr))) => {
                        let rtt = start.elapsed();
                        self.hellos
                            .answered(server_key, sess.peer_announced(CAP_TWO_KEYS));
                        self.visited.write().insert(server_key.to_owned());
                        if let Ok(second) = dialer.second_flight()
                            && !second.is_empty()
                        {
                            let srefs: Vec<&[u8]> = second.iter().map(Vec::as_slice).collect();
                            let _ =
                                BatchSocket::send_batch_async(socket, &srefs, None, false).await;
                        }
                        return Ok((sess, short_hdr, rtt));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return Err(err);
                    }
                }
            }

            if tokio::time::Instant::now() >= overall_end {
                if !one_key {
                    self.hellos.unanswered(server_key);
                }
                bail!("tsubasa QUIC mimic handshake timed out after {LOOK_TOTAL_TIMEOUT:?}");
            }
            wait = (wait * 2).min(Duration::from_millis(2400));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handshake_tls_segments(
        &self,
        conn: &Arc<ClientConn>,
        caps: u64,
        look_name: &str,
        server_key: &str,
        one_key: bool,
        returns: bool,
        first_wait: Duration,
    ) -> Result<(Session, RecordShaper, Duration)> {
        let mut client = SegClient::new(&self.psk, caps, look_name, one_key, returns)?;
        let start = Instant::now();
        let overall_end = tokio::time::Instant::now() + LOOK_TOTAL_TIMEOUT;
        conn.say(&client.hello())?;

        let mut wait = first_wait;
        let mut missing = false;
        let mut buf = vec![0u8; 4096];

        loop {
            let try_deadline = (tokio::time::Instant::now() + wait).min(overall_end);
            loop {
                let rem = try_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let Ok(res) = timeout(rem, conn.recv_datagram(&mut buf)).await else {
                    break;
                };
                let n = res?;
                match client.on_segment(&buf[..n]) {
                    Ok(Some((sess, shaper))) => {
                        let rtt = start.elapsed();
                        self.hellos
                            .answered(server_key, sess.peer_announced(CAP_TWO_KEYS));
                        self.visited.write().insert(server_key.to_owned());
                        conn.arrived();
                        let _ = conn.send_datagram(&client.finished());
                        return Ok((sess, shaper, rtt));
                    }
                    Ok(None) => {
                        if !missing && conn.ahead() {
                            missing = true;
                            break;
                        }
                    }
                    Err(err) => return Err(err),
                }
            }

            if tokio::time::Instant::now() >= overall_end {
                if !one_key {
                    self.hellos.unanswered(server_key);
                }
                bail!("tsubasa TLS mimic handshake timed out after {LOOK_TOTAL_TIMEOUT:?}");
            }
            conn.again(&client.hello())?;
            wait = (wait * 2).min(Duration::from_millis(2400));
        }
    }

    /// Opens `path` of the session of `hop`, which has begun on its first one.
    async fn open_further_path(&self, hop: &ActiveHop, path: u8) -> Result<PathSocket> {
        let remote = hop.remote;
        let session = hop.link.session();
        let join = PathJoin {
            sid: session.id(),
            path,
        };
        let one_key = !session.peer_announced(CAP_TWO_KEYS);
        let caps = self.client_caps();
        let first = hop
            .socket_for_path(0)
            .ok_or_else(|| anyhow::anyhow!("no first path"))?;
        let sock = if let PathSocket::FakeTcp { joined, .. } = first {
            let isn = faketcp::syn_isn(&self.psk, unix_now_secs());
            let bind = &self.upstream.bind;
            let conn = ClientConn::connect(remote, bind, isn, SYN_CONNECT_TIMEOUT).await?;
            let conn = Arc::new(conn);
            if self.proxy.look != LookMode::None {
                handshake_tls_for_path(&conn, &self.psk, caps, &hop.look_name, join, one_key)
                    .await?;
            }
            PathSocket::FakeTcp { conn, joined }
        } else {
            let sock = self.upstream.connect_tunnel_to(remote, UDP_SOCKET_BUFFER)?;
            if remote.is_ipv4() {
                mtu::set_dont_fragment(&sock, false);
            }
            let _ = BatchSocket::enable_gro(&sock);
            if self.proxy.look == LookMode::Quic {
                handshake_mimic_for_path(&sock, &self.psk, caps, &hop.look_name, join, one_key)
                    .await?;
            }
            if remote.is_ipv6() {
                mtu::set_dont_fragment(&sock, true);
            }
            hop.udp_paths.fetch_add(1, Ordering::AcqRel);
            PathSocket::Udp(Arc::new(sock))
        };
        hop.install_path(path, sock.clone(), hop.link.path_shaper(0));
        Ok(sock)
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

        for path_idx in 0..MAX_PATHS {
            if let Some(sock) = hop.sockets[path_idx].read().clone() {
                spawn_path_recv_task(
                    hop,
                    path_idx as u8,
                    sock,
                    stream_conn,
                    port_selector,
                    keepalive,
                );
            }
        }

        let report_hop = Arc::clone(hop);
        let report_conn = Arc::clone(stream_conn);
        let report_task = tokio::spawn(async move {
            let mut report_tick = tokio::time::interval(REPORT_TICK);
            report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    () = report_conn.wait_closed() => break,
                    _ = report_tick.tick() => {
                        if report_hop.link.report_owed()
                            && let Ok(reps) = report_hop.link.seal_owed_reports(Instant::now())
                        {
                            for (path, rep) in reps {
                                report_hop.try_send_on(path, &rep);
                            }
                        }
                    }
                }
            }
        });
        let mut tasks = vec![report_task];
        if hop.calibrate.load(Ordering::Acquire) {
            let (probes, arrived) = mpsc::channel(CALIB_QUEUE);
            *hop.probes.lock() = Some(probes);
            tasks.push(tokio::spawn(run_calibration(
                Arc::clone(hop),
                arrived,
                self.proxy.pmtu,
            )));
        }
        for path in 1..hop.wanted_paths.load(Ordering::Acquire) {
            let helper = self.helper_clone(Arc::clone(&self.path_memory));
            let hop = Arc::clone(hop);
            let stream_conn = Arc::clone(stream_conn);
            let port_selector = Arc::clone(port_selector);
            tasks.push(tokio::spawn(async move {
                // Not all at once: connections of a browser do not begin like that.
                let wait = OsRng.next_u64() % FURTHER_PATH_WITHIN.as_millis() as u64;
                tokio::time::sleep(Duration::from_millis(wait) * path as u32).await;
                let path = path as u8;
                match helper.open_further_path(&hop, path).await {
                    Ok(sock) => {
                        spawn_path_recv_task(
                            &hop,
                            path,
                            sock,
                            &stream_conn,
                            &port_selector,
                            keepalive,
                        );
                    }
                    Err(error) => tracing::warn!(path, %error, "tsubasa: a further path failed"),
                }
            }));
        }
        *hop.tasks.lock() = tasks;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_client_outcome(
    outcome: crate::link::OpenOutcome<'_>,
    recv_link: &Arc<Link>,
    recv_hop: &Arc<ActiveHop>,
    recv_sock: &PathSocket,
    path: u8,
    recv_conn: &Arc<StreamConn>,
    sel: &Arc<PortSelector>,
    primary_port: u16,
    token: u32,
    now: Instant,
) -> Option<Vec<Vec<u8>>> {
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
    let mut probes = None;
    match outcome.event {
        LinkEvent::Stream { token: t, data } if t == token => {
            recv_conn.receive(data);
        }
        LinkEvent::ProbeReq { round, specs } => {
            let mut burst = Vec::new();
            for spec in specs {
                for _ in 0..spec.count {
                    if let Ok(probe) = recv_link.seal_probe_on(
                        outcome.path,
                        round,
                        spec.size as usize,
                        Instant::now(),
                    ) {
                        burst.push(probe);
                    }
                }
            }
            if !burst.is_empty() {
                probes = Some(burst);
            }
        }
        LinkEvent::Keepalive
        | LinkEvent::None
        | LinkEvent::Stream { .. }
        | LinkEvent::Data { .. }
        | LinkEvent::Kem(_) => {}
        LinkEvent::Probe { round, wire_size } => {
            if let Some(probes) = &*recv_hop.probes.lock() {
                let _ = probes.try_send((round, wire_size as u16));
            }
        }
    }
    if outcome.report_due
        && let Ok(Some(rep)) = recv_link.seal_report_on(outcome.path, now)
    {
        if outcome.path == path {
            let _ = recv_sock.try_send(&rep);
        } else {
            recv_hop.try_send_on(outcome.path, &rep);
        }
    }
    probes
}

/// What has been read from a socket and not been opened yet: datagrams that came together, and the
/// size of each.
#[derive(Default)]
struct Backlog {
    q: VecDeque<(Vec<u8>, usize)>,
    bytes: usize,
}

/// More than a connection's window, all that a server may have on its way.
const BACKLOG_MOST: usize = 40 << 20;
/// After so many turns others that receive have theirs.
const BACKLOG_TURN: usize = 16;

impl Backlog {
    fn fill(&mut self, sock: &PathSocket, room: &mut [u8]) {
        let PathSocket::Udp(sock) = sock else {
            return;
        };
        while self.bytes < BACKLOG_MOST
            && let Ok((n, size)) = BatchSocket::try_recv_gro(sock, room)
        {
            self.bytes += n;
            self.q.push_back((room[..n].to_vec(), size));
        }
    }

    fn pop(&mut self) -> Option<(Vec<u8>, usize)> {
        let next = self.q.pop_front()?;
        self.bytes -= next.0.len();
        Some(next)
    }
}

fn spawn_path_recv_task(
    hop: &Arc<ActiveHop>,
    path: u8,
    recv_sock: PathSocket,
    stream_conn: &Arc<StreamConn>,
    port_selector: &Arc<PortSelector>,
    keepalive: Duration,
) {
    let recv_hop = Arc::clone(hop);
    let recv_link = Arc::clone(&hop.link);
    let recv_conn = Arc::clone(stream_conn);
    let sel = Arc::clone(port_selector);
    let primary_port = hop.remote.port();
    let token = hop.token;
    let is_secondary = path > 0;
    let ka_interval = if !keepalive.is_zero() {
        keepalive.min(Duration::from_secs(5))
    } else {
        Duration::ZERO
    };

    let handle = calibox_transport::net::receive_handle().spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut own = Vec::new();
        let mut room = vec![0u8; 65536];
        let mut backlog = Backlog::default();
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
                _ = async {
                    if let Some(t) = ka_tick.as_mut() {
                        t.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Ok(ka) = recv_link.seal_keepalive_on(path, true, Instant::now()) {
                        let _ = recv_sock.try_send(&ka);
                    }
                }
                res = async {
                    match &recv_sock {
                        PathSocket::Udp(sock) => BatchSocket::recv_gro_async(sock, &mut buf).await,
                        PathSocket::FakeTcp { conn, .. } => conn.recv_datagram(&mut buf).await.map(|n| (n, 0)),
                    }
                } => {
                    let Ok((n, seg)) = res else {
                        break;
                    };
                    let mut from = (&mut buf[..n], seg);
                    let mut waiting;
                    let mut turns = 0usize;
                    loop {
                        let (datagrams, seg) = from;
                        let n = datagrams.len();
                        let step = if seg > 0 && seg < n { seg } else { n };
                        for pkt in datagrams.chunks_mut(step.max(1)) {
                            let now = Instant::now();
                            let Ok(outcome) =
                                recv_link.open_packet_on_path(path, pkt, &mut own, now)
                            else {
                                continue;
                            };
                            if let Some(burst) = apply_client_outcome(
                                outcome,
                                &recv_link,
                                &recv_hop,
                                &recv_sock,
                                path,
                                &recv_conn,
                                &sel,
                                primary_port,
                                token,
                                now,
                            ) {
                                let refs: Vec<&[u8]> = burst.iter().map(Vec::as_slice).collect();
                                let _ = recv_sock.send_batch_async(&refs, true).await;
                            }
                        }
                        // What came meanwhile is taken out of the socket before the next is worked
                        // on. A processor that has yet to speed up opens packets more slowly than a
                        // fast line brings them, for a tenth of a second: here they can wait, there
                        // is no room for them in the socket.
                        backlog.fill(&recv_sock, &mut room);
                        let Some(next) = backlog.pop() else {
                            break;
                        };
                        waiting = next;
                        from = (&mut waiting.0[..], waiting.1);
                        turns += 1;
                        if turns.is_multiple_of(BACKLOG_TURN) {
                            tokio::task::yield_now().await;
                            if recv_conn.is_closed() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    if let Some(old) = hop.path_tasks[(path as usize).min(MAX_PATHS - 1)]
        .lock()
        .replace(handle)
    {
        old.abort();
    }
}

/// Sees to it that a connection that began with a ticket goes on if the server does not know the
/// ticket any more, and gets one for the next connection.
async fn run_early_data(
    weak_state: std::sync::Weak<ClientState>,
    helper: Outbound,
    early: Option<Duration>,
) {
    if let Some(rtt) = early
        && let Err(error) = confirm_early(&weak_state, &helper, rtt).await
    {
        tracing::debug!(%error, "tsubasa: no session after early data");
        if let Some(state) = weak_state.upgrade() {
            state.stream_conn.close();
        }
        return;
    }
    loop {
        let Some(asked) = weak_state.upgrade().map(|state| {
            let hop = Arc::clone(&state.active.read());
            (hop, Arc::clone(&state.stream_conn))
        }) else {
            return;
        };
        let (hop, conn) = asked;
        match ask_for_ticket(&helper, &hop, &conn).await {
            Ok(ticket) => *helper.ticket.lock() = ticket,
            Err(error) => tracing::debug!(%error, "tsubasa: no ticket for early data"),
        }
        drop((hop, conn));
        tokio::time::sleep(tickets::RENEW).await;
    }
}

/// Waits until the server answers. It does not if it does not know the ticket, as after a restart.
/// Then the streams go on by a session with a handshake, and it gets what it missed.
async fn confirm_early(
    weak_state: &std::sync::Weak<ClientState>,
    helper: &Outbound,
    rtt: Duration,
) -> Result<()> {
    let began = Instant::now();
    let patience = (rtt * 2).clamp(EARLY_PATIENCE, SILENCE_PATIENCE);
    let mut asked = 0;
    loop {
        let Some(state) = weak_state.upgrade() else {
            return Ok(());
        };
        let hop = Arc::clone(&state.active.read());
        if hop.link.path_rx_packets(0) > 0 {
            return Ok(());
        }
        let waited = began.elapsed();
        if waited >= patience {
            helper.perform_hop(&state).await?;
            state.stream_conn.astray();
            return Ok(());
        }
        // Twice, as the first may get lost.
        if waited >= patience / 2 * asked && asked < 2 {
            asked += 1;
            if let Ok(ask) = hop.link.seal_keepalive_on(0, true, Instant::now()) {
                hop.try_send_on(0, &ask);
            }
        }
        drop((state, hop));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn ask_for_ticket(
    helper: &Outbound,
    hop: &ActiveHop,
    conn: &Arc<StreamConn>,
) -> Result<Option<Ticket>> {
    let under_tcp = match hop.socket_for_path(0) {
        Some(PathSocket::Udp(_)) => false,
        // A connection that looks like TLS has to begin with a hello, and with `auto` the next one
        // is to try UDP first.
        Some(PathSocket::FakeTcp { .. })
            if helper.proxy.look == LookMode::None
                && helper.proxy.transport == Transport::Faketcp =>
        {
            true
        }
        _ => return Ok(None),
    };
    let session = hop.link.session();
    if !session.has_cap(CAP_RESUME) {
        return Ok(None);
    }
    let mut stream = conn.open(tickets::ADDRESS.to_owned()).await?;
    let mut raw = [0u8; TICKET_LEN];
    stream.read_exact(&mut raw).await?;
    Ok(Ticket::new(
        &raw,
        session,
        hop.remote,
        under_tcp,
        hop.look_name.clone(),
        conn.stats().srtt,
    ))
}

/// Goes on by another session where nothing that is sent over UDP is answered any more:
/// a name that a network cuts off, a flow that it lets no more through, a mapping that is
/// gone. What is open stays open.
async fn run_silence_loop(weak_state: std::sync::Weak<ClientState>, helper: Outbound) {
    let mut tick = tokio::time::interval(SILENCE_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut asked = 0usize;
    let mut asked_at = Instant::now();
    let mut rest = SILENCE_REST_MIN;
    let mut not_before = Instant::now();

    loop {
        tick.tick().await;
        let Some(state) = weak_state.upgrade() else {
            break;
        };
        if state.stream_conn.is_closed() {
            break;
        }
        let hop = Arc::clone(&state.active.read());
        let path = hop.link.active_path();
        let now = Instant::now();
        let stats = state.stream_conn.stats();
        let patience = (stats.srtt * 3).clamp(SILENCE_PATIENCE, SILENCE_THRESHOLD);
        if hop.link.is_apart(path)
            || stats.open_streams == 0
            || !hop.link.path_silent(path, now, patience)
        {
            asked = 0;
            continue;
        }

        // Not all that is sent is answered, a report for one: it is asked first.
        let wait = (stats.srtt * 3 / 2).clamp(SILENCE_ASK_WAIT, SILENCE_PATIENCE);
        if asked < SILENCE_ASKS {
            if asked == 0 || now.saturating_duration_since(asked_at) >= wait {
                if let Ok(ka) = hop.link.seal_keepalive_on(path, true, now) {
                    hop.try_send_on(path, &ka);
                }
                asked += 1;
                asked_at = now;
            }
            continue;
        }
        if now.saturating_duration_since(asked_at) < wait || now < not_before {
            continue;
        }
        asked = 0;

        let other = (0..MAX_PATHS as u8).any(|p| {
            p != path
                && hop.link.is_path_active(p)
                && !hop.link.is_apart(p)
                && hop.link.path_rx_packets(p) > 0
                && !hop.link.path_silent(p, now, SILENCE_THRESHOLD)
        });
        if other {
            hop.link.set_path_active(path, false); // until something comes by it again
            continue;
        }

        let lived = hop
            .link
            .quiet_since(path)
            .map_or(Duration::MAX, |at| at.saturating_duration_since(hop.began));
        let doubted = helper.proxy.look == LookMode::Quic && lived < SITE_CUT_WITHIN;
        if doubted {
            helper.sites.suspect(Some(&hop.look_name));
        }
        state
            .port_selector
            .record_outcome(hop.remote.port(), 1.0, false);
        let went_on = helper.perform_hop(&state).await;
        helper.sites.suspect(None);
        match went_on {
            Ok(()) => {
                state.stream_conn.astray();
                if doubted {
                    helper.sites.refuse(&hop.look_name);
                }
                rest = SILENCE_REST_MIN;
                not_before = Instant::now();
                tracing::info!(
                    after_ms = lived.as_millis() as u64,
                    "tsubasa: the server did not answer any more; went on by another session"
                );
            }
            Err(error) => {
                not_before = Instant::now() + rest;
                rest = (rest * 2).min(SILENCE_REST_MAX);
                tracing::debug!(%error, "tsubasa: no other session to go on by yet");
            }
        }
    }
}

async fn run_autowire_loop(
    weak_state: std::sync::Weak<ClientState>,
    helper: Arc<Outbound>,
    keepalive: Duration,
) {
    let mut tick = tokio::time::interval(AUTO_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;

    let mut current_sid: Option<u32> = None;
    let mut aw = AutoWire::new();
    let mut last_tick = Instant::now();

    loop {
        tick.tick().await;
        let Some(state) = weak_state.upgrade() else {
            break;
        };
        if state.stream_conn.is_closed() {
            break;
        }
        let hop = Arc::clone(&state.active.read());
        let sid = hop.link.session().id();
        let now = Instant::now();

        if current_sid != Some(sid) {
            current_sid = Some(sid);
            aw = if hop.started_on_faketcp {
                AutoWire::new_started_on_faketcp()
            } else {
                AutoWire::new()
            };
            last_tick = now;
        }

        // If the session started on FakeTCP because UDP failed at startup, periodically probe UDP
        // on path 1 so `in.back` fires as soon as UDP recovers.
        if aw.is_dead_fallback()
            && !hop.link.is_path_active(1)
            && !hop.probing_udp.load(Ordering::Acquire)
        {
            let probe_hop = Arc::clone(&hop);
            let probe_helper = Arc::clone(&helper);
            let probe_conn = Arc::clone(&state.stream_conn);
            let probe_sel = Arc::clone(&state.port_selector);
            tokio::spawn(async move {
                open_udp_return_probe(
                    &probe_helper,
                    &probe_hop,
                    &probe_conn,
                    &probe_sel,
                    keepalive,
                )
                .await;
            });
        }

        let stats = state.stream_conn.stats();
        let streams = stats.delivered_bytes + stats.bytes_sent;
        let bytes = hop.link.total_rx_bytes() + streams;

        let mut udp = false;
        let mut tcp = false;
        let mut udp_gone = false;
        let mut tcp_gone = false;
        let mut rtt = stats.srtt;
        let mut lossy = false;

        for idx in 0..MAX_PATHS {
            let p = idx as u8;
            if !hop.link.is_path_active(p) {
                continue;
            }
            let silent = hop.link.path_silent(p, now, SILENCE_THRESHOLD);
            let recv_pkts = hop.link.path_rx_packets(p);
            let est = hop.link.path_estimator(p);
            rtt = rtt.max(est.last_rtt());
            let (loss, known) = est.loss();
            if known && loss >= 0.02 {
                lossy = true;
            }
            if hop.link.is_apart(p) {
                tcp = !silent && recv_pkts > 0;
                tcp_gone = silent;
            } else {
                udp = udp || (!silent && recv_pkts > 0);
                udp_gone = udp_gone || silent;
            }
        }

        let (silent, probe_up, back) = if aw.is_faketcp() {
            (tcp_gone, tcp, udp)
        } else {
            (udp_gone && !udp, tcp, false)
        };

        let took = now.saturating_duration_since(last_tick);
        last_tick = now;

        let act = aw.step(AutoIn {
            bytes,
            streams,
            took,
            rtt,
            lossy,
            silent,
            back,
            probe_up,
        });

        match act {
            AutoAct::None => {}
            AutoAct::StartProbe => {
                if !probe_up
                    && hop
                        .probing_tcp
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    let probe_hop = Arc::clone(&hop);
                    let probe_helper = Arc::clone(&helper);
                    let probe_conn = Arc::clone(&state.stream_conn);
                    let probe_sel = Arc::clone(&state.port_selector);
                    tokio::spawn(async move {
                        let _ = open_under_tcp_probe(
                            &probe_helper,
                            &probe_hop,
                            &probe_conn,
                            &probe_sel,
                            keepalive,
                        )
                        .await;
                        probe_hop.probing_tcp.store(false, Ordering::Release);
                    });
                }
            }
            AutoAct::StopProbe => {
                if !aw.is_faketcp()
                    && let Some(ap) = hop.link.apart_path()
                {
                    hop.close_path(ap);
                    hop.link.set_apart(None, false);
                    hop.apply_wire_mtu(false);
                }
            }
            AutoAct::ToFakeTcp | AutoAct::ToUdp => {
                let use_fake = act == AutoAct::ToFakeTcp;
                hop.link.set_alone(use_fake);
                hop.apply_wire_mtu(use_fake);
                let count = hop.udp_paths.load(Ordering::Acquire).max(1);
                let carry_byte = if use_fake { CARRY_ALONE | count } else { count };
                hop.link.declare_carry(carry_byte);
                hop.send_immediate_report();
                tracing::info!(
                    wire = if use_fake { "faketcp" } else { "udp" },
                    phase = ?aw.phase(),
                    "tsubasa: transport=auto switched active wire"
                );
            }
        }
    }
}

async fn commit_tcp_probe_after_setup<F, Fut>(
    hop: &Arc<ActiveHop>,
    tcp_path: u8,
    setup: F,
) -> Result<PathSocket>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(PathSocket, WireShaper)>>,
{
    let (sock, shaper) = setup().await?;
    hop.install_path(tcp_path, sock.clone(), shaper);
    hop.link.set_apart(Some(tcp_path), false);
    hop.apply_wire_mtu(true);
    Ok(sock)
}

async fn open_under_tcp_probe(
    helper: &Outbound,
    hop: &Arc<ActiveHop>,
    stream_conn: &Arc<StreamConn>,
    port_selector: &Arc<PortSelector>,
    keepalive: Duration,
) -> Result<()> {
    // Those below are for the further UDP paths, which may still be opening.
    let wanted = hop.wanted_paths.load(Ordering::Acquire) as u8;
    let spare = || (wanted..MAX_PATHS as u8).find(|&p| !hop.link.is_path_active(p));
    let Some(tcp_path) = hop.link.apart_path().or_else(spare) else {
        return Ok(());
    };

    let sock = commit_tcp_probe_after_setup(hop, tcp_path, || async {
        let isn = faketcp::syn_isn(&helper.psk, unix_now_secs());
        let conn = Arc::new(
            ClientConn::connect(hop.remote, &helper.upstream.bind, isn, SYN_CONNECT_TIMEOUT)
                .await?,
        );

        let peer_two_keys = hop.link.session().peer_announced(CAP_TWO_KEYS);
        let peer_cap_312 = hop.link.session().peer_announced(CAP_312);
        let (shaper, joined) = if helper.proxy.look != LookMode::None {
            let look_name = &hop.look_name;
            let join = PathJoin {
                sid: hop.link.session().id(),
                path: tcp_path,
            };
            handshake_tls_for_path(
                &conn,
                &helper.psk,
                helper.client_caps(),
                look_name,
                join,
                !peer_two_keys,
            )
            .await?;
            (
                WireShaper::TlsRecord(Arc::new(RecordShaper::new(&helper.psk))),
                peer_cap_312,
            )
        } else if let Some(obfs) = &helper.tcp_obfs {
            let joined = obfs.mode() == ObfsMode::Tls && peer_cap_312;
            (WireShaper::Obfs(Arc::clone(obfs)), joined)
        } else {
            (WireShaper::None, false)
        };

        Ok((PathSocket::FakeTcp { conn, joined }, shaper))
    })
    .await?;

    spawn_path_recv_task(
        hop,
        tcp_path,
        sock.clone(),
        stream_conn,
        port_selector,
        keepalive,
    );
    if let Ok(ka) = hop.link.seal_keepalive_on(tcp_path, true, Instant::now()) {
        let _ = sock.try_send(&ka);
    }
    Ok(())
}

async fn verify_and_install_udp_return_probe(
    hop: &Arc<ActiveHop>,
    udp_path: u8,
    candidate: (Arc<UdpSocket>, WireShaper),
    stream_conn: &Arc<StreamConn>,
    port_selector: &Arc<PortSelector>,
    keepalive: Duration,
    reply_wait: Duration,
) -> bool {
    let (sock, shaper) = candidate;
    hop.link.set_path_shaper(udp_path, shaper.clone());
    let path_sock = PathSocket::Udp(Arc::clone(&sock));
    let mut buf = vec![0u8; 65536];

    for _ in 0..2 {
        let Ok(ka) = hop.link.seal_keepalive_on(udp_path, true, Instant::now()) else {
            return false;
        };
        if sock.send(&ka).await.is_err() {
            return false;
        }
        let deadline = tokio::time::Instant::now() + reply_wait;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(Ok(n)) = timeout(rem, recv_udp_resilient(&sock, &mut buf)).await else {
                break;
            };
            let now = Instant::now();
            let mut own = Vec::new();
            let Ok(outcome) = hop
                .link
                .open_packet_on_path(udp_path, &mut buf[..n], &mut own, now)
            else {
                continue;
            };
            if outcome.path != udp_path {
                continue;
            }
            hop.install_path(udp_path, path_sock.clone(), shaper);
            hop.udp_paths.store(1, Ordering::Release);
            if let Some(burst) = apply_client_outcome(
                outcome,
                &hop.link,
                hop,
                &path_sock,
                udp_path,
                stream_conn,
                port_selector,
                hop.remote.port(),
                hop.token,
                now,
            ) {
                let refs: Vec<&[u8]> = burst.iter().map(Vec::as_slice).collect();
                let _ = path_sock.send_batch_async(&refs, true).await;
            }
            spawn_path_recv_task(
                hop,
                udp_path,
                path_sock,
                stream_conn,
                port_selector,
                keepalive,
            );
            return true;
        }
    }
    false
}

async fn open_udp_return_probe(
    helper: &Outbound,
    hop: &Arc<ActiveHop>,
    stream_conn: &Arc<StreamConn>,
    port_selector: &Arc<PortSelector>,
    keepalive: Duration,
) {
    let Some(_probe_guard) = ProbeFlagGuard::try_enter(&hop.probing_udp) else {
        return;
    };
    let udp_path = 1u8;
    if hop.link.is_path_active(udp_path) {
        return;
    }
    let Ok(sock) = helper
        .upstream
        .connect_tunnel_to(hop.remote, UDP_SOCKET_BUFFER)
    else {
        return;
    };
    if hop.remote.is_ipv4() {
        mtu::set_dont_fragment(&sock, false);
    }
    let _ = BatchSocket::enable_gro(&sock);
    let sock = Arc::new(sock);

    let shaper = if helper.proxy.look == LookMode::Quic {
        let look_name = &hop.look_name;
        let join = PathJoin {
            sid: hop.link.session().id(),
            path: udp_path,
        };
        let one_key = !hop.link.session().peer_announced(CAP_TWO_KEYS);
        if handshake_mimic_for_path(
            &sock,
            &helper.psk,
            helper.client_caps(),
            look_name,
            join,
            one_key,
        )
        .await
        .is_err()
        {
            return;
        }
        WireShaper::QuicShort(Arc::new(ShortHeader::new(&helper.psk, true)))
    } else if let Some(obfs) = &helper.udp_obfs {
        WireShaper::Obfs(Arc::clone(obfs))
    } else {
        WireShaper::None
    };

    if hop.remote.is_ipv6() {
        mtu::set_dont_fragment(&sock, true);
    }
    let _ = verify_and_install_udp_return_probe(
        hop,
        udp_path,
        (sock, shaper),
        stream_conn,
        port_selector,
        keepalive,
        UDP_PROBE_REPLY_WAIT,
    )
    .await;
}

async fn handshake_plain_over(
    socket: &PathSocket,
    psk: &Psk,
    obfs: Option<&Arc<Obfuscator>>,
    caps: u64,
    first_wait: Duration,
) -> Result<(Session, Duration)> {
    let mut buf = vec![0u8; 2048];
    let mut last_err: Option<anyhow::Error> = None;
    let mut wait = first_wait;

    for _ in 0..HANDSHAKE_TRIES {
        let init = client_hello(psk, caps)?;
        let wire = match obfs {
            Some(o) => o.wrap(&init.bytes),
            None => init.bytes,
        };
        let sent_at = Instant::now();
        socket.send_async(&wire).await?;
        let mut hs_state = Some(init.state);

        let deadline = tokio::time::Instant::now() + wait;
        while hs_state.is_some() {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(res) = timeout(rem, socket.recv_one(&mut buf)).await else {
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
        wait = (wait * 2).min(HANDSHAKE_TRY_TIMEOUT);
    }

    match last_err {
        Some(err) => bail!("tsubasa handshake failed: {err}"),
        None => bail!("tsubasa handshake timed out after {HANDSHAKE_TRIES} attempts"),
    }
}

async fn handshake_mimic_for_path(
    socket: &UdpSocket,
    psk: &Psk,
    caps: u64,
    look_name: &str,
    join: PathJoin,
    one_key: bool,
) -> Result<()> {
    let mut dialer =
        MimicDialer::new_for_path_with_mode(psk, caps, look_name, Shape::default(), join, one_key)?;
    let mut buf = vec![0u8; 4096];
    let mut wait = LOOK_RESEND;

    for _ in 0..3 {
        let flight = dialer.initial_datagrams()?;
        let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
        BatchSocket::send_batch_async(socket, &refs, None, false).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(res) = timeout(rem, recv_udp_resilient(socket, &mut buf)).await else {
                break;
            };
            let n = res?;
            if matches!(dialer.on_datagram_path(&buf[..n]), Ok(true)) {
                if let Ok(second) = dialer.second_flight()
                    && !second.is_empty()
                {
                    let srefs: Vec<&[u8]> = second.iter().map(Vec::as_slice).collect();
                    let _ = BatchSocket::send_batch_async(socket, &srefs, None, false).await;
                }
                return Ok(());
            }
        }
        wait *= 2;
    }

    bail!("tsubasa QUIC mimic path-join timed out")
}

async fn handshake_tls_for_path(
    conn: &Arc<ClientConn>,
    psk: &Psk,
    caps: u64,
    look_name: &str,
    join: PathJoin,
    one_key: bool,
) -> Result<()> {
    let mut client = SegClient::new_for_path(psk, caps, look_name, join, one_key)?;
    let mut buf = vec![0u8; 4096];
    let mut wait = LOOK_RESEND
        .min(conn.syn_rtt().saturating_mul(2) + Duration::from_millis(20))
        .max(Duration::from_millis(40));
    let mut missing = false;
    conn.say(&client.hello())?;

    for _ in 0..3 {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok(res) = timeout(rem, conn.recv_datagram(&mut buf)).await else {
                break;
            };
            let n = res?;
            if matches!(client.on_segment_path(&buf[..n]), Ok(true)) {
                conn.arrived();
                let _ = conn.send_datagram(&client.finished());
                return Ok(());
            }
            if !missing && conn.ahead() {
                missing = true;
                break;
            }
        }
        conn.again(&client.hello())?;
        wait = (wait * 2).min(Duration::from_millis(1200));
    }

    bail!("tsubasa TLS mimic path-join timed out")
}

async fn pq_upgrade_client(socket: &PathSocket, link: &Link) -> Result<()> {
    let mut init = PqInitiator::new(Arc::clone(link.session()))?;
    let mut initial_burst = Vec::new();
    for frame in init.initial_frames() {
        initial_burst.push(link.seal_kem(&frame, Instant::now())?);
    }
    if !initial_burst.is_empty() {
        let refs: Vec<&[u8]> = initial_burst.iter().map(Vec::as_slice).collect();
        let _ = socket.send_batch_async(&refs, true).await;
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
                    let _ = socket.send_batch_async(&refs, true).await;
                }
            }
            res = timeout(rem, socket.recv_one(&mut buf)) => {
                let Ok(Ok(n)) = res else {
                    continue;
                };
                let mut own = Vec::new();
                if let Ok(outcome) = link.open_packet(&mut buf[..n], &mut own, Instant::now())
                    && let LinkEvent::Kem(kf) = outcome.event
                    && init.on_frame(&kf)?
                {
                    if init.should_confirm_upgrade()
                        && let Ok(confirm) = link.seal_empty(Instant::now())
                    {
                        let _ = socket.send_async(&confirm).await;
                    }
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Finds out which sizes the path takes, while the session is in use.
async fn run_calibration(
    hop: Arc<ActiveHop>,
    mut arrived: mpsc::Receiver<(u32, u16)>,
    discover_pmtu: bool,
) {
    let mut cal = Calibrator::new(hop.link.sizing().max_wire, discover_pmtu);
    while let Some((round, specs)) = cal.next_batch() {
        let now = Instant::now();
        if let Ok(req) = hop.link.seal_probe_req_on(0, round, &specs, now) {
            hop.try_send_on(0, &req);
        }
        let end = tokio::time::Instant::now() + CALIB_ROUND_TIMEOUT;
        while let Ok(Some((round, size))) = tokio::time::timeout_at(end, arrived.recv()).await {
            cal.record_probe(round, size);
        }
        if cal.finish_round(round) {
            break;
        }
    }
    hop.probes.lock().take();
    let (win, max_wire) = cal.result();
    if max_wire > 0 {
        hop.calibrated(win, max_wire);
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
        let target = flow.target.to_string();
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
        if !self.proxy.allow_udp {
            return Ok(None);
        }
        let target = format!("{UDP_PREFIX}{}", flow.target);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ReplayCache;

    fn make_link_pair() -> (Arc<Link>, Arc<Link>) {
        let psk = Psk::from_raw([0x42; 32]);
        let caps = CAP_STREAM | CAP_DATAGRAM | CAP_CARRY;
        let init = client_hello(&psk, caps).unwrap();
        let cache = ReplayCache::new();
        let (resp, srv_sess) = cache.accept_init(&psk, &init.bytes, caps).unwrap();
        let cli_sess = init.state.finish(&resp).unwrap();
        let params = crate::link::default_sizing(1400, 0);
        (
            Arc::new(Link::new_with_shaper(
                Arc::new(cli_sess),
                WireShaper::None,
                1400,
                params,
            )),
            Arc::new(Link::new_with_shaper(
                Arc::new(srv_sess),
                WireShaper::None,
                1400,
                params,
            )),
        )
    }

    struct Refuses;

    #[async_trait]
    impl Handler for Refuses {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            bail!("not in this test")
        }
    }

    /// Carries datagrams of up to `most` bytes to `server` and back, each way taking `delay`.
    async fn long_path(server: SocketAddr, delay: Duration, most: usize) -> SocketAddr {
        let near = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = near.local_addr().unwrap();
        tokio::spawn(async move {
            let mut flows = std::collections::HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let (n, from) = near.recv_from(&mut buf).await.unwrap();
                if !flows.contains_key(&from) {
                    let far = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    far.connect(server).await.unwrap();
                    flows.insert(from, Arc::clone(&far));
                    let near = Arc::clone(&near);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        while let Ok(n) = far.recv(&mut buf).await {
                            let (near, packet) = (Arc::clone(&near), buf[..n].to_vec());
                            tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                if packet.len() <= most {
                                    let _ = near.send_to(&packet, from).await;
                                }
                            });
                        }
                    });
                }
                let (far, packet) = (Arc::clone(&flows[&from]), buf[..n].to_vec());
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = far.send(&packet).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_long_path_is_calibrated_and_gets_its_further_paths_behind_the_session() {
        const MOST: usize = 1300;
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen = port.local_addr().unwrap();
        drop(port);
        let inbound = crate::Inbound {
            password: Some("long-path".into()),
            look: LookMode::Quic,
            ..Default::default()
        };
        let server = crate::prepare(listen, "in".into(), inbound, Arc::new(Refuses)).unwrap();
        tokio::spawn(server);
        let addr = long_path(listen, Duration::from_millis(120), MOST).await;

        let outbound = Outbound::new(Proxy {
            server: addr.ip().to_string(),
            port: addr.port(),
            password: "long-path".into(),
            look: LookMode::Quic,
            look_name: Some("www.example.com".into()),
            paths: Some(3),
            calibrate: true,
            pmtu: true,
            ..Default::default()
        })
        .unwrap();
        let state = outbound.ensure_connected().await.unwrap();
        let hop = Arc::clone(&state.active.read());
        assert!(
            hop.probes.lock().is_some(),
            "the session waited for calibration"
        );
        assert!(
            !hop.link.is_path_active(2),
            "the session waited for its paths"
        );

        let done = async {
            while hop.probes.lock().is_some() || (0..3).any(|p| hop.link.path_rx_packets(p) == 0) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(30), done).await.unwrap();
        let found = hop.link.sizing().effective_max_wire();
        assert!((1152..=MOST).contains(&found), "{found}");
    }

    fn make_dummy_stream_conn(link: &Arc<Link>) -> Arc<StreamConn> {
        let path_link = Arc::clone(link);
        StreamConn::new(StreamConfig {
            client: true,
            send: Arc::new(|_, _| Ok(())),
            overhead: 64,
            path: Arc::new(move || path_link.steady()),
            reporting: None,
            max_packet: Arc::new(|| 1200),
            peer_reads: Arc::new(PeerReads::default),
            stream_window: 0,
            conn_window: 0,
            send_buffer: 0,
            max_ack_delay: Duration::ZERO,
            max_streams: 0,
            reserve: None,
            tail_repair: false,
            idle_timeout: Duration::from_secs(60),
            keepalive: Duration::ZERO,
            resume: None,
        })
    }

    #[tokio::test]
    async fn udp_return_probe_blocks_reentry_and_requires_authenticated_peer_reply() {
        let (cli_link, srv_link) = make_link_pair();
        cli_link.set_apart(Some(0), true);
        let base_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let remote = srv_udp.local_addr().unwrap();

        let hop = Arc::new(ActiveHop::new(
            Arc::clone(&cli_link),
            PathSocket::Udp(base_udp),
            7,
            remote,
            "127.0.0.1".to_owned(),
            (1400, 1388),
            true,
        ));
        let stream_conn = make_dummy_stream_conn(&cli_link);
        let port_selector = Arc::new(PortSelector::new(vec![remote.port()]));

        // Non-reentrancy guard blocks overlapping probe tasks.
        let g1 = ProbeFlagGuard::try_enter(&hop.probing_udp);
        assert!(g1.is_some());
        assert!(ProbeFlagGuard::try_enter(&hop.probing_udp).is_none());
        drop(g1);

        // Silent / unauthenticated UDP path must NOT be marked active.
        let probe_dead = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        probe_dead.connect(remote).await.unwrap();
        let peer_addr = probe_dead.local_addr().unwrap();
        let _ = srv_udp.send_to(b"unauthenticated-noise", peer_addr).await;
        let ok_dead = verify_and_install_udp_return_probe(
            &hop,
            1,
            (probe_dead, WireShaper::None),
            &stream_conn,
            &port_selector,
            Duration::ZERO,
            Duration::from_millis(25),
        )
        .await;
        assert!(!ok_dead);
        assert!(!hop.link.is_path_active(1));
        assert!(hop.socket_for_path(1).is_none());
        assert_eq!(hop.udp_paths.load(Ordering::Acquire), 0);

        // Drain the two keepalive datagrams sent during the dead probe.
        let mut drain_buf = [0u8; 2048];
        while srv_udp.try_recv_from(&mut drain_buf).is_ok() {}

        // Live server replies on path 1 -> probe activates path 1 only after authenticated reply.
        let probe_live = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        probe_live.connect(remote).await.unwrap();
        let srv_responder = {
            let srv_udp = Arc::clone(&srv_udp);
            let srv_link = Arc::clone(&srv_link);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let (n, from) = srv_udp.recv_from(&mut buf).await.unwrap();
                let now = Instant::now();
                let mut own = Vec::new();
                let out = srv_link
                    .open_packet_on_path(1, &mut buf[..n], &mut own, now)
                    .unwrap();
                assert_eq!(out.path, 1);
                let rep = srv_link.seal_report_on(out.path, now).unwrap().unwrap();
                srv_udp.send_to(&rep, from).await.unwrap();
            })
        };

        let ok_live = verify_and_install_udp_return_probe(
            &hop,
            1,
            (probe_live, WireShaper::None),
            &stream_conn,
            &port_selector,
            Duration::ZERO,
            Duration::from_millis(200),
        )
        .await;
        srv_responder.await.unwrap();
        assert!(ok_live);
        assert!(hop.link.is_path_active(1));
        assert!(hop.socket_for_path(1).is_some());
        assert_eq!(hop.udp_paths.load(Ordering::Acquire), 1);
        assert!(hop.link.path_rx_packets(1) >= 1);
    }

    #[tokio::test]
    async fn under_tcp_probe_defers_apart_and_mtu_until_handshake_succeeds_and_never_falls_back_cross_wire()
     {
        let (cli_link, _srv_link) = make_link_pair();
        let udp0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let remote = udp0.local_addr().unwrap();

        let hop = Arc::new(ActiveHop::new(
            Arc::clone(&cli_link),
            PathSocket::Udp(Arc::clone(&udp0)),
            11,
            remote,
            "127.0.0.1".to_owned(),
            (1400, 1388),
            false,
        ));

        // Cross-wire fallback removed: uninstalled path 1 returns None instead of UDP path 0.
        assert!(hop.socket_for_path(1).is_none());
        assert_eq!(hop.link.sizing().max_wire, 1400);
        assert_eq!(hop.link.apart_path(), None);

        // Failing setup (connect or handshake error) leaves apart_path and MTU untouched.
        let fail_res = commit_tcp_probe_after_setup(&hop, 1, || async {
            assert_eq!(hop.link.apart_path(), None);
            assert_eq!(hop.link.sizing().max_wire, 1400);
            Err(anyhow::anyhow!("simulated FakeTCP handshake timeout"))
        })
        .await;
        assert!(fail_res.is_err());
        assert_eq!(hop.link.apart_path(), None);
        assert_eq!(hop.link.sizing().max_wire, 1400);
        assert!(!hop.link.report_owed());

        // Succeeding setup installs path 1 first, then sets apart_path and reduces MTU.
        let extra_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let ok_res = commit_tcp_probe_after_setup(&hop, 1, || async {
            assert_eq!(hop.link.apart_path(), None);
            assert_eq!(hop.link.sizing().max_wire, 1400);
            Ok((PathSocket::Udp(extra_sock), WireShaper::None))
        })
        .await;
        assert!(ok_res.is_ok());
        assert_eq!(hop.link.apart_path(), Some(1));
        assert_eq!(hop.link.sizing().max_wire, 1388);
        assert!(hop.socket_for_path(1).is_some());
    }
}
