// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! UDP inbound server for `calibox-tsubasa`.
//!
//! Supports plain, AES-CTR obfuscation (with prefix modes), QUIC mimicry (`look: quic`)
//! with optional `look_site` active-probe relaying, two-step in-session ML-KEM-768 upgrade,
//! multi-port listeners (`ports` + `FIELD_PORTS`), Linux `SO_REUSEPORT` multi-worker loops
//! (`workers`) with best-effort UDP GRO, `PathMemory` Careful Resume caching, `PROBEREQ`
//! calibration replies, carry-relay ingress (`carry_listen` / `carry_password`), and
//! periodic scorecard logging.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use calibox_transport::{Flow, Handler, Ingress};
use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::crypto::{
    CAP_CARRY, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, DATA_OVERHEAD, HANDSHAKE_MIN_LEN, Psk,
    ReplayCache, is_handshake_init, peek_session_id,
};
use crate::link::{
    DEFAULT_MAX_UDP_PAYLOAD, Link, LinkEvent, OpenOutcome, PqServerExchange, STREAM_HDR,
    WireShaper, make_rate_reserve, parse_host_port,
};
use crate::mimic::{MimicAcceptor, MimicError, MimicOutcome, ProbeRelay, Shape, ShortHeader};
use crate::obfs::{OVERHEAD as OBFS_OVERHEAD, Obfuscator};
use crate::pathmemory::PathMemory;
use crate::ports::{BatchSocket, bind_udp_reuseport, parse_port_range};
use crate::sizing::{self, Window, WindowSpec};
use crate::stream::{Config as StreamConfig, ReserveFn, StreamConn, TsubasaStream};
use crate::{Inbound, LookMode};

const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_SESSION_IDLE: Duration = Duration::from_secs(180);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(15);
const REPORT_TICK: Duration = Duration::from_millis(20);
const PATH_MEMORY_SAVE_INTERVAL: Duration = Duration::from_secs(5);
const UDP_PREFIX: &str = "udp:";

const RESET_DIAL_FAILED: u8 = 1;
const RESET_TARGET: u8 = 3;

pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler)?.await
}

pub fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send> {
    prepare_with_interface(listen, name, config, None, handler)
}

pub fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    config.check()?;
    let max_rate_bps = config.max_rate_bps()?;
    let creds = config.credentials();
    let mut psks = Vec::with_capacity(creds.len());
    let mut obfs_list = Vec::new();
    let mut short_headers = Vec::new();
    let prefix_mode = config.obfs_prefix.to_mode();

    for (_user_name, pw) in &creds {
        let psk = Psk::derive(pw)?;
        if config.look == LookMode::Quic {
            short_headers.push(Arc::new(ShortHeader::new(&psk, false)));
        } else if config.obfs {
            obfs_list.push(Arc::new(Obfuscator::with_mode(&psk, prefix_mode)));
        }
        psks.push(psk);
    }

    let carry_cfg = match (&config.carry_listen, &config.carry_password) {
        (Some(addr_raw), Some(pw)) => {
            let carry_addr = resolve_carry_listen_addr(addr_raw)?;
            let carry_psk = Arc::new(Psk::derive(pw)?);
            let carry_obfs = (config.obfs && config.look != LookMode::Quic)
                .then(|| Arc::new(Obfuscator::with_mode(&carry_psk, prefix_mode)));
            let std_sock = calibox_transport::net::std_udp_listener_with_interface(
                carry_addr, true, interface,
            )
            .with_context(|| format!("binding tsubasa carry UDP {}", carry_addr))?;
            calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
            BatchSocket::enable_gro(&std_sock);
            let carry_sock = Arc::new(UdpSocket::from_std(std_sock)?);
            Some((carry_sock, carry_psk, carry_obfs))
        }
        _ => None,
    };

    // Build port list (always includes listen.port()).
    let mut ports = vec![listen.port()];
    if let Some(spec) = &config.ports {
        for p in parse_port_range(spec)? {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }

    #[cfg(target_os = "linux")]
    let workers = config.workers.unwrap_or(1).max(1);
    #[cfg(not(target_os = "linux"))]
    let workers = 1usize;

    let mut sockets = Vec::with_capacity(ports.len() * workers);
    for &port in &ports {
        let addr = SocketAddr::new(listen.ip(), port);
        for _ in 0..workers {
            let std_sock = if workers > 1 {
                bind_udp_reuseport(addr, interface, true)
                    .with_context(|| format!("binding tsubasa reuseport UDP port {port}"))?
            } else {
                calibox_transport::net::std_udp_listener_with_interface(addr, true, interface)
                    .with_context(|| format!("binding tsubasa UDP port {port}"))?
            };
            calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
            BatchSocket::enable_gro(&std_sock);
            sockets.push(Arc::new(UdpSocket::from_std(std_sock)?));
        }
    }

    Ok(run(
        sockets,
        ports,
        name,
        config,
        Arc::new(psks),
        Arc::new(obfs_list),
        Arc::new(short_headers),
        carry_cfg,
        max_rate_bps,
        handler,
    ))
}

fn resolve_carry_listen_addr(raw: &str) -> Result<SocketAddr> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let (host, port) = parse_host_port(raw)?;
    let ip: IpAddr = host
        .parse()
        .with_context(|| format!("carry-listen must be an IP:port address, got {raw:?}"))?;
    Ok(SocketAddr::new(ip, port))
}

struct CarrySession {
    link: Arc<Link>,
    peer: RwLock<SocketAddr>,
    pq_exchange: Mutex<Option<PqServerExchange>>,
    last_seen: RwLock<Instant>,
    seq: AtomicU32,
}

impl CarrySession {
    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }
}

#[derive(Clone)]
enum ReplyTarget {
    Direct {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
    },
    Carry {
        socket: Arc<UdpSocket>,
        session: Arc<CarrySession>,
    },
}

impl ReplyTarget {
    fn send(&self, data: &[u8]) {
        match self {
            Self::Direct { socket, peer } => {
                let _ = socket.try_send_to(data, *peer);
            }
            Self::Carry { socket, session } => {
                if !session.link.is_ready() {
                    return;
                }
                let now = Instant::now();
                let dest = *session.peer.read();
                if session.link.session().has_cap(CAP_CARRY)
                    && let Ok(wire) = session.link.seal_stream(0, data, false, now)
                {
                    let _ = socket.try_send_to(&wire, dest);
                    return;
                }
                let seq = session.next_seq();
                // Prepend 2-byte BE channel ID matching Go `relay/carry.go` (`carryHdr = 2`).
                let mut carried = Vec::with_capacity(2 + data.len());
                carried.extend_from_slice(&0u16.to_be_bytes());
                carried.extend_from_slice(data);
                if let Ok(wire) = session.link.seal_data(0, seq, &carried, now) {
                    let _ = socket.try_send_to(&wire, dest);
                }
            }
        }
    }

    fn send_batch(&self, pkts: &[Vec<u8>]) {
        if pkts.is_empty() {
            return;
        }
        match self {
            Self::Direct { socket, peer } => {
                let refs: Vec<&[u8]> = pkts.iter().map(Vec::as_slice).collect();
                let s = Arc::clone(socket);
                let p = *peer;
                if s.try_send_to(refs[0], p).is_ok() {
                    if refs.len() > 1 {
                        let tail: Vec<Vec<u8>> = pkts[1..].to_vec();
                        tokio::spawn(async move {
                            let tre: Vec<&[u8]> = tail.iter().map(Vec::as_slice).collect();
                            let _ = BatchSocket::send_batch_async(&s, &tre, Some(p), true).await;
                        });
                    }
                } else {
                    let owned = pkts.to_vec();
                    tokio::spawn(async move {
                        let ore: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
                        let _ = BatchSocket::send_batch_async(&s, &ore, Some(p), true).await;
                    });
                }
            }
            Self::Carry { .. } => {
                for p in pkts {
                    self.send(p);
                }
            }
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Direct { peer, .. } => *peer,
            Self::Carry { session, .. } => *session.peer.read(),
        }
    }
}

struct ServerSession {
    user_idx: usize,
    link: Arc<Link>,
    reply: RwLock<ReplyTarget>,
    pq_exchange: Mutex<Option<PqServerExchange>>,
    last_seen: RwLock<Instant>,
}

struct ServerStreamConn {
    conn: Arc<StreamConn>,
    cur: Arc<RwLock<Arc<ServerSession>>>,
    user_idx: usize,
    source_ip: IpAddr,
    resume_level: Option<usize>,
}

type StreamMap = Arc<RwLock<HashMap<(usize, u32), Arc<ServerStreamConn>>>>;

struct ServerState {
    name: String,
    config: Inbound,
    psks: Arc<Vec<Psk>>,
    obfs_list: Arc<Vec<Arc<Obfuscator>>>,
    short_headers: Arc<Vec<Arc<ShortHeader>>>,
    mimic_acceptor: Option<Arc<MimicAcceptor>>,
    probe_relay: Option<Arc<ProbeRelay>>,
    replay_cache: ReplayCache,
    sessions: RwLock<HashMap<u32, Arc<ServerSession>>>,
    stream_conns: StreamMap,
    path_memory: Arc<PathMemory>,
    handler: Arc<dyn Handler>,
    shared_reserve: Option<ReserveFn>,
    idle_timeout: Duration,
    session_idle: Duration,
    server_caps: u64,
    declared_ports: Vec<u16>,
    base_sizing: sizing::Params,
}

struct ServerGuard {
    stream_conns: StreamMap,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let conns: Vec<Arc<StreamConn>> = self
            .stream_conns
            .read()
            .values()
            .map(|st| Arc::clone(&st.conn))
            .collect();
        for conn in conns {
            conn.close();
        }
    }
}

type CarryCfg = (Arc<UdpSocket>, Arc<Psk>, Option<Arc<Obfuscator>>);

#[allow(clippy::too_many_arguments)]
async fn run(
    sockets: Vec<Arc<UdpSocket>>,
    ports: Vec<u16>,
    name: String,
    config: Inbound,
    psks: Arc<Vec<Psk>>,
    obfs_list: Arc<Vec<Arc<Obfuscator>>>,
    short_headers: Arc<Vec<Arc<ShortHeader>>>,
    carry_cfg: Option<CarryCfg>,
    max_rate_bps: Option<f64>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let stream_conns: StreamMap = Arc::new(RwLock::new(HashMap::new()));
    let mut guard = ServerGuard {
        stream_conns: Arc::clone(&stream_conns),
        tasks: Vec::new(),
    };

    let idle_timeout = config
        .idle_timeout
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE_TIMEOUT);
    let session_idle = idle_timeout.max(MIN_SESSION_IDLE);

    let mut server_caps = CAP_STREAM;
    if config.enable_udp {
        server_caps |= CAP_DATAGRAM;
    }
    if config.pq || config.look == LookMode::Quic {
        server_caps |= CAP_PQ;
    }

    let shaper_ov = if config.look == LookMode::Quic {
        short_headers.first().map(|s| s.overhead()).unwrap_or(1)
    } else if config.obfs {
        OBFS_OVERHEAD
    } else {
        0
    };
    let shared_reserve: Option<ReserveFn> =
        max_rate_bps.map(|bps| make_rate_reserve(bps, DATA_OVERHEAD + shaper_ov + STREAM_HDR));

    let mtu = config
        .mtu
        .unwrap_or(DEFAULT_MAX_UDP_PAYLOAD)
        .min(sizing::MAX_UDP_PAYLOAD);
    let win = match config.window.as_deref() {
        Some(raw) => match sizing::parse_window(raw)? {
            WindowSpec::Fixed(w) => w,
            WindowSpec::Auto | WindowSpec::None => Window::default(),
        },
        None => Window::default(),
    };
    let base_sizing = sizing::Params {
        overhead: DATA_OVERHEAD + shaper_ov,
        data_hdr: STREAM_HDR,
        frag_hdr: STREAM_HDR,
        max_wire: mtu,
        win,
        policy: config.policy,
    };

    let mimic_acceptor = (config.look == LookMode::Quic).then(|| {
        Arc::new(MimicAcceptor::new(
            (*psks).clone(),
            server_caps,
            Shape::default(),
        ))
    });

    let probe_relay = if config.look == LookMode::Quic
        && let Some(site) = config.look_site.as_deref()
    {
        match tokio::net::lookup_host(site).await {
            Ok(mut iter) => iter.next().map(|addr| Arc::new(ProbeRelay::new(addr))),
            Err(e) => {
                tracing::warn!(site, error = %e, "tsubasa: failed to resolve look-site");
                None
            }
        }
    } else {
        None
    };

    let state = Arc::new(ServerState {
        name,
        config: config.clone(),
        psks,
        obfs_list,
        short_headers,
        mimic_acceptor,
        probe_relay,
        replay_cache: ReplayCache::new(),
        sessions: RwLock::new(HashMap::new()),
        stream_conns,
        path_memory: Arc::new(PathMemory::new()),
        handler,
        shared_reserve,
        idle_timeout,
        session_idle,
        server_caps,
        declared_ports: ports,
        base_sizing,
    });

    // Spawn a recv loop per bound socket (covers both multi-port and SO_REUSEPORT workers).
    for sock in sockets {
        let st = Arc::clone(&state);
        guard.tasks.push(tokio::spawn(async move {
            recv_loop(sock, st).await;
        }));
    }

    // Optional carry-relay listener.
    if let Some((carry_sock, carry_psk, carry_obfs)) = carry_cfg {
        let st = Arc::clone(&state);
        guard.tasks.push(tokio::spawn(async move {
            carry_recv_loop(carry_sock, carry_psk, carry_obfs, st).await;
        }));
    }

    // Shared maintenance loop: pruning, periodic reports, path memory saving, scorecard logging.
    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut report_tick = tokio::time::interval(REPORT_TICK);
    report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut save_tick = tokio::time::interval(PATH_MEMORY_SAVE_INTERVAL);
    save_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut score_tick = config
        .report_interval
        .filter(|&s| s > 0)
        .map(|s| {
            let mut t = tokio::time::interval(Duration::from_secs(s));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            t
        });

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                state.stream_conns.write().retain(|_, st| !st.conn.is_closed());
                state.sessions.write().retain(|_, ss| {
                    now.saturating_duration_since(*ss.last_seen.read()) < state.session_idle
                });
            }
            _ = report_tick.tick() => {
                let now = Instant::now();
                let list: Vec<Arc<ServerSession>> = state.sessions.read().values().cloned().collect();
                for ss in list {
                    if ss.link.is_ready()
                        && ss.link.report_owed()
                        && let Ok(Some(rep)) = ss.link.seal_report(now)
                    {
                        ss.reply.read().send(&rep);
                    }
                }
            }
            _ = save_tick.tick() => {
                let now = Instant::now();
                let conns: Vec<Arc<ServerStreamConn>> =
                    state.stream_conns.read().values().cloned().collect();
                for st in conns {
                    let stats = st.conn.stats();
                    if stats.resume == "retreated"
                        && let Some(lvl) = st.resume_level
                    {
                        state.path_memory.forget(st.user_idx, st.source_ip, lvl);
                    } else {
                        state.path_memory.remember(st.user_idx, st.source_ip, &stats, now);
                    }
                }
            }
            _ = async {
                if let Some(t) = score_tick.as_mut() {
                    t.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let sessions = state.sessions.read().len();
                let conns: Vec<Arc<ServerStreamConn>> =
                    state.stream_conns.read().values().cloned().collect();
                let open_streams: usize = conns.iter().map(|st| st.conn.stats().open_streams).sum();
                let repaired: u64 = conns.iter().map(|st| st.conn.stats().repaired).sum();
                tracing::info!(
                    inbound = %state.name,
                    sessions,
                    conns = conns.len(),
                    open_streams,
                    repaired,
                    "tsubasa server scorecard"
                );
            }
        }
    }
}

async fn recv_loop(socket: Arc<UdpSocket>, state: Arc<ServerState>) {
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, peer, seg)) = BatchSocket::recv_gro_from_async(&socket, &mut buf).await else {
            continue;
        };
        let step = if seg > 0 && seg < n { seg } else { n };
        let now = Instant::now();
        for wire in buf[..n].chunks(step) {
            let reply = ReplyTarget::Direct {
                socket: Arc::clone(&socket),
                peer,
            };
            dispatch_datagram(wire, reply, Some(&socket), now, &state);
        }
    }
}

async fn carry_recv_loop(
    socket: Arc<UdpSocket>,
    carry_psk: Arc<Psk>,
    carry_obfs: Option<Arc<Obfuscator>>,
    state: Arc<ServerState>,
) {
    let replay_cache = ReplayCache::new();
    let sessions: Arc<RwLock<HashMap<u32, Arc<CarrySession>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let mut carry_caps = CAP_CARRY | CAP_STREAM | CAP_DATAGRAM;
    if state.config.pq || state.config.look == LookMode::Quic {
        carry_caps |= CAP_PQ;
    }
    let carry_mimic = (state.config.look == LookMode::Quic)
        .then(|| MimicAcceptor::new(vec![(*carry_psk).clone()], carry_caps, Shape::default()));
    let carry_short =
        (state.config.look == LookMode::Quic).then(|| Arc::new(ShortHeader::new(&carry_psk, false)));

    let mut buf = vec![0u8; 65536];
    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                sessions.write().retain(|_, cs| {
                    now.saturating_duration_since(*cs.last_seen.read()) < state.session_idle
                });
            }
            res = BatchSocket::recv_gro_from_async(&socket, &mut buf) => {
                let Ok((n, peer, seg)) = res else {
                    continue;
                };
                let step = if seg > 0 && seg < n { seg } else { n };
                let now = Instant::now();
                for wire in buf[..n].chunks(step) {
                    if let (Some(acceptor), Some(sh)) = (&carry_mimic, &carry_short) {
                        if ShortHeader::is_short_header(wire) {
                            let Some(sid) = sh.peek_sid(wire) else {
                                continue;
                            };
                            let Some(cs) = sessions.read().get(&sid).cloned() else {
                                continue;
                            };
                            let Some(inner) = sh.unwrap(wire) else {
                                continue;
                            };
                            let Ok(outcome) = cs.link.open_unwrapped(&inner, now) else {
                                continue;
                            };
                            *cs.last_seen.write() = now;
                            if outcome.newest {
                                *cs.peer.write() = peer;
                            }
                            match outcome.event {
                                LinkEvent::Stream { data, .. } => {
                                    let inner_reply = ReplyTarget::Carry {
                                        socket: Arc::clone(&socket),
                                        session: Arc::clone(&cs),
                                    };
                                    dispatch_datagram(&data, inner_reply, None, now, &state);
                                }
                                LinkEvent::Data { data, .. } if data.len() >= 2 => {
                                    let inner_reply = ReplyTarget::Carry {
                                        socket: Arc::clone(&socket),
                                        session: Arc::clone(&cs),
                                    };
                                    dispatch_datagram(&data[2..], inner_reply, None, now, &state);
                                }
                                _ => {}
                            }
                            if outcome.report_due
                                && cs.link.is_ready()
                                && let Ok(Some(rep)) = cs.link.seal_report(now)
                            {
                                let dest = *cs.peer.read();
                                let _ = socket.try_send_to(&rep, dest);
                            }
                            continue;
                        }
                        if let Ok(Some(m_out)) = acceptor.on_datagram(peer, wire) {
                            match m_out {
                                MimicOutcome::Session(out) => {
                                    let rt = ReplyTarget::Direct {
                                        socket: Arc::clone(&socket),
                                        peer,
                                    };
                                    rt.send_batch(&out.reply_datagrams);
                                    let sid = out.session.id();
                                    let sess = Arc::new(out.session);
                                    let link = Arc::new(Link::new_with_shaper(
                                        sess,
                                        WireShaper::QuicShort(Arc::new(out.short_header)),
                                        state.base_sizing.max_wire,
                                        state.base_sizing,
                                    ));
                                    sessions.write().insert(
                                        sid,
                                        Arc::new(CarrySession {
                                            link,
                                            peer: RwLock::new(peer),
                                            pq_exchange: Mutex::new(None),
                                            last_seen: RwLock::new(now),
                                            seq: AtomicU32::new(0),
                                        }),
                                    );
                                }
                                MimicOutcome::PathJoin { reply_datagrams, .. }
                                | MimicOutcome::Resend(reply_datagrams) => {
                                    let rt = ReplyTarget::Direct {
                                        socket: Arc::clone(&socket),
                                        peer,
                                    };
                                    rt.send_batch(&reply_datagrams);
                                }
                            }
                        }
                        continue;
                    }

                    let inner_owned;
                    let inner = if let Some(obfs) = &carry_obfs {
                        let Some(u) = obfs.unwrap(wire) else {
                            continue;
                        };
                        inner_owned = u;
                        inner_owned.as_slice()
                    } else {
                        wire
                    };

                    if is_handshake_init(inner) {
                        match replay_cache.accept_init_multi_with_refusal(
                            std::slice::from_ref(&*carry_psk),
                            inner,
                            carry_caps,
                        ) {
                            Ok((_, resp, sess)) => {
                                let out = match &carry_obfs {
                                    Some(obfs) => obfs.wrap(&resp),
                                    None => resp,
                                };
                                let _ = socket.try_send_to(&out, peer);
                                let sid = sess.id();
                                let sess = Arc::new(sess);
                                let pq_exchange = (sess.has_cap(CAP_PQ) && !sess.is_upgraded())
                                    .then(PqServerExchange::new);
                                let shaper = match &carry_obfs {
                                    Some(obfs) => WireShaper::Obfs(Arc::clone(obfs)),
                                    None => WireShaper::None,
                                };
                                let link = Arc::new(Link::new_with_shaper(
                                    sess,
                                    shaper,
                                    state.base_sizing.max_wire,
                                    state.base_sizing,
                                ));
                                sessions.write().insert(
                                    sid,
                                    Arc::new(CarrySession {
                                        link,
                                        peer: RwLock::new(peer),
                                        pq_exchange: Mutex::new(pq_exchange),
                                        last_seen: RwLock::new(now),
                                        seq: AtomicU32::new(0),
                                    }),
                                );
                            }
                            Err((_, Some(refusal))) => {
                                let out = match &carry_obfs {
                                    Some(obfs) => obfs.wrap(&refusal),
                                    None => refusal,
                                };
                                let _ = socket.try_send_to(&out, peer);
                            }
                            Err(_) => {}
                        }
                        continue;
                    }

                    let Some(sid) = peek_session_id(inner) else {
                        continue;
                    };
                    let Some(cs) = sessions.read().get(&sid).cloned() else {
                        continue;
                    };
                    let Ok(outcome) = cs.link.open_unwrapped(inner, now) else {
                        continue;
                    };
                    *cs.last_seen.write() = now;
                    if outcome.newest {
                        *cs.peer.write() = peer;
                    }
                    match outcome.event {
                        LinkEvent::Kem(kf) => {
                            let replies = cs
                                .pq_exchange
                                .lock()
                                .as_mut()
                                .and_then(|r| r.on_frame(&cs.link, &kf, Instant::now()).ok())
                                .unwrap_or_default();
                            let dest = *cs.peer.read();
                            for w in replies {
                                let _ = socket.try_send_to(&w, dest);
                            }
                        }
                        LinkEvent::Stream { data, .. } => {
                            let inner_reply = ReplyTarget::Carry {
                                socket: Arc::clone(&socket),
                                session: Arc::clone(&cs),
                            };
                            dispatch_datagram(&data, inner_reply, None, now, &state);
                        }
                        LinkEvent::Data { data, .. } => {
                            if data.len() < 2 {
                                continue;
                            }
                            let inner_reply = ReplyTarget::Carry {
                                socket: Arc::clone(&socket),
                                session: Arc::clone(&cs),
                            };
                            dispatch_datagram(&data[2..], inner_reply, None, now, &state);
                        }
                        _ => {}
                    }
                    if outcome.report_due
                        && cs.link.is_ready()
                        && let Ok(Some(rep)) = cs.link.seal_report(now)
                    {
                        let dest = *cs.peer.read();
                        let _ = socket.try_send_to(&rep, dest);
                    }
                }
            }
        }
    }
}

fn dispatch_datagram(
    wire: &[u8],
    reply: ReplyTarget,
    direct_sock: Option<&Arc<UdpSocket>>,
    now: Instant,
    state: &Arc<ServerState>,
) {
    if state.config.look == LookMode::Quic {
        dispatch_mimic(wire, reply, direct_sock, now, state);
        return;
    }

    if !state.config.obfs {
        if is_handshake_init(wire) {
            match state.replay_cache.accept_init_multi_with_refusal(
                &state.psks,
                wire,
                state.server_caps,
            ) {
                Ok((user_idx, resp, sess)) => {
                    reply.send(&resp);
                    register_session(user_idx, sess, WireShaper::None, reply, now, state);
                }
                Err((_, Some(refusal))) => {
                    reply.send(&refusal);
                }
                Err(_) => {}
            }
            return;
        }
        let Some(sid) = peek_session_id(wire) else {
            return;
        };
        let Some(ss) = state.sessions.read().get(&sid).cloned() else {
            return;
        };
        let Ok(outcome) = ss.link.open_unwrapped(wire, now) else {
            return;
        };
        handle_outcome(&ss, reply, now, outcome, state);
    } else if state.obfs_list.len() == 1 {
        let obfs = &state.obfs_list[0];
        let Some(inner) = obfs.unwrap(wire) else {
            return;
        };
        if is_handshake_init(&inner) {
            match state.replay_cache.accept_init_multi_with_refusal(
                std::slice::from_ref(&state.psks[0]),
                &inner,
                state.server_caps,
            ) {
                Ok((_, resp, sess)) => {
                    let wrapped = obfs.wrap(&resp);
                    reply.send(&wrapped);
                    register_session(
                        0,
                        sess,
                        WireShaper::Obfs(Arc::clone(obfs)),
                        reply,
                        now,
                        state,
                    );
                }
                Err((_, Some(refusal))) => {
                    let wrapped = obfs.wrap(&refusal);
                    reply.send(&wrapped);
                }
                Err(_) => {}
            }
            return;
        }
        let Some(sid) = peek_session_id(&inner) else {
            return;
        };
        let Some(ss) = state.sessions.read().get(&sid).cloned() else {
            return;
        };
        let Ok(outcome) = ss.link.open_unwrapped(&inner, now) else {
            return;
        };
        handle_outcome(&ss, reply, now, outcome, state);
    } else {
        // Multi-user obfuscated demux.
        for (user_idx, obfs) in state.obfs_list.iter().enumerate() {
            let Some(sid) = obfs.peek_sid(wire) else {
                continue;
            };
            if sid == 0 {
                continue;
            }
            let Some(ss) = state.sessions.read().get(&sid).cloned() else {
                continue;
            };
            if ss.user_idx != user_idx {
                continue;
            }
            let Some(inner) = obfs.unwrap(wire) else {
                continue;
            };
            if let Ok(outcome) = ss.link.open_unwrapped(&inner, now) {
                handle_outcome(&ss, reply, now, outcome, state);
                return;
            }
        }
        if wire.len() < OBFS_OVERHEAD + HANDSHAKE_MIN_LEN {
            return;
        }
        for (user_idx, obfs) in state.obfs_list.iter().enumerate() {
            if obfs.peek_sid(wire) != Some(0) {
                continue;
            }
            let Some(inner) = obfs.unwrap(wire) else {
                continue;
            };
            if !is_handshake_init(&inner) {
                continue;
            }
            if let Ok((resp, sess)) =
                state
                    .replay_cache
                    .accept_init(&state.psks[user_idx], &inner, state.server_caps)
            {
                let wrapped = obfs.wrap(&resp);
                reply.send(&wrapped);
                register_session(
                    user_idx,
                    sess,
                    WireShaper::Obfs(Arc::clone(obfs)),
                    reply,
                    now,
                    state,
                );
                break;
            }
        }
    }
}

fn dispatch_mimic(
    wire: &[u8],
    reply: ReplyTarget,
    direct_sock: Option<&Arc<UdpSocket>>,
    now: Instant,
    state: &Arc<ServerState>,
) {
    if ShortHeader::is_short_header(wire) {
        for (user_idx, sh) in state.short_headers.iter().enumerate() {
            let Some(sid) = sh.peek_sid(wire) else {
                continue;
            };
            let Some(ss) = state.sessions.read().get(&sid).cloned() else {
                continue;
            };
            if ss.user_idx != user_idx {
                continue;
            }
            let Some(inner) = sh.unwrap(wire) else {
                continue;
            };
            if let Ok(outcome) = ss.link.open_unwrapped(&inner, now) {
                handle_outcome(&ss, reply, now, outcome, state);
                return;
            }
        }
        if let (Some(probe_relay), Some(sock)) = (&state.probe_relay, direct_sock) {
            let pr = Arc::clone(probe_relay);
            let sock = Arc::clone(sock);
            let peer = reply.peer_addr();
            let pkt = wire.to_vec();
            tokio::spawn(async move {
                pr.forward(peer, &pkt, sock).await;
            });
        }
        return;
    }

    let Some(acceptor) = &state.mimic_acceptor else {
        return;
    };
    let peer = reply.peer_addr();
    match acceptor.on_datagram(peer, wire) {
        Ok(Some(MimicOutcome::Session(outcome))) => {
            reply.send_batch(&outcome.reply_datagrams);
            let sh = Arc::new(outcome.short_header);
            register_session(
                outcome.user_idx,
                outcome.session,
                WireShaper::QuicShort(sh),
                reply,
                now,
                state,
            );
        }
        Ok(Some(MimicOutcome::PathJoin { reply_datagrams, .. }))
        | Ok(Some(MimicOutcome::Resend(reply_datagrams))) => {
            reply.send_batch(&reply_datagrams);
        }
        Ok(None) => {}
        Err(MimicError::NotOurs(held)) => {
            if let (Some(probe_relay), Some(sock)) = (&state.probe_relay, direct_sock) {
                let pr = Arc::clone(probe_relay);
                let sock = Arc::clone(sock);
                tokio::spawn(async move {
                    for pkt in held {
                        pr.forward(peer, &pkt, Arc::clone(&sock)).await;
                    }
                });
            }
        }
        Err(_) => {}
    }
}

fn register_session(
    user_idx: usize,
    sess: crate::crypto::Session,
    shaper: WireShaper,
    reply: ReplyTarget,
    now: Instant,
    state: &Arc<ServerState>,
) {
    let sid = sess.id();
    let sess = Arc::new(sess);
    let pq_exchange =
        (sess.has_cap(CAP_PQ) && !sess.is_upgraded()).then(PqServerExchange::new);
    let link = Arc::new(Link::new_with_shaper(
        sess,
        shaper,
        state.base_sizing.max_wire,
        state.base_sizing,
    ));
    if state.declared_ports.len() > 1 {
        link.declare_ports(&state.declared_ports);
    }
    state.sessions.write().insert(
        sid,
        Arc::new(ServerSession {
            user_idx,
            link,
            reply: RwLock::new(reply),
            pq_exchange: Mutex::new(pq_exchange),
            last_seen: RwLock::new(now),
        }),
    );
}

fn handle_outcome(
    ss: &Arc<ServerSession>,
    reply: ReplyTarget,
    now: Instant,
    outcome: OpenOutcome,
    state: &Arc<ServerState>,
) {
    *ss.last_seen.write() = now;
    if outcome.newest {
        *ss.reply.write() = reply;
    }
    if let Some((win, largest)) = outcome.declared_sizes {
        let mut params = ss.link.sizing();
        if largest > 0 {
            params.max_wire = params.max_wire.min(largest as usize);
        }
        if win.is_active() {
            params.win = win;
        }
        ss.link.set_sizing(params);
    }

    match outcome.event {
        LinkEvent::Kem(kf) => {
            let replies = ss
                .pq_exchange
                .lock()
                .as_mut()
                .and_then(|r| r.on_frame(&ss.link, &kf, Instant::now()).ok())
                .unwrap_or_default();
            if !replies.is_empty() {
                ss.reply.read().send_batch(&replies);
            }
        }
        LinkEvent::ProbeReq { round, specs } => {
            let mut burst = Vec::new();
            for spec in specs {
                for _ in 0..spec.count {
                    if let Ok(probe) =
                        ss.link.seal_probe(round, spec.size as usize, Instant::now())
                    {
                        burst.push(probe);
                    }
                }
            }
            if !burst.is_empty() {
                ss.reply.read().send_batch(&burst);
            }
        }
        LinkEvent::Stream { token, data } => {
            let key = (ss.user_idx, token);
            let existing = state.stream_conns.read().get(&key).cloned();
            let st = match existing {
                Some(st) if !st.conn.is_closed() => {
                    let switched = {
                        let mut cur = st.cur.write();
                        if !Arc::ptr_eq(&*cur, ss) {
                            *cur = Arc::clone(ss);
                            true
                        } else {
                            false
                        }
                    };
                    if switched {
                        let wake_conn = Arc::downgrade(&st.conn);
                        ss.link.on_report(Arc::new(move || {
                            if let Some(c) = wake_conn.upgrade() {
                                c.wake();
                            }
                        }));
                    }
                    st
                }
                _ => create_server_stream_conn(Arc::clone(ss), token, state),
            };
            st.conn.receive(&data);
        }
        LinkEvent::Keepalive
        | LinkEvent::None
        | LinkEvent::Data { .. }
        | LinkEvent::Probe { .. } => {}
    }

    if outcome.report_due
        && ss.link.is_ready()
        && let Ok(Some(rep)) = ss.link.seal_report(now)
    {
        ss.reply.read().send(&rep);
    }
}

fn create_server_stream_conn(
    initial_ss: Arc<ServerSession>,
    token: u32,
    state: &Arc<ServerState>,
) -> Arc<ServerStreamConn> {
    let user_idx = initial_ss.user_idx;
    let key = (user_idx, token);
    let source_ip = initial_ss.reply.read().peer_addr().ip();
    let cur = Arc::new(RwLock::new(Arc::clone(&initial_ss)));

    // Serialize insertion so concurrent packets with the same token share one StreamConn.
    let mut map = state.stream_conns.write();
    if let Some(existing) = map.get(&key)
        && !existing.conn.is_closed()
    {
        *existing.cur.write() = initial_ss;
        return Arc::clone(existing);
    }

    let recalled = state.path_memory.recall(user_idx, source_ip, Instant::now());
    let (resume, resume_level) = match recalled {
        Some((r, lvl)) => (Some(r), Some(lvl)),
        None => (None, None),
    };

    let send_cur = Arc::clone(&cur);
    let send_fn = Arc::new(move |pkt: &[u8], filler: bool| -> Result<()> {
        let ss = Arc::clone(&send_cur.read());
        let wire = ss.link.seal_stream(token, pkt, filler, Instant::now())?;
        ss.reply.read().send(&wire);
        Ok(())
    });

    let path_cur = Arc::clone(&cur);
    let rep_cur = Arc::clone(&cur);
    let mp_cur = Arc::clone(&cur);
    let overhead = initial_ss.link.stream_overhead();

    let conn = StreamConn::new(StreamConfig {
        client: false,
        send: send_fn,
        overhead,
        path: Arc::new(move || path_cur.read().link.steady()),
        reporting: Some(Arc::new(move |again| {
            let ss = Arc::clone(&rep_cur.read());
            ss.link.report_now(again);
        })),
        max_packet: Arc::new(move || mp_cur.read().link.max_stream_payload()),
        stream_window: state.config.stream_window.unwrap_or(0),
        conn_window: state.config.conn_window.unwrap_or(0),
        send_buffer: state.config.send_buffer.unwrap_or(0),
        max_ack_delay: Duration::ZERO,
        max_streams: state.config.max_streams.unwrap_or(0),
        reserve: state.shared_reserve.clone(),
        tail_repair: state.config.tail_repair,
        idle_timeout: state.idle_timeout,
        keepalive: Duration::ZERO,
        resume,
    });

    let wake_conn = Arc::downgrade(&conn);
    initial_ss.link.on_report(Arc::new(move || {
        if let Some(c) = wake_conn.upgrade() {
            c.wake();
        }
    }));

    let st = Arc::new(ServerStreamConn {
        conn: Arc::clone(&conn),
        cur: Arc::clone(&cur),
        user_idx,
        source_ip,
        resume_level,
    });
    map.insert(key, Arc::clone(&st));
    drop(map);

    let enable_udp = state.config.enable_udp;
    let inbound_name = state.name.clone();
    let handler = Arc::clone(&state.handler);
    let idle_timeout = state.idle_timeout;
    let stream_conns = Arc::clone(&state.stream_conns);

    tokio::spawn(async move {
        while let Ok(stream) = conn.accept().await {
            let source = cur.read().reply.read().peer_addr();
            let addr = stream.addr().to_owned();
            if let Some(target) = addr.strip_prefix(UDP_PREFIX) {
                if !enable_udp {
                    stream.reset(RESET_DIAL_FAILED);
                    continue;
                }
                let Ok((host, port)) = parse_host_port(target) else {
                    stream.reset(RESET_DIAL_FAILED);
                    continue;
                };
                let flow = Flow {
                    user: Some(user_idx),
                    inbound: inbound_name.clone(),
                    source,
                    host,
                    port,
                    ingress: Ingress::default(),
                };
                let h = Arc::clone(&handler);
                tokio::spawn(serve_udp(stream, flow, h, idle_timeout));
            } else {
                let Ok((host, port)) = parse_host_port(&addr) else {
                    stream.reset(RESET_DIAL_FAILED);
                    continue;
                };
                let flow = Flow {
                    user: Some(user_idx),
                    inbound: inbound_name.clone(),
                    source,
                    host,
                    port,
                    ingress: Ingress::default(),
                };
                let h = Arc::clone(&handler);
                tokio::spawn(serve_tcp(stream, flow, h));
            }
        }
        conn.close();
        let mut map = stream_conns.write();
        if let Some(cur_entry) = map.get(&key)
            && Arc::ptr_eq(&cur_entry.conn, &conn)
        {
            map.remove(&key);
        }
    });

    st
}

async fn serve_tcp(mut stream: TsubasaStream, flow: Flow, handler: Arc<dyn Handler>) {
    let Ok(Ok((mut upstream, close))) = timeout(DIAL_TIMEOUT, handler.open_tcp(flow)).await else {
        stream.reset(RESET_DIAL_FAILED);
        return;
    };
    let result = close
        .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut upstream,
            65536,
            65536,
        ))
        .await;
    if let Some(Err(_)) = result {
        stream.reset(RESET_TARGET);
    }
}

async fn serve_udp(
    stream: TsubasaStream,
    flow: Flow,
    handler: Arc<dyn Handler>,
    idle_timeout: Duration,
) {
    let Ok(Ok(Some(mut assoc))) = timeout(DIAL_TIMEOUT, handler.associate(flow)).await else {
        stream.reset(RESET_DIAL_FAILED);
        return;
    };
    let deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            pkt = stream.read_datagram() => {
                let Ok(pkt) = pkt else { break };
                deadline.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                if assoc.send(pkt).await.is_err() {
                    break;
                }
            }
            reply = assoc.recv() => {
                let Ok(reply) = reply else { break };
                deadline.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                if let Err(err) = stream.send_datagram(&reply)
                    && err.kind() != std::io::ErrorKind::InvalidInput
                {
                    break;
                }
            }
        }
    }
}
