// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! UDP inbound server for `calibox-tsubasa`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use calibox_transport::{Flow, Handler, Ingress};
use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::Inbound;
use crate::crypto::{
    CAP_DATAGRAM, CAP_STREAM, HANDSHAKE_MIN_LEN, Psk, ReplayCache, is_handshake_init,
    peek_session_id,
};
use crate::link::{Link, LinkEvent, OpenOutcome, make_rate_reserve, parse_host_port};
use crate::obfs::{OVERHEAD as OBFS_OVERHEAD, Obfuscator};
use crate::stream::{Config as StreamConfig, ReserveFn, StreamConn, TsubasaStream};

const SERVER_CAPS: u64 = CAP_STREAM | CAP_DATAGRAM;
const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_SESSION_IDLE: Duration = Duration::from_secs(180);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(15);
const REPORT_TICK: Duration = Duration::from_millis(20);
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
    for (_user_name, pw) in &creds {
        let psk = Psk::derive(pw)?;
        if config.obfs {
            obfs_list.push(Arc::new(Obfuscator::new(&psk)));
        }
        psks.push(psk);
    }

    let std_sock = calibox_transport::net::std_udp_listener_with_interface(listen, true, interface)
        .with_context(|| format!("binding tsubasa UDP port {}", listen.port()))?;
    calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
    let socket = Arc::new(UdpSocket::from_std(std_sock)?);

    Ok(run(
        socket,
        name,
        config,
        Arc::new(psks),
        Arc::new(obfs_list),
        max_rate_bps,
        handler,
    ))
}

struct ServerSession {
    user_idx: usize,
    link: Arc<Link>,
    peer: RwLock<SocketAddr>,
    last_seen: RwLock<Instant>,
}

struct ServerStreamConn {
    conn: Arc<StreamConn>,
    cur: Arc<RwLock<Arc<ServerSession>>>,
}

type StreamMap = Arc<RwLock<HashMap<(usize, u32), Arc<ServerStreamConn>>>>;

struct ServerGuard {
    stream_conns: StreamMap,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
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

async fn run(
    socket: Arc<UdpSocket>,
    name: String,
    config: Inbound,
    psks: Arc<Vec<Psk>>,
    obfs_list: Arc<Vec<Arc<Obfuscator>>>,
    max_rate_bps: Option<f64>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let replay_cache = ReplayCache::new();
    let mut sessions: HashMap<u32, Arc<ServerSession>> = HashMap::new();
    let stream_conns: StreamMap = Arc::new(RwLock::new(HashMap::new()));
    let _guard = ServerGuard {
        stream_conns: Arc::clone(&stream_conns),
    };

    let idle_timeout = config
        .idle_timeout
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE_TIMEOUT);
    let session_idle = idle_timeout.max(MIN_SESSION_IDLE);
    let obfs_ov = if config.obfs { OBFS_OVERHEAD } else { 0 };
    let shared_reserve: Option<ReserveFn> =
        max_rate_bps.map(|bps| make_rate_reserve(bps, crate::crypto::DATA_OVERHEAD + obfs_ov + 7));

    let mut buf = vec![0u8; 65535];
    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut report_tick = tokio::time::interval(REPORT_TICK);
    report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                stream_conns.write().retain(|_, st| !st.conn.is_closed());
                sessions.retain(|_, ss| {
                    now.saturating_duration_since(*ss.last_seen.read()) < session_idle
                });
            }
            _ = report_tick.tick() => {
                let now = Instant::now();
                for ss in sessions.values() {
                    if ss.link.report_owed()
                        && let Ok(Some(rep)) = ss.link.seal_report(now)
                    {
                        let peer = *ss.peer.read();
                        let _ = socket.try_send_to(&rep, peer);
                    }
                }
            }
            res = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else {
                    continue;
                };
                let wire = &buf[..n];
                let now = Instant::now();

                if !config.obfs {
                    if is_handshake_init(wire) {
                        if let Ok((user_idx, resp, sess)) =
                            replay_cache.accept_init_multi(&psks, wire, SERVER_CAPS)
                        {
                            let _ = socket.try_send_to(&resp, peer);
                            let sid = sess.id();
                            let link = Arc::new(Link::new(Arc::new(sess), None));
                            sessions.insert(
                                sid,
                                Arc::new(ServerSession {
                                    user_idx,
                                    link,
                                    peer: RwLock::new(peer),
                                    last_seen: RwLock::new(now),
                                }),
                            );
                        }
                        continue;
                    }
                    let Some(sid) = peek_session_id(wire) else {
                        continue;
                    };
                    let Some(ss) = sessions.get(&sid).cloned() else {
                        continue;
                    };
                    let Ok(outcome) = ss.link.open_unwrapped(wire, now) else {
                        continue;
                    };
                    handle_outcome(
                        &socket,
                        &ss,
                        peer,
                        now,
                        outcome,
                        &name,
                        &config,
                        idle_timeout,
                        &shared_reserve,
                        &stream_conns,
                        &handler,
                    );
                } else if obfs_list.len() == 1 {
                    let obfs = &obfs_list[0];
                    let Some(inner) = obfs.unwrap(wire) else {
                        continue;
                    };
                    if is_handshake_init(&inner) {
                        if let Ok((resp, sess)) =
                            replay_cache.accept_init(&psks[0], &inner, SERVER_CAPS)
                        {
                            let wrapped = obfs.wrap(&resp);
                            let _ = socket.try_send_to(&wrapped, peer);
                            let sid = sess.id();
                            let link = Arc::new(Link::new(Arc::new(sess), Some(Arc::clone(obfs))));
                            sessions.insert(
                                sid,
                                Arc::new(ServerSession {
                                    user_idx: 0,
                                    link,
                                    peer: RwLock::new(peer),
                                    last_seen: RwLock::new(now),
                                }),
                            );
                        }
                        continue;
                    }
                    let Some(sid) = peek_session_id(&inner) else {
                        continue;
                    };
                    let Some(ss) = sessions.get(&sid).cloned() else {
                        continue;
                    };
                    let Ok(outcome) = ss.link.open_unwrapped(&inner, now) else {
                        continue;
                    };
                    handle_outcome(
                        &socket,
                        &ss,
                        peer,
                        now,
                        outcome,
                        &name,
                        &config,
                        idle_timeout,
                        &shared_reserve,
                        &stream_conns,
                        &handler,
                    );
                } else {
                    // Multi-user obfuscated demux: check existing session IDs first, then
                    // fall back to handshake-init detection.
                    let mut handled = false;
                    for (user_idx, obfs) in obfs_list.iter().enumerate() {
                        let Some(sid) = obfs.peek_sid(wire) else {
                            continue;
                        };
                        if sid == 0 {
                            continue;
                        }
                        let Some(ss) = sessions.get(&sid).cloned() else {
                            continue;
                        };
                        if ss.user_idx != user_idx {
                            continue;
                        }
                        let Some(inner) = obfs.unwrap(wire) else {
                            continue;
                        };
                        if let Ok(outcome) = ss.link.open_unwrapped(&inner, now) {
                            handle_outcome(
                                &socket,
                                &ss,
                                peer,
                                now,
                                outcome,
                                &name,
                                &config,
                                idle_timeout,
                                &shared_reserve,
                                &stream_conns,
                                &handler,
                            );
                            handled = true;
                            break;
                        }
                    }
                    if handled || wire.len() < OBFS_OVERHEAD + HANDSHAKE_MIN_LEN {
                        continue;
                    }
                    for (user_idx, obfs) in obfs_list.iter().enumerate() {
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
                            replay_cache.accept_init(&psks[user_idx], &inner, SERVER_CAPS)
                        {
                            let wrapped = obfs.wrap(&resp);
                            let _ = socket.try_send_to(&wrapped, peer);
                            let sid = sess.id();
                            let link =
                                Arc::new(Link::new(Arc::new(sess), Some(Arc::clone(obfs))));
                            sessions.insert(
                                sid,
                                Arc::new(ServerSession {
                                    user_idx,
                                    link,
                                    peer: RwLock::new(peer),
                                    last_seen: RwLock::new(now),
                                }),
                            );
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_outcome(
    socket: &Arc<UdpSocket>,
    ss: &Arc<ServerSession>,
    peer: SocketAddr,
    now: Instant,
    outcome: OpenOutcome,
    inbound_name: &str,
    config: &Inbound,
    idle_timeout: Duration,
    shared_reserve: &Option<ReserveFn>,
    stream_conns: &StreamMap,
    handler: &Arc<dyn Handler>,
) {
    *ss.last_seen.write() = now;
    if outcome.newest {
        *ss.peer.write() = peer;
    }

    match outcome.event {
        LinkEvent::Stream { token, data } => {
            let key = (ss.user_idx, token);
            let existing = stream_conns.read().get(&key).cloned();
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
                _ => create_server_stream_conn(
                    Arc::clone(socket),
                    Arc::clone(ss),
                    token,
                    inbound_name.to_owned(),
                    config,
                    idle_timeout,
                    shared_reserve.clone(),
                    Arc::clone(stream_conns),
                    Arc::clone(handler),
                ),
            };
            st.conn.receive(&data);
        }
        LinkEvent::Keepalive | LinkEvent::None => {}
    }

    if outcome.report_due
        && let Ok(Some(rep)) = ss.link.seal_report(now)
    {
        let dest = *ss.peer.read();
        let _ = socket.try_send_to(&rep, dest);
    }
}

#[allow(clippy::too_many_arguments)]
fn create_server_stream_conn(
    socket: Arc<UdpSocket>,
    initial_ss: Arc<ServerSession>,
    token: u32,
    inbound_name: String,
    config: &Inbound,
    idle_timeout: Duration,
    reserve: Option<ReserveFn>,
    stream_conns: StreamMap,
    handler: Arc<dyn Handler>,
) -> Arc<ServerStreamConn> {
    let user_idx = initial_ss.user_idx;
    let key = (user_idx, token);
    let cur = Arc::new(RwLock::new(Arc::clone(&initial_ss)));

    // Serialize insertion so concurrent packets with the same token share one StreamConn.
    let mut map = stream_conns.write();
    if let Some(existing) = map.get(&key)
        && !existing.conn.is_closed()
    {
        *existing.cur.write() = initial_ss;
        return Arc::clone(existing);
    }

    let send_cur = Arc::clone(&cur);
    let send_sock = Arc::clone(&socket);
    let send_fn = Arc::new(move |pkt: &[u8], filler: bool| -> Result<()> {
        let ss = Arc::clone(&send_cur.read());
        let wire = ss.link.seal_stream(token, pkt, filler, Instant::now())?;
        let dest = *ss.peer.read();
        let _ = send_sock.try_send_to(&wire, dest);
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
        stream_window: config.stream_window.unwrap_or(0),
        conn_window: config.conn_window.unwrap_or(0),
        send_buffer: 0,
        max_ack_delay: Duration::ZERO,
        max_streams: 0,
        reserve,
        tail_repair: config.tail_repair,
        idle_timeout,
        keepalive: Duration::ZERO,
        resume: None,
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
    });
    map.insert(key, Arc::clone(&st));
    drop(map);

    let enable_udp = config.enable_udp;
    tokio::spawn(async move {
        while let Ok(stream) = conn.accept().await {
            let source = *cur.read().peer.read();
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
