//! TUIC v5 inbound server with pre-auth synchronization, multi-user authentication,
//! UoT v1/v2 interception, native & quic UDP modes, fragmentation, and heartbeat handling.

use crate::client::QuicStream;
use crate::config::{Inbound, QuicTuning, build_server_tls, build_transport_config};
use crate::protocol::{
    Address, CMD_AUTHENTICATE, CMD_CONNECT, CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET,
    Defragmenter, ERROR_AUTH_FAILED, ERROR_AUTH_TIMEOUT, ERROR_BAD_COMMAND, ERROR_PROTOCOL,
    PacketFrame, VERSION, derive_auth_token, fragment_packet, parse_authenticate_body,
    verify_auth_token,
};
use crate::uot::{is_uot_magic, serve_stream as serve_uot_stream};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use calibox_transport::net::{std_udp_listener_with_interface, tune_udp_socket};
use calibox_transport::{Flow, Handler, Origin, Target};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use uuid::Uuid;

const DEFAULT_UDP_BUF_SIZE: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_DATAGRAM_SIZE: usize = 1200;

struct CompiledUser {
    uuid: Uuid,
    password: String,
    index: usize,
}

#[derive(Clone)]
struct ServerState {
    name: String,
    users: Arc<HashMap<Uuid, CompiledUser>>,
    enable_udp: bool,
    auth_timeout: Duration,
    zero_rtt: bool,
    udp_idle_timeout: Duration,
    handler: Arc<dyn Handler>,
}

/// Bind and prepare a TUIC v5 inbound server returning its accept loop future.
pub fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    prepare_with_interface(listen, name, config, None, handler)
}

/// Bind and prepare a TUIC v5 inbound server on an optional network interface.
pub fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
    config.check()?;
    let server_crypto = build_server_tls(&config.tls, config.zero_rtt_handshake)?;
    let transport_cfg = Arc::new(build_transport_config(&QuicTuning::from_inbound(&config))?);

    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_cfg.transport_config(transport_cfg);

    let std_sock = std_udp_listener_with_interface(listen, true, interface)
        .with_context(|| format!("bind tuic inbound udp listener {listen}"))?;
    tune_udp_socket(&std_sock, DEFAULT_UDP_BUF_SIZE);

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .context("create quinn server endpoint for tuic")?;

    let mut users = HashMap::with_capacity(config.users.len());
    for (index, u) in config.users.iter().enumerate() {
        let uuid = u.parse_uuid()?;
        users.insert(
            uuid,
            CompiledUser {
                uuid,
                password: u.password.clone(),
                index,
            },
        );
    }

    let state = ServerState {
        name,
        users: Arc::new(users),
        enable_udp: config.enable_udp,
        auth_timeout: config.effective_auth_timeout(),
        zero_rtt: config.zero_rtt_handshake,
        udp_idle_timeout: config.effective_udp_idle_timeout(),
        handler,
    };

    Ok(async move {
        while let Some(incoming) = endpoint.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_incoming(incoming, state).await {
                    tracing::debug!(error = %err, "tuic inbound connection ended");
                }
            });
        }
        Ok(())
    })
}

/// Convenience helper that prepares and awaits the server loop.
pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler)?.await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthStatus {
    Pending,
    Authenticated(usize),
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpReplyMode {
    Native,
    Quic,
}

struct TargetUdpSession {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Arc<parking_lot::Mutex<Instant>>,
    worker_task: tokio::task::JoinHandle<()>,
}

impl Drop for TargetUdpSession {
    fn drop(&mut self) {
        self.worker_task.abort();
    }
}

type UdpSessionMap = HashMap<u16, HashMap<Target, TargetUdpSession>>;

async fn handle_incoming(incoming: quinn::Incoming, state: ServerState) -> Result<()> {
    let conn = if state.zero_rtt {
        match incoming.accept()?.into_0rtt() {
            Ok((conn, _accepted)) => conn,
            Err(connecting) => connecting.await.context("tuic server handshake failed")?,
        }
    } else {
        incoming.await.context("tuic server handshake failed")?
    };

    let peer = conn.remote_address();
    let (auth_tx, auth_rx) = watch::channel(AuthStatus::Pending);
    let auth_done = Arc::new(AtomicBool::new(false));

    // Enforce authentication timeout if no valid Authenticate stream arrives in time.
    {
        let conn = conn.clone();
        let mut rx = auth_rx.clone();
        let auth_done = auth_done.clone();
        let auth_tx = auth_tx.clone();
        let timeout = state.auth_timeout;
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(timeout) => {
                    if !auth_done.swap(true, Ordering::AcqRel) {
                        let _ = auth_tx.send(AuthStatus::Failed);
                        conn.close(ERROR_AUTH_TIMEOUT.into(), b"authentication timeout");
                    }
                }
                _ = rx.changed() => {}
            }
        });
    }

    let udp_sessions: Arc<tokio::sync::Mutex<UdpSessionMap>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let defrag = Arc::new(parking_lot::Mutex::new(Defragmenter::default()));
    let next_pkt_id = Arc::new(AtomicU16::new(1));

    // Accept unidirectional streams (Authenticate, Packet in quic mode, Dissociate, Heartbeat).
    let uni_task = {
        let conn = conn.clone();
        let state = state.clone();
        let auth_tx = auth_tx.clone();
        let auth_rx = auth_rx.clone();
        let auth_done = auth_done.clone();
        let udp_sessions = udp_sessions.clone();
        let defrag = defrag.clone();
        let next_pkt_id = next_pkt_id.clone();
        tokio::spawn(async move {
            while let Ok(uni) = conn.accept_uni().await {
                let conn = conn.clone();
                let state = state.clone();
                let auth_tx = auth_tx.clone();
                let auth_rx = auth_rx.clone();
                let auth_done = auth_done.clone();
                let udp_sessions = udp_sessions.clone();
                let defrag = defrag.clone();
                let next_pkt_id = next_pkt_id.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_uni_stream(
                        uni,
                        conn,
                        peer,
                        state,
                        auth_tx,
                        auth_rx,
                        auth_done,
                        udp_sessions,
                        defrag,
                        next_pkt_id,
                    )
                    .await
                    {
                        tracing::debug!(error = %err, "tuic uni stream error");
                    }
                });
            }
        })
    };

    // Accept bidirectional streams (Connect / UoT).
    let bi_task = {
        let conn = conn.clone();
        let state = state.clone();
        let auth_rx = auth_rx.clone();
        tokio::spawn(async move {
            while let Ok((send, recv)) = conn.accept_bi().await {
                let conn = conn.clone();
                let state = state.clone();
                let auth_rx = auth_rx.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_bi_stream(send, recv, conn, peer, state, auth_rx).await
                    {
                        tracing::debug!(error = %err, "tuic bi stream error");
                    }
                });
            }
        })
    };

    // Accept QUIC datagrams (native UDP Packet and Heartbeat).
    let dgram_task = {
        let conn = conn.clone();
        let state = state.clone();
        let auth_rx = auth_rx.clone();
        let udp_sessions = udp_sessions.clone();
        let defrag = defrag.clone();
        let next_pkt_id = next_pkt_id.clone();
        tokio::spawn(async move {
            loop {
                let data = match conn.read_datagram().await {
                    Ok(d) => d,
                    Err(_) => break,
                };
                if data.len() < 2 || data[0] != VERSION {
                    continue;
                }
                match data[1] {
                    CMD_HEARTBEAT => continue,
                    CMD_PACKET => {
                        if !state.enable_udp {
                            continue;
                        }
                        let frame = match PacketFrame::decode_datagram(&data) {
                            Ok(f) => f,
                            Err(err) => {
                                tracing::debug!(error = %err, "tuic server bad packet datagram");
                                continue;
                            }
                        };
                        let reassembled = defrag.lock().push(frame);
                        let pkt = match reassembled {
                            Ok(Some(p)) => p,
                            Ok(None) => continue,
                            Err(err) => {
                                tracing::debug!(error = %err, "tuic server defrag failed");
                                continue;
                            }
                        };
                        let user_idx =
                            match wait_for_auth(auth_rx.clone(), state.auth_timeout).await {
                                Ok(idx) => idx,
                                Err(_) => continue,
                            };
                        let Ok(target) = pkt.address.into_target() else {
                            continue;
                        };
                        let _ = dispatch_udp_packet(
                            &conn,
                            peer,
                            &state,
                            user_idx,
                            pkt.assoc_id,
                            target,
                            pkt.payload,
                            UdpReplyMode::Native,
                            &udp_sessions,
                            &next_pkt_id,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        })
    };

    // Periodically reap idle UDP sessions.
    let reaper_task = {
        let udp_sessions = udp_sessions.clone();
        let idle = state.udp_idle_timeout;
        let conn = conn.clone();
        tokio::spawn(async move {
            let check = (idle / 2)
                .max(Duration::from_secs(1))
                .min(Duration::from_secs(30));
            let mut interval = tokio::time::interval(check);
            loop {
                interval.tick().await;
                if conn.close_reason().is_some() {
                    break;
                }
                let now = Instant::now();
                let mut map = udp_sessions.lock().await;
                map.retain(|_, targets| {
                    targets.retain(|_, s| now.duration_since(*s.last_active.lock()) < idle);
                    !targets.is_empty()
                });
            }
        })
    };

    let _ = conn.closed().await;
    uni_task.abort();
    bi_task.abort();
    dgram_task.abort();
    reaper_task.abort();
    udp_sessions.lock().await.clear();
    Ok(())
}

async fn wait_for_auth(mut rx: watch::Receiver<AuthStatus>, timeout: Duration) -> Result<usize> {
    let deadline = Instant::now() + timeout;
    loop {
        match *rx.borrow() {
            AuthStatus::Authenticated(idx) => return Ok(idx),
            AuthStatus::Failed => bail!("authentication failed"),
            AuthStatus::Pending => {}
        }
        match tokio::time::timeout_at(deadline, rx.changed()).await {
            Ok(Ok(())) => continue,
            _ => bail!("authentication timeout"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_uni_stream(
    mut uni: quinn::RecvStream,
    conn: quinn::Connection,
    peer: SocketAddr,
    state: ServerState,
    auth_tx: watch::Sender<AuthStatus>,
    auth_rx: watch::Receiver<AuthStatus>,
    auth_done: Arc<AtomicBool>,
    udp_sessions: Arc<tokio::sync::Mutex<UdpSessionMap>>,
    defrag: Arc<parking_lot::Mutex<Defragmenter>>,
    next_pkt_id: Arc<AtomicU16>,
) -> Result<()> {
    let mut hdr = [0u8; 2];
    uni.read_exact(&mut hdr)
        .await
        .context("read tuic uni header")?;
    if hdr[0] != VERSION {
        conn.close(ERROR_PROTOCOL.into(), b"unsupported version");
        bail!("unsupported tuic version: {:#04x}", hdr[0]);
    }

    match hdr[1] {
        CMD_AUTHENTICATE => {
            let mut body = [0u8; 48];
            if uni.read_exact(&mut body).await.is_err() {
                if !auth_done.swap(true, Ordering::AcqRel) {
                    let _ = auth_tx.send(AuthStatus::Failed);
                    conn.close(ERROR_AUTH_FAILED.into(), b"truncated authenticate");
                }
                bail!("truncated authenticate frame");
            }
            if auth_done.swap(true, Ordering::AcqRel) {
                // Match single-shot `authOnce.Do` in `sing-quic/tuic` & `mihomo`.
                return Ok(());
            }
            let (uuid, received_token) = parse_authenticate_body(&body);
            let Some(user) = state.users.get(&uuid) else {
                let _ = auth_tx.send(AuthStatus::Failed);
                conn.close(ERROR_AUTH_FAILED.into(), b"unknown user");
                bail!("unknown tuic uuid: {uuid}");
            };
            let expected = derive_auth_token(&conn, &user.uuid, &user.password)?;
            if !verify_auth_token(&expected, &received_token) {
                let _ = auth_tx.send(AuthStatus::Failed);
                conn.close(ERROR_AUTH_FAILED.into(), b"invalid token");
                bail!("tuic auth token mismatch for uuid {uuid}");
            }
            let _ = auth_tx.send(AuthStatus::Authenticated(user.index));
            Ok(())
        }
        CMD_PACKET => {
            if !state.enable_udp {
                return Ok(());
            }
            let frame = PacketFrame::read_body_async(&mut uni).await?;
            let user_idx = wait_for_auth(auth_rx, state.auth_timeout).await?;
            let reassembled = defrag.lock().push(frame)?;
            let Some(pkt) = reassembled else {
                return Ok(());
            };
            let target = pkt.address.into_target()?;
            dispatch_udp_packet(
                &conn,
                peer,
                &state,
                user_idx,
                pkt.assoc_id,
                target,
                pkt.payload,
                UdpReplyMode::Quic,
                &udp_sessions,
                &next_pkt_id,
            )
            .await
        }
        CMD_DISSOCIATE => {
            let mut id_buf = [0u8; 2];
            uni.read_exact(&mut id_buf)
                .await
                .context("read tuic dissociate assoc_id")?;
            let assoc_id = u16::from_be_bytes(id_buf);
            let _ = wait_for_auth(auth_rx, state.auth_timeout).await?;
            defrag.lock().remove_assoc(assoc_id);
            udp_sessions.lock().await.remove(&assoc_id);
            Ok(())
        }
        CMD_HEARTBEAT => Ok(()),
        other => {
            conn.close(ERROR_BAD_COMMAND.into(), b"bad uni command");
            bail!("unknown tuic uni command: {other:#04x}");
        }
    }
}

async fn handle_bi_stream(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    peer: SocketAddr,
    state: ServerState,
    auth_rx: watch::Receiver<AuthStatus>,
) -> Result<()> {
    let mut hdr = [0u8; 2];
    recv.read_exact(&mut hdr)
        .await
        .context("read tuic bi header")?;
    if hdr[0] != VERSION {
        conn.close(ERROR_PROTOCOL.into(), b"unsupported version");
        bail!("unsupported tuic version: {:#04x}", hdr[0]);
    }
    if hdr[1] != CMD_CONNECT {
        conn.close(ERROR_BAD_COMMAND.into(), b"bad bi command");
        bail!("unexpected tuic bi command: {:#04x}", hdr[1]);
    }

    let addr = Address::read_async(&mut recv).await?;
    let target = addr.into_target()?;
    let user_idx = wait_for_auth(auth_rx, state.auth_timeout).await?;
    let origin = Origin::new(&state.name, peer).user(Some(user_idx));
    let client_stream: calibox_transport::Stream = Box::new(QuicStream::new(send, recv));

    // Intercept sing/common/uot magic destinations on Connect streams.
    if let Some(uot_ver) = is_uot_magic(&target) {
        if !state.enable_udp {
            return Ok(());
        }
        return serve_uot_stream(client_stream, uot_ver, origin, state.handler.clone()).await;
    }

    let flow = Flow::new(target, origin);
    let mut remote = state.handler.connect(flow).await?;
    let mut client = client_stream;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    let _ = client.shutdown().await;
    let _ = remote.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_udp_packet(
    conn: &quinn::Connection,
    peer: SocketAddr,
    state: &ServerState,
    user_idx: usize,
    assoc_id: u16,
    target: Target,
    payload: Vec<u8>,
    reply_mode: UdpReplyMode,
    udp_sessions: &Arc<tokio::sync::Mutex<UdpSessionMap>>,
    next_pkt_id: &Arc<AtomicU16>,
) -> Result<()> {
    let tx = {
        let mut map = udp_sessions.lock().await;
        if let Some(existing) = map
            .get(&assoc_id)
            .and_then(|m| m.get(&target))
            .filter(|s| !s.tx.is_closed())
        {
            *existing.last_active.lock() = Instant::now();
            existing.tx.clone()
        } else {
            let origin = Origin::new(&state.name, peer).user(Some(user_idx));
            let flow = Flow::new(target.clone(), origin);
            let Some(mut assoc) = state.handler.associate(flow).await? else {
                return Ok(());
            };
            let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(256);
            let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));

            let recv_conn = conn.clone();
            let recv_target = target.clone();
            let recv_last_active = last_active.clone();
            let recv_pkt_id = next_pkt_id.clone();
            let recv_sessions = udp_sessions.clone();
            let worker_task = tokio::spawn(async move {
                if let Some((mut tx_half, mut rx_half)) = assoc.try_split() {
                    let send_loop = async move {
                        while let Some(data) = outgoing.recv().await {
                            if tx_half.send(data).await.is_err() {
                                break;
                            }
                        }
                    };
                    let recv_conn_inner = recv_conn.clone();
                    let recv_target_inner = recv_target.clone();
                    let recv_loop = async move {
                        while let Ok(pkt) = rx_half.recv().await {
                            *recv_last_active.lock() = Instant::now();
                            let reply_peer = rx_half.reply_peer();
                            let pkt_id = recv_pkt_id.fetch_add(1, Ordering::Relaxed);
                            if !forward_udp_reply(
                                &recv_conn_inner,
                                assoc_id,
                                pkt_id,
                                reply_mode,
                                reply_peer,
                                &recv_target_inner,
                                pkt,
                            )
                            .await
                            {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _ = send_loop => {}
                        _ = recv_loop => {}
                    }
                } else {
                    loop {
                        tokio::select! {
                            out = outgoing.recv() => {
                                let Some(data) = out else { break };
                                if assoc.send(data).await.is_err() {
                                    break;
                                }
                            }
                            inp = assoc.recv() => {
                                let Ok(pkt) = inp else { break };
                                *recv_last_active.lock() = Instant::now();
                                let reply_peer = assoc.reply_peer();
                                let pkt_id = recv_pkt_id.fetch_add(1, Ordering::Relaxed);
                                if !forward_udp_reply(
                                    &recv_conn,
                                    assoc_id,
                                    pkt_id,
                                    reply_mode,
                                    reply_peer,
                                    &recv_target,
                                    pkt,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                let mut guard = recv_sessions.lock().await;
                if let Some(targets) = guard.get_mut(&assoc_id) {
                    if targets.get(&recv_target).is_some_and(|s| s.tx.is_closed()) {
                        targets.remove(&recv_target);
                    }
                    if targets.is_empty() {
                        guard.remove(&assoc_id);
                    }
                }
            });

            map.entry(assoc_id).or_default().insert(
                target,
                TargetUdpSession {
                    tx: tx.clone(),
                    last_active,
                    worker_task,
                },
            );
            tx
        }
    };

    tx.send(payload)
        .await
        .map_err(|_| anyhow::anyhow!("tuic udp session closed"))
}

async fn forward_udp_reply(
    conn: &quinn::Connection,
    assoc_id: u16,
    pkt_id: u16,
    reply_mode: UdpReplyMode,
    reply_peer: Option<SocketAddr>,
    fallback_target: &Target,
    pkt: Vec<u8>,
) -> bool {
    let addr = reply_peer
        .map(Address::Socket)
        .unwrap_or_else(|| Address::from_target(fallback_target));
    match reply_mode {
        UdpReplyMode::Native => {
            let max_dgram = conn
                .max_datagram_size()
                .unwrap_or(DEFAULT_MAX_DATAGRAM_SIZE);
            let Ok(frames) = fragment_packet(assoc_id, pkt_id, &addr, &pkt, max_dgram) else {
                return true;
            };
            for raw in frames {
                if conn.send_datagram(Bytes::from(raw)).is_err() {
                    return false;
                }
            }
            true
        }
        UdpReplyMode::Quic => {
            let frame = PacketFrame {
                assoc_id,
                pkt_id,
                frag_total: 1,
                frag_id: 0,
                address: addr,
                payload: pkt,
            };
            let Ok(raw) = frame.encode() else {
                return true;
            };
            if let Ok(mut uni) = conn.open_uni().await {
                let _ = uni.write_all(&raw).await;
                let _ = uni.finish();
                true
            } else {
                false
            }
        }
    }
}
