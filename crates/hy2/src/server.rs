use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use calibox_transport::{Flow, Handler};
use quinn::{AsyncUdpSocket, Endpoint, Runtime};
use tokio::{
    io::{copy_bidirectional, join},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

use crate::{
    Inbound, TIMEOUT, auth, hop, masquerade::Site, obfs::Obfs, options::Tuning, tls, udp, wire,
};

// Keep room for new streams when UDP exchanges are waiting for replies.
const MAX_REQUESTS: usize = 384;
const UDP_THRESHOLD: usize = 256;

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
    config.validate()?;
    let site = config.masquerade.site()?;
    let endpoint = bind(listen, &config)?;
    Ok(run(endpoint, name, config, site, handler))
}

fn bind(listen: SocketAddr, config: &Inbound) -> Result<Endpoint> {
    let server = tls::server(config)?;
    let ports = config.hop_ports()?;
    let obfs = config.obfs.as_ref().map(Obfs::salamander).transpose()?;
    if ports.is_none() && obfs.is_none() {
        return Ok(Endpoint::server(server, listen)?);
    }
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut addresses = vec![listen];
    for port in ports.iter().flat_map(|ports| ports.iter()) {
        if port != listen.port() {
            addresses.push(SocketAddr::new(listen.ip(), port));
        }
    }
    let mut sockets = Vec::new();
    for address in addresses {
        let socket = std::net::UdpSocket::bind(address)
            .with_context(|| format!("binding HY2 port {}", address.port()))?;
        sockets.push(runtime.wrap_udp_socket(socket)?);
    }
    let mut socket: Arc<dyn AsyncUdpSocket> = if sockets.len() == 1 {
        sockets.remove(0)
    } else {
        Arc::new(hop::Listener::new(sockets))
    };
    if let Some(obfs) = obfs {
        socket = Arc::new(crate::obfs::Socket {
            inner: socket,
            obfs,
        });
    }
    Ok(Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        runtime,
    )?)
}

async fn run(
    endpoint: Endpoint,
    name: String,
    config: Inbound,
    site: Site,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let mut clients = JoinSet::new();
    let tuning = config.quic.tuning(false, config.enable_zero_rtt)?;
    let shared = Arc::new((config, site, tuning));
    loop {
        tokio::select! {
            Some(result) = clients.join_next(), if !clients.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "HY2 connection task stopped");
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { return Ok(()); };
                let shared = shared.clone();
                let name = name.clone();
                let handler = handler.clone();
                clients.spawn(async move {
                    if let Err(error) = connection(incoming, name, shared, handler).await {
                        tracing::debug!(%error, "HY2 connection ended");
                    }
                });
            }
        }
    }
}

async fn connection(
    incoming: quinn::Incoming,
    name: String,
    shared: Arc<(Inbound, Site, Tuning)>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let (config, site, tuning) = &*shared;
    let conn = if config.enable_zero_rtt {
        // Serve early data as it arrives instead of after the client's
        // Finished. A resumption ticket is single use, so a replayed first
        // flight is not accepted as early data again.
        match incoming.accept()?.into_0rtt() {
            Ok((conn, _)) => conn,
            Err(connecting) => timeout(TIMEOUT, connecting).await??,
        }
    } else {
        timeout(TIMEOUT, incoming).await??
    };
    tuning.apply(&conn);
    let (_http, udp_enabled, user) = auth::server(&conn, config, site).await?;
    let mut receiver = udp::Receiver::default();
    let mut packet_id = 0u16;
    let conn_id: u32 = rand::random();
    let udp_idle = if config.udp_idle_timeout != 0 {
        Duration::from_secs(config.udp_idle_timeout)
    } else {
        Duration::from_secs(60)
    };
    let mut udp_sessions: HashMap<u32, mpsc::Sender<(Flow, String, Vec<u8>)>> = HashMap::new();
    let mut udp_tasks = JoinSet::new();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(u32, String, Vec<u8>)>(256);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result? {
                    tracing::debug!(%error, "HY2 request failed");
                }
            }
            Some(_) = udp_tasks.join_next(), if !udp_tasks.is_empty() => {}
            stream = conn.accept_bi(), if tasks.len() < MAX_REQUESTS => {
                let (send, recv) = stream?;
                let source = conn.remote_address();
                let name = name.clone();
                let handler = handler.clone();
                tasks.spawn(relay(join(recv, send), source, name, user, handler));
            }
            packet = receiver.receive(&conn), if udp_enabled => {
                let packet = packet?;
                let Ok((host, port)) = wire::split_target(&packet.address) else { continue };
                let flow = Flow {user: Some(user), inbound: name.clone(), source: conn.remote_address(), host, port};
                let item = (flow, packet.address, packet.payload);
                let item = match udp_sessions.get(&packet.session) {
                    Some(tx) => match tx.try_send(item) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!("HY2 UDP session queue full, dropping datagram");
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(item)) => item,
                    },
                    None => item,
                };
                if udp_sessions.len() >= UDP_THRESHOLD {
                    udp_sessions.retain(|_, tx| !tx.is_closed());
                    if udp_sessions.len() >= UDP_THRESHOLD {
                        tracing::debug!("HY2 UDP session limit reached, dropping datagram");
                        continue;
                    }
                }
                let endpoint_id = ((u64::from(conn_id) << 32) | u64::from(packet.session)).to_be_bytes();
                let session_handler = handler
                    .clone()
                    .udp_endpoint(endpoint_id)
                    .unwrap_or_else(|| handler.clone());
                let (tx, mut rx) = mpsc::channel::<(Flow, String, Vec<u8>)>(64);
                let _ = tx.try_send(item);
                udp_sessions.insert(packet.session, tx);
                let reply_tx = reply_tx.clone();
                let session_id = packet.session;
                udp_tasks.spawn(async move {
                    let mut sessions = calibox_transport::udp::Sessions::<String>::new(UDP_THRESHOLD);
                    sessions.set_idle(udp_idle);
                    sessions.set_reply_peer(|address, peer| *address = peer.to_string());
                    let deadline = tokio::time::sleep(udp_idle);
                    tokio::pin!(deadline);
                    loop {
                        tokio::select! {
                            _ = &mut deadline => break,
                            pkt = rx.recv() => {
                                let Some((flow, address, payload)) = pkt else { break };
                                deadline.as_mut().reset(tokio::time::Instant::now() + udp_idle);
                                sessions.send(address, &session_handler, flow, payload);
                            }
                            (address, reply) = sessions.recv() => {
                                deadline.as_mut().reset(tokio::time::Instant::now() + udp_idle);
                                if reply_tx.send((session_id, address, reply)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Some((session, address, payload)) = reply_rx.recv(), if udp_enabled => {
                packet_id = packet_id.wrapping_add(1).max(1);
                let packet = udp::Packet { session, address, payload };
                if !matches!(timeout(TIMEOUT, packet.send(&conn, packet_id)).await, Ok(Ok(()))) {
                    tracing::debug!("HY2 UDP send failed");
                }
            }
        }
    }
}

async fn relay(
    mut io: impl calibox_transport::Io,
    source: SocketAddr,
    inbound: String,
    user: usize,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let (host, port) = timeout(TIMEOUT, wire::read_request(&mut io)).await??;
    let flow = Flow {
        user: Some(user),
        inbound,
        source,
        host,
        port,
    };
    let upstream = timeout(TIMEOUT, handler.open_tcp(flow)).await;
    wire::respond(&mut io, matches!(upstream, Ok(Ok(_)))).await?;
    let (mut upstream, close) = upstream??;
    close
        .run_until_cancelled(copy_bidirectional(&mut io, &mut upstream))
        .await
        .transpose()?;
    Ok(())
}
