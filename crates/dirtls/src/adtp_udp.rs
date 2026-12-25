//! Native ADTP Datagram UDP relay for standard VLESS over `adtp-*`.
//!
//! Inner datagram payload (after `calibox_adtp::dgram_mux` reassembly):
//! - Client -> Server: `[0x00 (1B)][vless_id: 16B][port: 2B BE][atype: 1/2/3][host][udp_payload]`
//! - Server -> Client: `[0x00 (1B)][port: 2B BE][atype: 1/2/3][host][udp_payload]`

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicU16;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use calibox_adtp::AdtpConnection;
use calibox_adtp::dgram_mux::{DgramSendHalf, FragmentAssembler, next_packet_id, send_fragmented};
use calibox_transport::udp::{Association, Datagram, DatagramRecv, DatagramSend, same_reply_family};
use calibox_transport::{Flow, Handler};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::config::Id;
use crate::{Server, splice, vless};

const PROTO_VERSION: u8 = 0x00;
const MAX_ASSOCIATIONS: usize = 1024;
const MAX_SERVER_SESSIONS: usize = 512;
const QUEUE_DEPTH: usize = 256;
const UDP_IDLE: Duration = Duration::from_secs(60);

type SourceKey = (u32, String, Option<usize>, SocketAddr);
type Reply = (String, Vec<u8>);

enum Route {
    Single(mpsc::Sender<Reply>),
    Shared(HashMap<SocketAddr, mpsc::Sender<Reply>>),
}

impl Route {
    fn sender(&self, address: &str) -> Option<&mpsc::Sender<Reply>> {
        match self {
            Self::Single(tx) => Some(tx),
            Self::Shared(peers) => {
                let sender = address.parse::<SocketAddr>().ok()?;
                peers.get(&sender).or_else(|| {
                    peers
                        .iter()
                        .filter(|(target, _)| same_reply_family(**target, sender))
                        .min_by_key(|(target, _)| *target)
                        .map(|(_, tx)| tx)
                })
            }
        }
    }
}

struct SharedSession {
    send: DgramSendHalf,
    target_map: Arc<Mutex<Route>>,
}

#[derive(Default)]
struct ClientTable {
    sessions: HashMap<u32, Arc<SharedSession>>,
    sources: HashMap<SourceKey, u32>,
    associations: usize,
}

#[derive(Default)]
pub(crate) struct ClientPool {
    table: Arc<Mutex<ClientTable>>,
}

impl ClientPool {
    pub(crate) fn evict_all(&self) {
        let mut table = self.table.lock().unwrap();
        table.sessions.clear();
        table.sources.clear();
    }

    pub(crate) fn associate(
        &self,
        conn: AdtpConnection,
        id: Id,
        flow: Flow,
    ) -> Result<Association> {
        let target_ip = format!("{}:{}", flow.host, flow.port)
            .parse::<SocketAddr>()
            .ok();
        let addr_bytes = vless::address(&flow)?;
        let source_key: SourceKey = (
            conn.cid(),
            flow.inbound.clone(),
            flow.user,
            flow.source,
        );
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);

        let (shared_session, sid, shared_key) = {
            let mut table = self.table.lock().unwrap();
            ensure!(
                table.associations < MAX_ASSOCIATIONS,
                "VLESS ADTP UDP association limit reached"
            );
            table
                .sessions
                .retain(|_, s| Arc::strong_count(s) > 1);
            let joined = target_ip.and_then(|target| {
                let sid = *table.sources.get(&source_key)?;
                let sess = table.sessions.get(&sid)?.clone();
                let mut route = sess.target_map.lock().unwrap();
                match &mut *route {
                    Route::Shared(peers) if !peers.contains_key(&target) => {
                        peers.insert(target, tx.clone());
                        drop(route);
                        Some((sess, sid))
                    }
                    _ => None,
                }
            });
            if let Some((sess, sid)) = joined {
                table.associations += 1;
                (sess, sid, Some(source_key))
            } else {
                let dgram = conn.open_datagram_session()?;
                let sid = dgram.session_id();
                let (send_half, mut recv_half) = dgram.split();
                let (route, shared_key) = match target_ip {
                    Some(target) if !table.sources.contains_key(&source_key) => {
                        table.sources.insert(source_key.clone(), sid);
                        (
                            Arc::new(Mutex::new(Route::Shared(HashMap::from([(target, tx)])))),
                            Some(source_key),
                        )
                    }
                    _ => (Arc::new(Mutex::new(Route::Single(tx))), None),
                };
                let sess = Arc::new(SharedSession {
                    send: send_half,
                    target_map: Arc::clone(&route),
                });
                table.sessions.insert(sid, Arc::clone(&sess));
                table.associations += 1;
                let table_cleanup = Arc::clone(&self.table);
                tokio::spawn(async move {
                    while let Ok(body) = recv_half.recv().await {
                        let Some((address, payload)) = decode_reply(&body) else {
                            continue;
                        };
                        let sender = route.lock().unwrap().sender(&address).cloned();
                        if let Some(tx) = sender {
                            let _ = tx.try_send((address, payload));
                        }
                    }
                    let mut table = table_cleanup.lock().unwrap();
                    table.sessions.remove(&sid);
                    table.sources.retain(|_, v| *v != sid);
                });
                (sess, sid, shared_key)
            }
        };

        let guard = Arc::new(ClientGuard {
            table: Arc::clone(&self.table),
            session: shared_session,
            sid,
            target_ip,
            shared_key,
        });
        let send = ClientSendHalf {
            guard: Arc::clone(&guard),
            id,
            addr_bytes,
        };
        let recv = ClientRecvHalf {
            _guard: guard,
            target_ip,
            reply_peer: None,
            rx,
        };
        Ok(Box::new(ClientAssoc {
            parts: Some((send, recv)),
        }))
    }
}

struct ClientGuard {
    table: Arc<Mutex<ClientTable>>,
    session: Arc<SharedSession>,
    sid: u32,
    target_ip: Option<SocketAddr>,
    shared_key: Option<SourceKey>,
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap();
        table.associations = table.associations.saturating_sub(1);
        let (Some(source_key), Some(target)) = (&self.shared_key, self.target_ip) else {
            table.sessions.remove(&self.sid);
            return;
        };
        let empty = {
            let mut route = self.session.target_map.lock().unwrap();
            if let Route::Shared(peers) = &mut *route {
                peers.remove(&target);
                peers.is_empty()
            } else {
                true
            }
        };
        if empty {
            table.sessions.remove(&self.sid);
            if table.sources.get(source_key) == Some(&self.sid) {
                table.sources.remove(source_key);
            }
        }
    }
}

struct ClientSendHalf {
    guard: Arc<ClientGuard>,
    id: Id,
    addr_bytes: Vec<u8>,
}

#[async_trait::async_trait]
impl DatagramSend for ClientSendHalf {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        let mut buf = Vec::with_capacity(1 + 16 + self.addr_bytes.len() + payload.len());
        buf.push(PROTO_VERSION);
        buf.extend_from_slice(&self.id);
        buf.extend_from_slice(&self.addr_bytes);
        buf.extend_from_slice(&payload);
        self.guard.session.send.send(&buf).map_err(Into::into)
    }
}

struct ClientRecvHalf {
    _guard: Arc<ClientGuard>,
    target_ip: Option<SocketAddr>,
    reply_peer: Option<SocketAddr>,
    rx: mpsc::Receiver<Reply>,
}

#[async_trait::async_trait]
impl DatagramRecv for ClientRecvHalf {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let (address, payload) = self
                .rx
                .recv()
                .await
                .context("VLESS ADTP UDP connection closed")?;
            if let Some(target) = self.target_ip {
                if let Ok(sender) = address.parse::<SocketAddr>() {
                    if !same_reply_family(target, sender) {
                        continue;
                    }
                    self.reply_peer = Some(sender);
                } else {
                    self.reply_peer = None;
                }
            } else {
                self.reply_peer = None;
            }
            return Ok(payload);
        }
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.reply_peer
    }
}

struct ClientAssoc {
    parts: Option<(ClientSendHalf, ClientRecvHalf)>,
}

#[async_trait::async_trait]
impl Datagram for ClientAssoc {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.parts
            .as_mut()
            .context("VLESS ADTP UDP association split")?
            .0
            .send(payload)
            .await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.parts
            .as_mut()
            .context("VLESS ADTP UDP association split")?
            .1
            .recv()
            .await
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.parts.as_ref().and_then(|(_, rx)| rx.reply_peer())
    }

    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        self.parts.take().map(|(tx, rx)| {
            (
                Box::new(tx) as Box<dyn DatagramSend>,
                Box::new(rx) as Box<dyn DatagramRecv>,
            )
        })
    }
}

fn parse_addr(data: &[u8]) -> Option<(String, u16, &[u8])> {
    if data.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let atype = data[2];
    let rest = &data[3..];
    match atype {
        1 => {
            if rest.len() < 4 {
                return None;
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            Some((ip.to_string(), port, &rest[4..]))
        }
        3 => {
            if rest.len() < 16 {
                return None;
            }
            let octets: [u8; 16] = rest[..16].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            Some((ip.to_string(), port, &rest[16..]))
        }
        2 => {
            let len = usize::from(*rest.first()?);
            let rest = &rest[1..];
            if rest.len() < len {
                return None;
            }
            let host = std::str::from_utf8(&rest[..len]).ok()?.to_owned();
            Some((host, port, &rest[len..]))
        }
        _ => None,
    }
}

fn encode_addr_str(addr: &str, out: &mut Vec<u8>) -> Result<()> {
    let (host, port) = if let Ok(sa) = addr.parse::<SocketAddr>() {
        (sa.ip().to_string(), sa.port())
    } else if let Some((h, p)) = addr.rsplit_once(':') {
        (h.trim_matches(['[', ']']).to_owned(), p.parse::<u16>()?)
    } else {
        anyhow::bail!("invalid reply address: {addr}");
    };
    out.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            ensure!(host.len() <= u8::MAX as usize, "reply host too long");
            out.push(2);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

fn decode_reply(body: &[u8]) -> Option<(String, Vec<u8>)> {
    if body.first().copied()? != PROTO_VERSION {
        return None;
    }
    let (host, port, payload) = parse_addr(&body[1..])?;
    let address = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port).to_string(),
        Err(_) => format!("{host}:{port}"),
    };
    Some((address, payload.to_vec()))
}

pub(crate) async fn serve_connection(
    conn: AdtpConnection,
    peer: SocketAddr,
    inbound: String,
    server: Arc<Server>,
    handler: Arc<dyn Handler>,
) {
    let mut assembler = FragmentAssembler::default();
    let mut sessions: HashMap<u32, mpsc::Sender<(Flow, String, Vec<u8>)>> = HashMap::new();
    let mut tasks = JoinSet::new();
    let pkt_ids = Arc::new(AtomicU16::new(0));
    let conn_id: u32 = rand::random();

    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            res = conn.recv_datagram() => {
                let Ok(frame) = res else { break };
                let Some((session_id, body)) = assembler.feed(frame) else { continue };
                if body.len() < 1 + 16 + 3 || body[0] != PROTO_VERSION {
                    continue;
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(&body[1..17]);
                let Some(&(user, _)) = server.users.get(&id) else {
                    continue;
                };
                let Some((host, port, payload)) = parse_addr(&body[17..]) else {
                    continue;
                };
                if splice::validate(&host, port).is_err() {
                    continue;
                }
                let address = match host.parse::<IpAddr>() {
                    Ok(ip) => SocketAddr::new(ip, port).to_string(),
                    Err(_) => format!("{host}:{port}"),
                };
                let flow = Flow {
                    user: Some(user),
                    inbound: inbound.clone(),
                    host,
                    port,
                    source: peer,
                    ingress: Default::default(),
                };
                let item = (flow, address, payload.to_vec());
                let item = match sessions.get(&session_id) {
                    Some(tx) => match tx.try_send(item) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(item)) => item,
                    },
                    None => item,
                };
                if sessions.len() >= MAX_SERVER_SESSIONS {
                    sessions.retain(|_, tx| !tx.is_closed());
                    if sessions.len() >= MAX_SERVER_SESSIONS {
                        continue;
                    }
                }
                let endpoint_id =
                    ((u64::from(conn_id) << 32) | u64::from(session_id)).to_be_bytes();
                let session_handler = handler
                    .clone()
                    .udp_endpoint(endpoint_id)
                    .unwrap_or_else(|| handler.clone());
                let (tx, mut rx) = mpsc::channel::<(Flow, String, Vec<u8>)>(QUEUE_DEPTH);
                let _ = tx.try_send(item);
                sessions.insert(session_id, tx);
                let reply_conn = conn.clone();
                let reply_ids = Arc::clone(&pkt_ids);
                tasks.spawn(async move {
                    let mut upstream =
                        calibox_transport::udp::Sessions::<String>::new(MAX_SERVER_SESSIONS);
                    upstream.set_idle(UDP_IDLE);
                    upstream.set_reply_peer(|addr, p| *addr = p.to_string());
                    let deadline = tokio::time::sleep(UDP_IDLE);
                    tokio::pin!(deadline);
                    loop {
                        tokio::select! {
                            _ = &mut deadline => break,
                            pkt = rx.recv() => {
                                let Some((flow, address, payload)) = pkt else { break };
                                deadline.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE);
                                upstream.send(address, &session_handler, flow, payload);
                            }
                            (address, reply) = upstream.recv() => {
                                deadline.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE);
                                let mut out = Vec::with_capacity(1 + 32 + reply.len());
                                out.push(PROTO_VERSION);
                                if encode_addr_str(&address, &mut out).is_err() {
                                    continue;
                                }
                                out.extend_from_slice(&reply);
                                if send_fragmented(
                                    &reply_conn,
                                    session_id,
                                    || next_packet_id(&reply_ids),
                                    &out,
                                )
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}
