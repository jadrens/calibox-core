use std::{
    collections::{HashMap, hash_map::Entry},
    io::ErrorKind,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use bytes::BytesMut;
use calibox_transport::{
    Client as Source, Flow, Handler,
    udp::{Association, Datagram, same_reply_family},
};
use shadowsocks::relay::{
    Address,
    udprelay::{MAXIMUM_UDP_PAYLOAD_SIZE, crypto_io, options::UdpSocketControlData as Control},
};
use tokio::{
    net::UdpSocket,
    sync::{
        OnceCell,
        mpsc::{self, error::TrySendError},
        oneshot,
    },
    task::JoinSet,
    time::{Instant, interval, timeout},
};

use crate::{Endpoint, SETUP_TIMEOUT, from_address, inbound_flow};

const MAX_SESSIONS: usize = 512;
const QUEUE_DEPTH: usize = 256;
pub(super) const UDP_BUF_SIZE: usize = 2 * 1024 * 1024;
const IDLE: Duration = Duration::from_secs(120);
const MAX_WIRE: usize = 65507;

#[cfg(unix)]
fn tune_udp_buffers(socket: &impl std::os::fd::AsFd) {
    let sock = socket2::SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(UDP_BUF_SIZE);
    let _ = sock.set_send_buffer_size(UDP_BUF_SIZE);
}

#[cfg(not(unix))]
fn tune_udp_buffers<T>(_socket: &T) {}

// SIP022 packet numbers are scoped to the sender session, across destinations.
#[derive(Default)]
struct Window {
    high: u64,
    seen: u128,
}

impl Window {
    fn accept(&mut self, id: u64) -> bool {
        if id > self.high {
            let distance = id - self.high;
            self.seen = if distance >= 128 {
                0
            } else {
                self.seen << distance
            };
            self.high = id;
        }
        let distance = self.high - id;
        if distance >= 128 || self.seen & (1 << distance) != 0 {
            return false;
        }
        self.seen |= 1 << distance;
        true
    }
}

#[derive(Default)]
struct Sessions(HashMap<u64, (Instant, Window)>);

impl Sessions {
    fn accept(&mut self, session: u64, packet: u64, limit: usize) -> bool {
        if self.0.len() >= limit && !self.0.contains_key(&session) {
            self.expire();
            if self.0.len() >= limit {
                return false;
            }
        }
        let (last, window) = self
            .0
            .entry(session)
            .or_insert_with(|| (Instant::now(), Window::default()));
        if !window.accept(packet) {
            return false;
        }
        *last = Instant::now();
        true
    }

    fn expire(&mut self) {
        self.0.retain(|_, (last, _)| last.elapsed() < IDLE);
    }
}

enum Direction {
    Request,
    Reply,
}

fn next_packet_id(counter: &AtomicU64) -> Result<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map(|prev| prev + 1)
        .map_err(|_| anyhow!("SS2022 packet counter exhausted"))
}

impl Endpoint {
    fn encode(
        &self,
        direction: Direction,
        addr: &Address,
        ctrl: &mut Control,
        data: &[u8],
    ) -> Result<BytesMut> {
        ensure!(data.len() <= MAX_WIRE, "oversized UDP payload");
        if let Some((custom_kind, master_key)) = self.custom_cipher {
            let capacity = data.len() + addr.serialized_len() + 128;
            let mut wire = BytesMut::with_capacity(capacity);
            crate::custom_cipher::encrypt_udp_packet(
                custom_kind,
                &master_key,
                matches!(direction, Direction::Request),
                addr,
                ctrl,
                data,
                &mut wire,
            );
            ensure!(wire.len() <= MAX_WIRE, "oversized Shadowsocks UDP datagram");
            if custom_kind.has_udp_salt() {
                self.check_salt_replay(self.config.method(), &wire[..32])?;
            }
            return Ok(wire);
        }
        let method = self.config.method();
        let key = self.config.key();
        let identity_keys = self.config.identity_keys();
        // Reserve space for payload, address, EIH headers, AEAD overhead, and optional SIP022 padding.
        let capacity = data.len()
            + addr.serialized_len()
            + identity_keys.len() * 16
            + 80
            + if data.is_empty() { 900 } else { 0 };
        let mut wire = BytesMut::with_capacity(capacity);
        match direction {
            Direction::Request => crypto_io::encrypt_client_payload(
                &self.context,
                method,
                key,
                addr,
                ctrl,
                identity_keys,
                data,
                &mut wire,
            ),
            Direction::Reply => crypto_io::encrypt_server_payload(
                &self.context,
                method,
                key,
                addr,
                ctrl,
                data,
                &mut wire,
            ),
        }
        ensure!(wire.len() <= MAX_WIRE, "oversized Shadowsocks UDP datagram");
        if method.is_aead() {
            self.check_salt_replay(method, &wire[..method.salt_len()])?;
        }
        Ok(wire)
    }

    fn decode(
        &self,
        direction: Direction,
        wire: &mut [u8],
    ) -> Option<(usize, Address, Option<Control>)> {
        if let Some((custom_kind, master_key)) = self.custom_cipher {
            let (addr, payload, ctrl) = crate::custom_cipher::decrypt_udp_packet(
                &self.context,
                self.client_replay.as_deref(),
                custom_kind,
                &master_key,
                matches!(direction, Direction::Request),
                wire,
            )
            .ok()?;
            let len = payload.len();
            wire[..len].copy_from_slice(&payload);
            return Some((len, addr, ctrl));
        }
        let method = self.config.method();
        let key = self.config.key();
        // Decryption moves the payload to offset zero. Save the v1 salt first and
        // register it only after authentication. SIP022 uses session windows.
        let mut salt_buf = [0u8; 64];
        let salt_len = if method.is_aead() {
            let len = method.salt_len();
            if len > salt_buf.len() {
                return None;
            }
            salt_buf[..len].copy_from_slice(wire.get(..len)?);
            Some(len)
        } else {
            None
        };
        let result = match direction {
            Direction::Request => {
                crypto_io::decrypt_client_payload(&self.context, method, key, wire, None)
            }
            Direction::Reply => crypto_io::decrypt_server_payload(&self.context, method, key, wire),
        }
        .ok()?;
        if let Some(len) = salt_len {
            self.check_salt_replay(method, &salt_buf[..len]).ok()?;
        }
        Some(result)
    }
}

struct Reply {
    sender: Option<SocketAddr>,
    data: Vec<u8>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum TargetKey {
    Ip(SocketAddr),
    Domain(String, u16),
}

#[derive(Default)]
struct Peers {
    next_id: u64,
    ips: HashMap<SocketAddr, (u64, mpsc::Sender<Reply>)>,
    domains: HashMap<u16, Vec<(u64, String, mpsc::Sender<Reply>)>>,
}

impl Peers {
    fn insert(&mut self, target: &Address, tx: mpsc::Sender<Reply>) -> Option<(TargetKey, u64)> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        match target {
            Address::SocketAddress(addr) => match self.ips.entry(*addr) {
                Entry::Vacant(slot) => {
                    slot.insert((id, tx));
                    Some((TargetKey::Ip(*addr), id))
                }
                Entry::Occupied(mut slot) if slot.get().1.is_closed() => {
                    slot.insert((id, tx));
                    Some((TargetKey::Ip(*addr), id))
                }
                Entry::Occupied(_) => None,
            },
            Address::DomainNameAddress(host, port) => {
                let entries = self.domains.entry(*port).or_default();
                entries.retain(|(_, _, s)| !s.is_closed());
                if entries.iter().any(|(_, existing, _)| existing == host) {
                    return None;
                }
                entries.push((id, host.clone(), tx));
                Some((TargetKey::Domain(host.clone(), *port), id))
            }
        }
    }

    fn remove(&mut self, key: &TargetKey, id: u64) {
        match key {
            TargetKey::Ip(addr) => {
                if self.ips.get(addr).is_some_and(|(cur, _)| *cur == id) {
                    self.ips.remove(addr);
                }
            }
            TargetKey::Domain(_, port) => {
                if let Entry::Occupied(mut slot) = self.domains.entry(*port) {
                    slot.get_mut().retain(|(cur, _, _)| *cur != id);
                    if slot.get().is_empty() {
                        slot.remove();
                    }
                }
            }
        }
    }

    fn clear(&mut self) {
        self.ips.clear();
        self.domains.clear();
    }

    fn single_live_domain(&self) -> Option<mpsc::Sender<Reply>> {
        let mut live = self
            .domains
            .values()
            .flat_map(|entries| entries.iter())
            .filter(|(_, _, tx)| !tx.is_closed())
            .map(|(_, _, tx)| tx);
        let first = live.next()?;
        if live.next().is_none() {
            Some(first.clone())
        } else {
            None
        }
    }

    fn route(&self, sender: &Address) -> Vec<mpsc::Sender<Reply>> {
        match sender {
            Address::SocketAddress(addr) => {
                if let Some((_, tx)) = self.ips.get(addr)
                    && !tx.is_closed()
                {
                    return vec![tx.clone()];
                }
                if let Some(entries) = self.domains.get(&addr.port()) {
                    let matched: Vec<_> = entries
                        .iter()
                        .filter(|(_, _, tx)| !tx.is_closed())
                        .map(|(_, _, tx)| tx.clone())
                        .collect();
                    if !matched.is_empty() {
                        return matched;
                    }
                }
                // Fullcone EIF: accept unsolicited replies from a third-party peer
                // on the same IP family as an active target.
                if let Some((_, (_, tx))) = self
                    .ips
                    .iter()
                    .filter(|(target, (_, tx))| {
                        !tx.is_closed() && same_reply_family(**target, *addr)
                    })
                    .min_by_key(|(target, _)| *target)
                {
                    return vec![tx.clone()];
                }
                if let Some(tx) = self.single_live_domain() {
                    return vec![tx];
                }
                Vec::new()
            }
            Address::DomainNameAddress(host, port) => {
                if let Some(entries) = self.domains.get(port) {
                    if let Some((_, _, tx)) = entries
                        .iter()
                        .find(|(_, expected, tx)| expected == host && !tx.is_closed())
                    {
                        return vec![tx.clone()];
                    }
                    let matched: Vec<_> = entries
                        .iter()
                        .filter(|(_, _, tx)| !tx.is_closed())
                        .map(|(_, _, tx)| tx.clone())
                        .collect();
                    if !matched.is_empty() {
                        return matched;
                    }
                }
                if let Some(tx) = self.single_live_domain() {
                    return vec![tx];
                }
                Vec::new()
            }
        }
    }
}

struct SendPacket {
    wire: Vec<u8>,
    done: oneshot::Sender<Result<()>>,
}

struct SharedSession {
    endpoint: Arc<Endpoint>,
    client_session_id: u64,
    packet_id: AtomicU64,
    tx: OnceCell<mpsc::Sender<SendPacket>>,
    peers: Arc<Mutex<Peers>>,
    owner: Option<(Weak<Pool>, Source)>,
}

impl SharedSession {
    fn new(endpoint: Arc<Endpoint>, owner: Option<(Weak<Pool>, Source)>) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            client_session_id: rand::random(),
            packet_id: AtomicU64::new(0),
            tx: OnceCell::new(),
            peers: Arc::new(Mutex::new(Peers::default())),
            owner,
        })
    }

    fn is_closed(&self) -> bool {
        self.tx.get().is_some_and(mpsc::Sender::is_closed)
    }

    async fn sender(&self) -> Result<&mpsc::Sender<SendPacket>> {
        self.tx
            .get_or_try_init(|| async {
                let socket = open_client_socket(&self.endpoint).await?;
                let (send_tx, send_rx) = mpsc::channel(QUEUE_DEPTH);
                tokio::spawn(client_pump(
                    socket,
                    self.endpoint.clone(),
                    self.client_session_id,
                    send_rx,
                    self.peers.clone(),
                ));
                Ok(send_tx)
            })
            .await
    }
}

impl Drop for SharedSession {
    fn drop(&mut self) {
        if let Some((pool, source)) = self.owner.take()
            && let Some(pool) = pool.upgrade()
            && let Ok(mut sessions) = pool.sessions.lock()
            && let Entry::Occupied(entry) = sessions.entry(source)
            && std::ptr::eq(entry.get().as_ptr(), self as *const Self)
        {
            entry.remove();
        }
    }
}

/// Shares one SS/SS2022 UDP session (client_session_id + socket) per client source
/// across destinations so the server preserves Endpoint-Independent Mapping (Fullcone EIM).
#[derive(Default)]
pub(super) struct Pool {
    sessions: Mutex<HashMap<Source, Weak<SharedSession>>>,
}

impl Pool {
    pub(super) async fn associate(
        self: &Arc<Self>,
        endpoint: Arc<Endpoint>,
        source: Source,
        target: Address,
    ) -> Result<Association> {
        let assoc = self.register(endpoint, source, target);
        assoc.session.sender().await?;
        Ok(Box::new(assoc))
    }

    fn register(
        self: &Arc<Self>,
        endpoint: Arc<Endpoint>,
        source: Source,
        target: Address,
    ) -> ClientAssoc {
        let shared = {
            let mut sessions = self.sessions.lock().unwrap();
            let existing = sessions
                .get(&source)
                .and_then(Weak::upgrade)
                .filter(|s| !s.is_closed());
            match existing {
                Some(session) => session,
                None => {
                    let session = SharedSession::new(
                        endpoint.clone(),
                        Some((Arc::downgrade(self), source.clone())),
                    );
                    sessions.insert(source, Arc::downgrade(&session));
                    session
                }
            }
        };

        let (reply_tx, reply_rx) = mpsc::channel(QUEUE_DEPTH);
        let registered = shared.peers.lock().unwrap().insert(&target, reply_tx);
        let (session, key, id) = match registered {
            Some((key, id)) => (shared, key, id),
            None => {
                // Conflicting concurrent association for the exact same IP or domain
                // on this source: isolate it on a private session to avoid misrouting replies.
                let private = SharedSession::new(endpoint, None);
                let (private_tx, private_rx) = mpsc::channel(QUEUE_DEPTH);
                let (key, id) = private
                    .peers
                    .lock()
                    .unwrap()
                    .insert(&target, private_tx)
                    .expect("fresh private session has no conflicting peer");
                return ClientAssoc {
                    session: private,
                    target,
                    key,
                    id,
                    rx: private_rx,
                    reply_peer: None,
                };
            }
        };

        ClientAssoc {
            session,
            target,
            key,
            id,
            rx: reply_rx,
            reply_peer: None,
        }
    }
}

struct AdtpDgramAssoc(calibox_adtp::dgram_mux::DgramSession);

#[async_trait]
impl Datagram for AdtpDgramAssoc {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.0.send(&packet).map_err(Into::into)
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let body = self.0.recv().await?;
        Ok(body.to_vec())
    }
}

async fn open_client_socket(endpoint: &Endpoint) -> Result<Association> {
    if let Some(adtp) = &endpoint.adtp {
        let conn = adtp.connection().await?;
        return Ok(Box::new(AdtpDgramAssoc(conn.open_datagram_session()?)));
    }
    let addr = endpoint.config.addr();
    let host = addr.host();
    endpoint
        .upstream
        .udp(&host, addr.port(), &endpoint.options)
        .await
}

fn is_transient_udp_io_error(err: &std::io::Error) -> bool {
    let transient_kind = matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::TimedOut
    );
    #[cfg(unix)]
    let transient_os = matches!(
        err.raw_os_error(),
        Some(
            libc::EMSGSIZE
                | libc::ECONNRESET
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
        )
    );
    #[cfg(windows)]
    let transient_os = matches!(
        err.raw_os_error(),
        Some(10040 | 10050 | 10051 | 10052 | 10054 | 10055 | 10060 | 10061 | 10064 | 10065)
    );
    #[cfg(not(any(unix, windows)))]
    let transient_os = false;
    transient_kind || transient_os
}

fn is_transient_udp_error(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .is_some_and(is_transient_udp_io_error)
}

async fn client_pump(
    mut socket: Association,
    endpoint: Arc<Endpoint>,
    client_session_id: u64,
    mut send_rx: mpsc::Receiver<SendPacket>,
    peers: Arc<Mutex<Peers>>,
) {
    let mut replies = Sessions::default();
    loop {
        tokio::select! {
            packet = send_rx.recv() => {
                let Some(SendPacket { wire, done }) = packet else {
                    break;
                };
                let res = match timeout(SETUP_TIMEOUT, socket.send(wire)).await {
                    Ok(res) => res,
                    Err(err) => Err(err.into()),
                };
                let _ = done.send(res);
            }
            received = socket.recv() => {
                let mut buf = match received {
                    Ok(buf) => buf,
                    Err(err) if is_transient_udp_error(&err) => {
                        tracing::debug!(%err, "ignoring transient Shadowsocks UDP client recv error");
                        continue;
                    }
                    Err(_) => break,
                };
                let Some((len, source, ctrl)) = endpoint.decode(Direction::Reply, &mut buf) else {
                    continue;
                };
                if let Some(ctrl) = ctrl
                    && (ctrl.client_session_id != client_session_id
                        || !replies.accept(ctrl.server_session_id, ctrl.packet_id, 64))
                {
                    continue;
                }
                buf.truncate(len);
                let targets = peers.lock().unwrap().route(&source);
                if !targets.is_empty() {
                    let sender = match source {
                        Address::SocketAddress(addr) => Some(addr),
                        Address::DomainNameAddress(_, _) => None,
                    };
                    let mut iter = targets.into_iter().peekable();
                    while let Some(tx) = iter.next() {
                        let data = if iter.peek().is_some() {
                            buf.clone()
                        } else {
                            std::mem::take(&mut buf)
                        };
                        let _ = tx.try_send(Reply { sender, data });
                    }
                }
            }
        }
    }
    if let Ok(mut guard) = peers.lock() {
        guard.clear();
    }
}

struct ClientAssoc {
    session: Arc<SharedSession>,
    target: Address,
    key: TargetKey,
    id: u64,
    rx: mpsc::Receiver<Reply>,
    reply_peer: Option<SocketAddr>,
}

impl Drop for ClientAssoc {
    fn drop(&mut self) {
        if let Ok(mut peers) = self.session.peers.lock() {
            peers.remove(&self.key, self.id);
        }
    }
}

#[async_trait]
impl Datagram for ClientAssoc {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let mut control = Control::default();
        control.client_session_id = self.session.client_session_id;
        control.packet_id = next_packet_id(&self.session.packet_id)?;
        let wire = self.session.endpoint.encode(
            Direction::Request,
            &self.target,
            &mut control,
            &packet,
        )?;
        let tx = self.session.sender().await?;
        let (done_tx, done_rx) = oneshot::channel();
        timeout(
            SETUP_TIMEOUT,
            tx.send(SendPacket {
                wire: wire.into(),
                done: done_tx,
            }),
        )
        .await?
        .map_err(|_| anyhow!("Shadowsocks UDP session closed"))?;
        timeout(SETUP_TIMEOUT, done_rx)
            .await?
            .context("Shadowsocks UDP session closed")?
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        timeout(IDLE, async {
            loop {
                let Some(reply) = self.rx.recv().await else {
                    bail!("Shadowsocks UDP session closed");
                };
                if let Address::SocketAddress(target) = self.target {
                    let Some(sender) = reply.sender else {
                        continue;
                    };
                    if !same_reply_family(target, sender) {
                        continue;
                    }
                    self.reply_peer = Some(sender);
                } else {
                    self.reply_peer = None;
                }
                return Ok(reply.data);
            }
        })
        .await?
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.reply_peer
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum RouteClient {
    Session(u64),
    Dgram(u32),
    Peer(SocketAddr),
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Route {
    client: RouteClient,
    target: Address,
}

impl Route {
    fn session(&self) -> Option<u64> {
        match self.client {
            RouteClient::Session(cid) => Some(cid),
            RouteClient::Dgram(_) | RouteClient::Peer(_) => None,
        }
    }
}

struct Server {
    socket: UdpSocket,
    endpoint: Arc<Endpoint>,
    handler: Arc<dyn Handler>,
}

pub(crate) async fn serve_adtp(
    conn: calibox_adtp::AdtpConnection,
    peer: SocketAddr,
    name: String,
    endpoint: Arc<Endpoint>,
    handler: Arc<dyn Handler>,
) {
    let mut assembler = calibox_adtp::dgram_mux::FragmentAssembler::default();
    let mut tasks = JoinSet::new();
    let mut routes: HashMap<Route, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut server_sessions: HashMap<u64, (u64, Arc<AtomicU64>)> = HashMap::new();
    let mut session_dgram_ids: HashMap<u64, Arc<AtomicU32>> = HashMap::new();
    let mut requests = Sessions::default();
    let mut sweep = interval(IDLE / 2);
    let reply_pkt_ids = Arc::new(AtomicU16::new(0));
    loop {
        tokio::select! {
            _ = sweep.tick() => requests.expire(),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(route) => {
                        if routes.get(&route).is_some_and(mpsc::Sender::is_closed) {
                            routes.remove(&route);
                            if let Some(cid) = route.session()
                                && !routes.keys().any(|r| r.session() == Some(cid))
                            {
                                server_sessions.remove(&cid);
                                session_dgram_ids.remove(&cid);
                            }
                        }
                    }
                    Err(_) => {
                        routes.retain(|_, tx| !tx.is_closed());
                        server_sessions.retain(|cid, _| {
                            routes.keys().any(|r| r.session() == Some(*cid))
                        });
                        session_dgram_ids.retain(|cid, _| {
                            routes.keys().any(|r| r.session() == Some(*cid))
                        });
                    }
                }
            }
            received = conn.recv_datagram() => {
                let Ok(frame) = received else { break };
                let Some((dgram_sid, body)) = assembler.feed(frame) else { continue };
                let mut buf = body.to_vec();
                let Some((len, target, ctrl)) = endpoint.decode(Direction::Request, &mut buf) else {
                    continue;
                };
                if let Some(control) = &ctrl
                    && !requests.accept(control.client_session_id, control.packet_id, MAX_SESSIONS * 8)
                {
                    continue;
                }
                let session = ctrl.map(|c| c.client_session_id);
                let reply_sid = if let Some(cid) = session {
                    let slot = session_dgram_ids
                        .entry(cid)
                        .or_insert_with(|| Arc::new(AtomicU32::new(dgram_sid)))
                        .clone();
                    slot.store(dgram_sid, Ordering::Relaxed);
                    slot
                } else {
                    Arc::new(AtomicU32::new(dgram_sid))
                };
                let route = Route {
                    client: match session {
                        Some(cid) => RouteClient::Session(cid),
                        None => RouteClient::Dgram(dgram_sid),
                    },
                    target,
                };
                buf.truncate(len);
                let first = match routes.get(&route) {
                    Some(tx) => match tx.try_send(buf) {
                        Ok(()) | Err(TrySendError::Full(_)) => continue,
                        Err(TrySendError::Closed(data)) => data,
                    },
                    None => buf,
                };
                if tasks.len() >= MAX_SESSIONS {
                    continue;
                }
                let Ok(flow) = inbound_flow(&name, peer, from_address(&route.target)) else { continue };
                let (server_session_id, server_packet_id) = match session {
                    Some(cid) => server_sessions
                        .entry(cid)
                        .or_insert_with(|| (rand::random(), Arc::new(AtomicU64::new(0))))
                        .clone(),
                    None => (rand::random(), Arc::new(AtomicU64::new(0))),
                };
                let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
                routes.insert(route.clone(), tx);
                let ep = endpoint.clone();
                let h = handler.clone();
                let reply_conn = conn.clone();
                let reply_ids = Arc::clone(&reply_pkt_ids);
                tasks.spawn(async move {
                    let _ = relay_adtp(
                        &ep,
                        &h,
                        &reply_conn,
                        reply_sid,
                        reply_ids,
                        &route,
                        flow,
                        first,
                        rx,
                        server_session_id,
                        server_packet_id,
                    )
                    .await;
                    route
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_adtp(
    endpoint: &Endpoint,
    base_handler: &Arc<dyn Handler>,
    conn: &calibox_adtp::AdtpConnection,
    reply_sid: Arc<AtomicU32>,
    reply_ids: Arc<AtomicU16>,
    route: &Route,
    flow: Flow,
    first: Vec<u8>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    server_session_id: u64,
    server_packet_id: Arc<AtomicU64>,
) -> Result<()> {
    let mut control = Control::default();
    control.client_session_id = route.session().unwrap_or_default();
    control.server_session_id = server_session_id;
    let handler = match route.session() {
        Some(cid) => base_handler
            .clone()
            .udp_endpoint(cid.to_be_bytes())
            .unwrap_or_else(|| base_handler.clone()),
        None => base_handler.clone(),
    };
    let send_reply = |source: &Address, ctrl: &mut Control, data: &[u8]| -> Result<()> {
        ctrl.packet_id = next_packet_id(&server_packet_id)?;
        let wire = endpoint.encode(Direction::Reply, source, ctrl, data)?;
        calibox_adtp::dgram_mux::send_fragmented(
            conn,
            reply_sid.load(Ordering::Relaxed),
            || calibox_adtp::dgram_mux::next_packet_id(&reply_ids),
            &wire,
        )?;
        Ok(())
    };
    let upstream = timeout(SETUP_TIMEOUT, handler.associate(flow.clone())).await??;
    if let Some(mut session) = upstream {
        timeout(SETUP_TIMEOUT, session.send(first)).await??;
        let deadline = tokio::time::sleep(IDLE);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(data) = packet else { return Ok(()) };
                    deadline.as_mut().reset(Instant::now() + IDLE);
                    timeout(SETUP_TIMEOUT, session.send(data)).await??;
                }
                reply = session.recv() => {
                    deadline.as_mut().reset(Instant::now() + IDLE);
                    let data = reply?;
                    let source = session
                        .reply_peer()
                        .map(Address::SocketAddress)
                        .unwrap_or_else(|| route.target.clone());
                    send_reply(&source, &mut control, &data)?;
                }
                _ = &mut deadline => return Ok(()),
            }
        }
    }
    let mut packet = Some(first);
    while let Some(data) = packet {
        let reply = timeout(SETUP_TIMEOUT, handler.exchange(flow.clone(), data)).await??;
        send_reply(&route.target, &mut control, &reply)?;
        packet = timeout(IDLE, packets.recv()).await?;
    }
    Ok(())
}

pub(super) async fn serve(
    socket: UdpSocket,
    name: &str,
    endpoint: Arc<Endpoint>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    tune_udp_buffers(&socket);
    let server = Arc::new(Server {
        socket,
        endpoint,
        handler,
    });
    let mut tasks = JoinSet::new();
    let mut routes: HashMap<Route, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut server_sessions: HashMap<u64, (u64, Arc<AtomicU64>)> = HashMap::new();
    let mut session_peers: HashMap<u64, Arc<Mutex<SocketAddr>>> = HashMap::new();
    let mut requests = Sessions::default();
    let mut sweep = interval(IDLE / 2);
    let mut buf = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    loop {
        tokio::select! {
            _ = sweep.tick() => requests.expire(),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(route) => {
                        // A packet may have already started a replacement worker.
                        if routes.get(&route).is_some_and(mpsc::Sender::is_closed) {
                            routes.remove(&route);
                            if let Some(cid) = route.session()
                                && !routes.keys().any(|r| r.session() == Some(cid))
                            {
                                server_sessions.remove(&cid);
                                session_peers.remove(&cid);
                            }
                        }
                    }
                    Err(_) => {
                        routes.retain(|_, tx| !tx.is_closed());
                        server_sessions.retain(|cid, _| {
                            routes.keys().any(|r| r.session() == Some(*cid))
                        });
                        session_peers.retain(|cid, _| {
                            routes.keys().any(|r| r.session() == Some(*cid))
                        });
                    }
                }
            }
            received = server.socket.recv_from(&mut buf) => {
                let (n, peer) = match received {
                    Ok(pair) => pair,
                    Err(err) if is_transient_udp_io_error(&err) => {
                        tracing::debug!(%err, "ignoring transient Shadowsocks UDP recv error");
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                };
                let Some((len, target, ctrl)) = server.endpoint.decode(Direction::Request, &mut buf[..n]) else {
                    continue;
                };
                if let Some(control) = &ctrl
                    && !requests.accept(control.client_session_id, control.packet_id, MAX_SESSIONS * 8) {
                    continue;
                }
                let session = ctrl.map(|c| c.client_session_id);
                // Update the tracked peer address for authenticated SIP022 sessions
                // so client NAT port roaming preserves the existing Fullcone mapping.
                let peer_slot = if let Some(cid) = session {
                    let slot = session_peers
                        .entry(cid)
                        .or_insert_with(|| Arc::new(Mutex::new(peer)))
                        .clone();
                    *slot.lock().unwrap() = peer;
                    slot
                } else {
                    Arc::new(Mutex::new(peer))
                };
                let route = Route {
                    client: match session {
                        Some(cid) => RouteClient::Session(cid),
                        None => RouteClient::Peer(peer),
                    },
                    target,
                };
                let packet = buf[..len].to_vec();
                let first = match routes.get(&route) {
                    Some(tx) => match tx.try_send(packet) {
                        Ok(()) | Err(TrySendError::Full(_)) => continue,
                        Err(TrySendError::Closed(data)) => data,
                    },
                    None => packet,
                };
                if tasks.len() >= MAX_SESSIONS {
                    continue;
                }
                let Ok(flow) = inbound_flow(name, peer, from_address(&route.target)) else { continue };
                let (server_session_id, server_packet_id) = match session {
                    Some(cid) => server_sessions
                        .entry(cid)
                        .or_insert_with(|| (rand::random(), Arc::new(AtomicU64::new(0))))
                        .clone(),
                    None => (rand::random(), Arc::new(AtomicU64::new(0))),
                };
                let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
                routes.insert(route.clone(), tx);
                let server = server.clone();
                tasks.spawn(async move {
                    let _ = server
                        .relay(&route, peer_slot, flow, first, rx, server_session_id, server_packet_id)
                        .await;
                    route
                });
            }
        }
    }
}

impl Server {
    #[allow(clippy::too_many_arguments)]
    async fn relay(
        &self,
        route: &Route,
        peer: Arc<Mutex<SocketAddr>>,
        flow: Flow,
        first: Vec<u8>,
        mut packets: mpsc::Receiver<Vec<u8>>,
        server_session_id: u64,
        server_packet_id: Arc<AtomicU64>,
    ) -> Result<()> {
        let mut control = Control::default();
        control.client_session_id = route.session().unwrap_or_default();
        control.server_session_id = server_session_id;
        let handler = match route.session() {
            Some(cid) => self
                .handler
                .clone()
                .udp_endpoint(cid.to_be_bytes())
                .unwrap_or_else(|| self.handler.clone()),
            None => self.handler.clone(),
        };
        let upstream = timeout(SETUP_TIMEOUT, handler.associate(flow.clone())).await??;
        if let Some(mut session) = upstream {
            timeout(SETUP_TIMEOUT, session.send(first)).await??;
            let deadline = tokio::time::sleep(IDLE);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    packet = packets.recv() => {
                        let Some(data) = packet else { return Ok(()) };
                        deadline.as_mut().reset(Instant::now() + IDLE);
                        timeout(SETUP_TIMEOUT, session.send(data)).await??;
                    }
                    reply = session.recv() => {
                        deadline.as_mut().reset(Instant::now() + IDLE);
                        let data = reply?;
                        let source = session
                            .reply_peer()
                            .map(Address::SocketAddress)
                            .unwrap_or_else(|| route.target.clone());
                        let dest = *peer.lock().unwrap();
                        self.reply(dest, &source, &mut control, &server_packet_id, &data)
                            .await?;
                    }
                    _ = &mut deadline => return Ok(()),
                }
            }
        }
        let mut packet = Some(first);
        while let Some(data) = packet {
            let reply = timeout(SETUP_TIMEOUT, handler.exchange(flow.clone(), data)).await??;
            let dest = *peer.lock().unwrap();
            self.reply(dest, &route.target, &mut control, &server_packet_id, &reply)
                .await?;
            packet = timeout(IDLE, packets.recv()).await?;
        }
        Ok(())
    }

    async fn reply(
        &self,
        peer: SocketAddr,
        source: &Address,
        control: &mut Control,
        packet_counter: &AtomicU64,
        data: &[u8],
    ) -> Result<()> {
        control.packet_id = next_packet_id(packet_counter)?;
        let wire = self
            .endpoint
            .encode(Direction::Reply, source, control, data)?;
        let sent = match self.socket.try_send_to(&wire, peer) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                timeout(SETUP_TIMEOUT, self.socket.send_to(&wire, peer)).await?
            }
            sent => sent,
        };
        reply_sent(sent, wire.len())
    }
}

/// A queued ICMP error or a full socket buffer costs one reply datagram, not
/// the whole association.
fn reply_sent(sent: std::io::Result<usize>, len: usize) -> Result<()> {
    match sent {
        Ok(n) if n == len => Ok(()),
        Ok(_) => bail!("short Shadowsocks UDP reply"),
        Err(err) if is_transient_udp_io_error(&err) => {
            tracing::debug!(error = %err, "Shadowsocks UDP reply dropped");
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_reply_errors_keep_the_association() {
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
        ] {
            assert!(reply_sent(Err(kind.into()), 10).is_ok(), "{kind}");
        }
        #[cfg(unix)]
        assert!(reply_sent(Err(std::io::Error::from_raw_os_error(libc::ENOBUFS)), 10).is_ok());
        #[cfg(windows)]
        {
            for code in [10040, 10052, 10054, 10055] {
                assert!(
                    reply_sent(Err(std::io::Error::from_raw_os_error(code)), 10).is_ok(),
                    "WSA error {code}"
                );
            }
        }
        assert!(reply_sent(Ok(10), 10).is_ok());
        assert!(reply_sent(Ok(9), 10).is_err());
        assert!(reply_sent(Err(ErrorKind::PermissionDenied.into()), 10).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn packet_windows_reorder_reject_duplicates_and_expire() {
        let mut sessions = Sessions::default();
        assert!(sessions.accept(1, 0, 2));
        assert!(sessions.accept(1, 130, 2));
        assert!(sessions.accept(1, 3, 2));
        assert!(!sessions.accept(1, 2, 2));
        assert!(!sessions.accept(1, 3, 2));
        assert!(sessions.accept(2, 3, 2));
        assert!(!sessions.accept(3, 3, 2));
        assert!(sessions.accept(1, u64::MAX, 2));
        assert!(!sessions.accept(1, 0, 2));
        tokio::time::advance(IDLE).await;
        assert!(sessions.accept(3, 3, 2));
        assert_eq!(sessions.0.len(), 1);
    }

    #[test]
    fn pool_reuses_session_per_source_and_cleans_up_on_drop() {
        let (cfg, custom_cipher) = crate::server_config(
            "ss2022",
            SocketAddr::from(([127, 0, 0, 1], 8388)).into(),
            "2022-blake3-aes-128-gcm",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            true,
        )
        .unwrap();
        let endpoint = Arc::new(Endpoint::new(
            shadowsocks::config::ServerType::Local,
            cfg,
            custom_cipher,
        ));
        let pool = Arc::new(Pool::default());
        let src_a =
            calibox_transport::Origin::new("socks", SocketAddr::from(([127, 0, 0, 1], 40001)))
                .client;
        let src_b =
            calibox_transport::Origin::new("socks", SocketAddr::from(([127, 0, 0, 1], 40002)))
                .client;

        let stun_cf = Address::DomainNameAddress("stun.cloudflare.com".into(), 3478);
        let stun_google = Address::DomainNameAddress("stun.l.google.com".into(), 19302);
        let ip_a = Address::SocketAddress(SocketAddr::from(([1, 1, 1, 1], 3478)));
        let ip_b = Address::SocketAddress(SocketAddr::from(([8, 8, 8, 8], 19302)));

        let a1 = pool.register(endpoint.clone(), src_a.clone(), stun_cf);
        let a2 = pool.register(endpoint.clone(), src_a.clone(), stun_google);
        let a3 = pool.register(endpoint.clone(), src_a.clone(), ip_a.clone());
        let a4 = pool.register(endpoint.clone(), src_a.clone(), ip_b);
        assert!(Arc::ptr_eq(&a1.session, &a2.session));
        assert!(Arc::ptr_eq(&a1.session, &a3.session));
        assert!(Arc::ptr_eq(&a1.session, &a4.session));
        assert_eq!(a1.session.client_session_id, a2.session.client_session_id);

        // Concurrent duplicate target on the same source isolates into a private session.
        let dup = pool.register(endpoint.clone(), src_a.clone(), ip_a);
        assert!(!Arc::ptr_eq(&a1.session, &dup.session));

        // Different client source gets its own session.
        let b1 = pool.register(
            endpoint,
            src_b,
            Address::SocketAddress(SocketAddr::from(([1, 1, 1, 1], 3478))),
        );
        assert!(!Arc::ptr_eq(&a1.session, &b1.session));

        drop((a1, a2, a3, a4, dup, b1));
        assert!(pool.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn peers_route_handles_exact_domain_port_and_fullcone_third_party() {
        let mut peers = Peers::default();
        let (tx_ip, mut rx_ip) = mpsc::channel(4);
        let (tx_dom, mut rx_dom) = mpsc::channel(4);

        let ip_target = Address::SocketAddress(SocketAddr::from(([1, 1, 1, 1], 3478)));
        let dom_target = Address::DomainNameAddress("stun.l.google.com".into(), 19302);
        let (ip_key, ip_id) = peers.insert(&ip_target, tx_ip).unwrap();
        let (dom_key, dom_id) = peers.insert(&dom_target, tx_dom).unwrap();

        // Exact IP match.
        let targets = peers.route(&ip_target);
        assert_eq!(targets.len(), 1);
        targets[0]
            .try_send(Reply {
                sender: Some(SocketAddr::from(([1, 1, 1, 1], 3478))),
                data: b"ip".to_vec(),
            })
            .unwrap();
        assert_eq!(rx_ip.try_recv().unwrap().data, b"ip");

        // Resolved IP reply matching domain target port.
        let google_ip = SocketAddr::from(([74, 125, 250, 129], 19302));
        let targets = peers.route(&Address::SocketAddress(google_ip));
        assert_eq!(targets.len(), 1);
        targets[0]
            .try_send(Reply {
                sender: Some(google_ip),
                data: b"dom".to_vec(),
            })
            .unwrap();
        assert_eq!(rx_dom.try_recv().unwrap().data, b"dom");

        // Unsolicited third-party IPv4 reply (Fullcone EIF) routes to active IPv4 target.
        let third_party = SocketAddr::from(([2, 2, 2, 2], 5555));
        let targets = peers.route(&Address::SocketAddress(third_party));
        assert_eq!(targets.len(), 1);
        targets[0]
            .try_send(Reply {
                sender: Some(third_party),
                data: b"eif".to_vec(),
            })
            .unwrap();
        let got = rx_ip.try_recv().unwrap();
        assert_eq!(got.sender, Some(third_party));
        assert_eq!(got.data, b"eif");

        // Removing domain target leaves only IPv4 target; IPv6 reply is rejected.
        peers.remove(&dom_key, dom_id);
        let v6_peer =
            Address::SocketAddress(SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 5555)));
        assert!(peers.route(&v6_peer).is_empty());

        peers.remove(&ip_key, ip_id);
        assert!(peers.route(&ip_target).is_empty());
    }

    #[test]
    fn pool_shares_session_for_multiple_domains_on_same_port() {
        let (cfg, custom_cipher) = crate::server_config(
            "ss2022",
            SocketAddr::from(([127, 0, 0, 1], 8388)).into(),
            "2022-blake3-aes-128-gcm",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            true,
        )
        .unwrap();
        let endpoint = Arc::new(Endpoint::new(
            shadowsocks::config::ServerType::Local,
            cfg,
            custom_cipher,
        ));
        let pool = Arc::new(Pool::default());
        let src_a =
            calibox_transport::Origin::new("socks", SocketAddr::from(([127, 0, 0, 1], 40001)))
                .client;

        let stun1 = Address::DomainNameAddress("stun1.example.com".into(), 3478);
        let stun2 = Address::DomainNameAddress("stun2.example.com".into(), 3478);

        let a1 = pool.register(endpoint.clone(), src_a.clone(), stun1.clone());
        let a2 = pool.register(endpoint.clone(), src_a.clone(), stun2.clone());
        assert!(Arc::ptr_eq(&a1.session, &a2.session));
        assert_eq!(a1.session.client_session_id, a2.session.client_session_id);

        // Exact domain reply routes unambiguously to the matching association.
        {
            let peers = a1.session.peers.lock().unwrap();
            let exact = peers.route(&stun2);
            assert_eq!(exact.len(), 1);
            // Resolved IP reply on shared port fans out to both active domain associations.
            let resolved = peers.route(&Address::SocketAddress(SocketAddr::from((
                [198, 51, 100, 1],
                3478,
            ))));
            assert_eq!(resolved.len(), 2);
        }

        // Duplicate identical (domain, port) still isolates into a private session.
        let dup = pool.register(endpoint, src_a, stun1);
        assert!(!Arc::ptr_eq(&a1.session, &dup.session));

        drop(a1);
        {
            let peers = a2.session.peers.lock().unwrap();
            let resolved = peers.route(&Address::SocketAddress(SocketAddr::from((
                [198, 51, 100, 1],
                3478,
            ))));
            assert_eq!(resolved.len(), 1);
        }

        drop((a2, dup));
        assert!(pool.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn client_pump_ignores_transient_udp_errors() {
        use std::collections::VecDeque;

        struct MockSocket {
            events: VecDeque<Result<Vec<u8>>>,
        }

        #[async_trait]
        impl Datagram for MockSocket {
            async fn send(&mut self, _packet: Vec<u8>) -> Result<()> {
                Ok(())
            }

            async fn recv(&mut self) -> Result<Vec<u8>> {
                match self.events.pop_front() {
                    Some(res) => res,
                    None => Err(anyhow!("socket closed")),
                }
            }
        }

        let (cfg, custom_cipher) = crate::server_config(
            "ss2022",
            SocketAddr::from(([127, 0, 0, 1], 8388)).into(),
            "2022-blake3-aes-128-gcm",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            true,
        )
        .unwrap();
        let endpoint = Arc::new(Endpoint::new(
            shadowsocks::config::ServerType::Local,
            cfg,
            custom_cipher,
        ));

        let client_session_id = 0x1234_5678_9abc_def0u64;
        let target_addr = SocketAddr::from(([1, 1, 1, 1], 53));
        let target = Address::SocketAddress(target_addr);
        let mut ctrl = Control::default();
        ctrl.client_session_id = client_session_id;
        ctrl.server_session_id = 0xfeed_face_cafe_babe;
        ctrl.packet_id = 1;
        let reply_wire = endpoint
            .encode(Direction::Reply, &target, &mut ctrl, b"dns-ok")
            .unwrap()
            .to_vec();

        let peers = Arc::new(Mutex::new(Peers::default()));
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        peers.lock().unwrap().insert(&target, reply_tx).unwrap();

        let (_send_tx, send_rx) = mpsc::channel(4);
        let socket: Association = Box::new(MockSocket {
            events: VecDeque::from([
                Err(std::io::Error::from(ErrorKind::ConnectionRefused).into()),
                Err(std::io::Error::from(ErrorKind::HostUnreachable).into()),
                Ok(reply_wire),
            ]),
        });

        let pump = tokio::spawn(client_pump(
            socket,
            endpoint,
            client_session_id,
            send_rx,
            peers,
        ));

        let got = timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .expect("reply should arrive despite transient UDP errors");
        assert_eq!(got.sender, Some(target_addr));
        assert_eq!(got.data, b"dns-ok");

        pump.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn custom_ss2022_udp_sliding_window_rejects_replay_old_and_forged() {
        let key_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x5au8; 32]);
        let target = Address::SocketAddress(SocketAddr::from(([1, 1, 1, 1], 53)));

        for cipher in [
            "2022-blake3-none",
            "2022-blake3-chacha8-lite",
            "2022-blake3-chacha8-poly1305",
            "2022-blake3-chacha12-poly1305",
        ] {
            let (cfg, custom_cipher) = crate::server_config(
                "ss2022",
                SocketAddr::from(([127, 0, 0, 1], 8388)).into(),
                cipher,
                &key_b64,
                false,
            )
            .unwrap();
            let endpoint =
                Endpoint::new(shadowsocks::config::ServerType::Server, cfg, custom_cipher);
            let mut sessions = Sessions::default();
            let sid = 0x1122_3344_5566_7788u64;

            let make_pkt = |session_id: u64, packet_id: u64| -> Vec<u8> {
                let mut ctrl = Control::default();
                ctrl.client_session_id = session_id;
                ctrl.packet_id = packet_id;
                endpoint
                    .encode(Direction::Request, &target, &mut ctrl, b"payload")
                    .unwrap()
                    .to_vec()
            };
            let accept_pkt = |sessions: &mut Sessions, wire: &[u8]| -> bool {
                let mut buf = wire.to_vec();
                let Some((_, _, Some(ctrl))) = endpoint.decode(Direction::Request, &mut buf) else {
                    return false;
                };
                sessions.accept(ctrl.client_session_id, ctrl.packet_id, 2)
            };

            let p10 = make_pkt(sid, 10);
            assert!(accept_pkt(&mut sessions, &p10), "{cipher}: initial packet");
            assert!(
                !accept_pkt(&mut sessions, &p10),
                "{cipher}: replay must fail"
            );

            let p8 = make_pkt(sid, 8);
            let p9 = make_pkt(sid, 9);
            assert!(accept_pkt(&mut sessions, &p8), "{cipher}: out-of-order 8");
            assert!(accept_pkt(&mut sessions, &p9), "{cipher}: out-of-order 9");
            assert!(
                !accept_pkt(&mut sessions, &p8),
                "{cipher}: replay 8 must fail"
            );

            let p200 = make_pkt(sid, 200);
            let p73 = make_pkt(sid, 73);
            let p72 = make_pkt(sid, 72);
            assert!(accept_pkt(&mut sessions, &p200), "{cipher}: advance to 200");
            assert!(accept_pkt(&mut sessions, &p73), "{cipher}: boundary 73 ok");
            assert!(
                !accept_pkt(&mut sessions, &p72),
                "{cipher}: too-old 72 rejected"
            );

            let p201 = make_pkt(sid, 201);
            let mut forged_201 = p201.clone();
            *forged_201.last_mut().unwrap() ^= 0xff;
            assert!(
                !accept_pkt(&mut sessions, &forged_201),
                "{cipher}: forged 201 rejected"
            );
            assert!(
                accept_pkt(&mut sessions, &p201),
                "{cipher}: forged 201 did not poison window"
            );

            let mut forged_500 = make_pkt(sid, 500);
            *forged_500.last_mut().unwrap() ^= 0x01;
            assert!(
                !accept_pkt(&mut sessions, &forged_500),
                "{cipher}: forged 500 rejected"
            );
            let p74 = make_pkt(sid, 74);
            assert!(
                accept_pkt(&mut sessions, &p74),
                "{cipher}: forged 500 did not advance window"
            );

            assert!(
                accept_pkt(&mut sessions, &make_pkt(sid + 1, 1)),
                "{cipher}: second session"
            );
            assert!(
                !accept_pkt(&mut sessions, &make_pkt(sid + 2, 1)),
                "{cipher}: session cap"
            );
            tokio::time::advance(IDLE).await;
            assert!(
                accept_pkt(&mut sessions, &make_pkt(sid + 2, 1)),
                "{cipher}: expired sessions freed"
            );
        }
    }

    #[test]
    fn v1_client_udp_rejects_self_reflection_and_replayed_server_replies() {
        for (kind, cipher) in [("ss", "aes-128-gcm"), ("ss", "chacha8-ietf-poly1305")] {
            let addr: shadowsocks::ServerAddr = SocketAddr::from(([127, 0, 0, 1], 8388)).into();
            let (c_cfg, c_custom) =
                crate::server_config(kind, addr.clone(), cipher, "secret-pw", true).unwrap();
            let (s_cfg, s_custom) =
                crate::server_config(kind, addr, cipher, "secret-pw", false).unwrap();
            let client_ep = Endpoint::new(shadowsocks::config::ServerType::Local, c_cfg, c_custom);
            let server_ep = Endpoint::new(shadowsocks::config::ServerType::Server, s_cfg, s_custom);

            let target = Address::SocketAddress(SocketAddr::from(([8, 8, 8, 8], 53)));
            let mut ctrl = Control::default();
            let req_wire = client_ep
                .encode(Direction::Request, &target, &mut ctrl, b"dns-query")
                .unwrap();

            // 1. MITM reflects client's own UDP request back to client: must be rejected.
            let mut reflected = req_wire.to_vec();
            assert!(
                client_ep.decode(Direction::Reply, &mut reflected).is_none(),
                "{cipher}: reflected client UDP datagram must be rejected"
            );

            // 2. Garbage unauthenticated datagram with server's upcoming salt must not poison filter.
            let reply_wire = server_ep
                .encode(Direction::Reply, &target, &mut ctrl, b"dns-answer")
                .unwrap();
            let mut forged = reply_wire.to_vec();
            let last = forged.len() - 1;
            forged[last] ^= 0xff;
            assert!(client_ep.decode(Direction::Reply, &mut forged).is_none());

            // 3. First legitimate server reply succeeds; replayed copy of it is rejected.
            let mut first = reply_wire.to_vec();
            let (len, got_addr, _) = client_ep
                .decode(Direction::Reply, &mut first)
                .expect("first valid server reply must succeed");
            assert_eq!(got_addr, target);
            assert_eq!(&first[..len], b"dns-answer");

            let mut replay = reply_wire.to_vec();
            assert!(
                client_ep.decode(Direction::Reply, &mut replay).is_none(),
                "{cipher}: replayed server UDP reply must be rejected"
            );
        }
    }
}
