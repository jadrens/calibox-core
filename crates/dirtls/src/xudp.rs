//! Multiplex UDP associations over XUDP / VLESS Mux tunnels.
use super::{
    HANDSHAKE, Outbound,
    flight_recorder::FlowRecorder,
    vless::{self, Xudp, XudpFrame},
};
use anyhow::{Context, Result, ensure};
use calibox_transport::{
    CancellationToken, Flow,
    udp::{Association, Datagram, same_reply_family},
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    sync::{OnceCell, mpsc, oneshot},
    time::timeout,
};

/// Default maximum concurrent UDP sessions per VLESS Mux tunnel in `multi-session` mode.
pub(crate) const DEFAULT_MULTI_SESSION_MAX: usize = 16;

/// XUDP tunnel reuse strategy for outbound UDP associations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum XudpReuseMode {
    /// Per-(inbound, user, source) reuse: IP targets and the first active domain
    /// target share one tunnel with a deterministic GlobalID; a second concurrent
    /// domain target from the same source opens a separate private tunnel.
    #[default]
    Source,
    /// Multi-session VLESS Mux pooling: up to `xudp-max-sessions` concurrent UDP
    /// associations share one VLESS/REALITY Mux tunnel, isolated by 16-bit SessionID.
    MultiSession,
}

#[derive(Clone, Hash, Eq, PartialEq)]
struct Key {
    inbound: String,
    user: Option<usize>,
    source: SocketAddr,
}

pub(super) struct Pool {
    secret: [u8; 32],
    mode: XudpReuseMode,
    max_sessions: usize,
    tunnels: Mutex<HashMap<Key, Weak<Tunnel>>>,
    multi: Mutex<Vec<Weak<MultiTunnel>>>,
    active_globals: Mutex<HashSet<[u8; 8]>>,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new(XudpReuseMode::Source, DEFAULT_MULTI_SESSION_MAX)
    }
}

impl Pool {
    pub(super) fn new(mode: XudpReuseMode, max_sessions: usize) -> Self {
        Self {
            secret: rand::random(),
            mode,
            max_sessions: max_sessions.clamp(1, u16::MAX as usize),
            tunnels: Mutex::default(),
            multi: Mutex::default(),
            active_globals: Mutex::default(),
        }
    }

    fn global_id(&self, flow: &Flow) -> [u8; 8] {
        let mut hash = Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC key");
        hash.update(&flow.user.unwrap_or(usize::MAX).to_be_bytes());
        hash.update(flow.source.to_string().as_bytes());
        hash.update(&[0]);
        hash.update(flow.inbound.as_bytes());
        let mut global = [0; 8];
        global.copy_from_slice(&hash.finalize().into_bytes()[..8]);
        global
    }

    fn claim_global(&self, flow: &Flow) -> Option<[u8; 8]> {
        let id = self.global_id(flow);
        let mut active = self.active_globals.lock().unwrap();
        active.insert(id).then_some(id)
    }

    fn release_global(&self, id: [u8; 8]) {
        self.active_globals.lock().unwrap().remove(&id);
    }

    pub(super) fn evict_all(&self) {
        let old_tunnels: Vec<Weak<Tunnel>> = self
            .tunnels
            .lock()
            .unwrap()
            .drain()
            .map(|(_, weak)| weak)
            .collect();
        for weak in old_tunnels {
            if let Some(tunnel) = weak.upgrade() {
                tunnel.close();
            }
        }
        let old_multi: Vec<Weak<MultiTunnel>> = std::mem::take(&mut *self.multi.lock().unwrap());
        for weak in old_multi {
            if let Some(tunnel) = weak.upgrade() {
                tunnel.close();
            }
        }
    }

    pub(super) async fn associate(
        self: &Arc<Self>,
        node: &Outbound,
        flow: Flow,
    ) -> Result<Association> {
        match self.mode {
            XudpReuseMode::Source => self.associate_source(node, flow).await,
            XudpReuseMode::MultiSession => self.associate_multi(node, flow).await,
        }
    }

    fn tunnel(self: &Arc<Self>, flow: &Flow) -> (Arc<Tunnel>, [u8; 8]) {
        let key = Key {
            inbound: flow.inbound.clone(),
            user: flow.user,
            source: flow.source,
        };
        let global = self.global_id(flow);
        let mut tunnels = self.tunnels.lock().unwrap();
        let entry = tunnels.entry(key.clone()).or_default();
        if let Some(tunnel) = entry.upgrade()
            && !tunnel.is_closed()
        {
            return (tunnel, global);
        }
        let tunnel = Arc::new(Tunnel {
            owner: Some((Arc::downgrade(self), key)),
            tx: OnceCell::new(),
            peers: Peers::default(),
            cancel: CancellationToken::new(),
            closed: AtomicBool::new(false),
        });
        *entry = Arc::downgrade(&tunnel);
        (tunnel, global)
    }

    async fn associate_source(
        self: &Arc<Self>,
        node: &Outbound,
        flow: Flow,
    ) -> Result<Association> {
        let target = vless::address(&flow)?;
        let peer = flow
            .host
            .parse()
            .ok()
            .map(|ip| SocketAddr::new(ip, flow.port));
        let (reply, rx) = mpsc::channel(32);

        // IP targets and the first active domain target share the per-source tunnel
        // with GlobalID. If the same source already has an active domain target on
        // the shared tunnel, open a private tunnel without GlobalID so replies never
        // collide and Xray's XUDPManager does not detach the shared tunnel.
        let (tunnel, global) = loop {
            let (shared, id) = self.tunnel(&flow);
            let mut peers = shared.peers.lock().unwrap();
            if shared.is_closed() {
                drop(peers);
                continue;
            }
            let peers_ref = &mut *peers;
            if peer.is_some() {
                match peers_ref.queues.entry(peer) {
                    Entry::Vacant(slot) => {
                        slot.insert(reply);
                        drop(peers);
                        break (shared, Some(id));
                    }
                    Entry::Occupied(_) => {
                        drop(peers);
                        let private = Arc::new(Tunnel::default());
                        private.peers.lock().unwrap().queues.insert(peer, reply);
                        break (private, None);
                    }
                }
            } else if let Entry::Vacant(slot) = peers_ref.queues.entry(None) {
                slot.insert(reply);
                peers_ref.domain_port = flow.port;
                drop(peers);
                break (shared, Some(id));
            } else {
                drop(peers);
                let private = Arc::new(Tunnel::default());
                {
                    let mut peers = private.peers.lock().unwrap();
                    peers.queues.insert(None, reply);
                    peers.domain_port = flow.port;
                }
                break (private, None);
            }
        };
        // The caller may cancel this future while the tunnel is still dialing. The
        // session owns the registration from here on and releases it when dropped.
        let session = Session {
            tunnel,
            target,
            peer,
            rx,
            sender: None,
        };
        let tunnel = &session.tunnel;
        let cancel = tunnel.cancel.clone();

        let mut rec = FlowRecorder::new_udp(&flow.host, flow.port);
        let init = tunnel
            .tx
            .get_or_try_init(|| async {
                let transport = open_xudp(node).await?;
                let (tx, rx) = mpsc::channel(64);
                let peers = tunnel.peers.clone();
                let mut pump_rec = FlowRecorder::new_udp(&flow.host, flow.port);
                pump_rec.event("xudp_pump_start", || "source".into());
                tokio::spawn(async move {
                    if let Err(err) = pump(transport, global, rx, &peers, cancel).await {
                        pump_rec.flag("xudp_pump_error");
                        pump_rec.set_error(&err);
                    }
                    pump_rec.finish();
                    peers.lock().unwrap().queues.clear();
                });
                Ok::<_, anyhow::Error>(tx)
            })
            .await;

        let tx = match init {
            Ok(tx) => tx,
            Err(err) => {
                rec.flag("xudp_open_error");
                rec.set_error(&err);
                return Err(err);
            }
        };
        if tunnel.is_closed() || tx.is_closed() {
            rec.flag("xudp_closed_early");
            rec.set_error("XUDP tunnel closed");
            anyhow::bail!("XUDP tunnel closed");
        }
        Ok(Box::new(session))
    }

    fn alloc_multi_slot(&self, reply: mpsc::Sender<Packet>) -> (Arc<MultiTunnel>, [u8; 2]) {
        let mut pool = self.multi.lock().unwrap();
        let mut chosen = None;
        pool.retain(|weak| {
            let Some(tunnel) = weak.upgrade() else {
                return false;
            };
            let mut state = tunnel.state.lock().unwrap();
            if state.closed {
                return false;
            }
            if chosen.is_none()
                && state.sessions.len() < tunnel.max_sessions
                && let Some(sid) = state.alloc_id()
            {
                state.sessions.insert(sid, reply.clone());
                chosen = Some((tunnel.clone(), sid));
            }
            true
        });
        if let Some(slot) = chosen {
            return slot;
        }
        let mut state = MultiState::default();
        let sid = state.alloc_id().expect("fresh MultiTunnel has free IDs");
        state.sessions.insert(sid, reply);
        let tunnel = Arc::new(MultiTunnel {
            tx: OnceCell::new(),
            state: Arc::new(Mutex::new(state)),
            cancel: CancellationToken::new(),
            max_sessions: self.max_sessions,
        });
        pool.push(Arc::downgrade(&tunnel));
        (tunnel, sid)
    }

    async fn associate_multi(self: &Arc<Self>, node: &Outbound, flow: Flow) -> Result<Association> {
        let target = vless::address(&flow)?;
        let peer = flow
            .host
            .parse()
            .ok()
            .map(|ip| SocketAddr::new(ip, flow.port));
        let (reply, rx) = mpsc::channel(32);
        let (tunnel, sid) = self.alloc_multi_slot(reply);
        // Dropping the session on cancellation or failure frees the slot and GlobalID.
        let session = MultiSession {
            pool: self.clone(),
            tunnel,
            sid,
            target,
            peer,
            global: self.claim_global(&flow),
            started: Arc::new(AtomicBool::new(false)),
            opened: false,
            rx,
            sender: None,
        };
        let tunnel = &session.tunnel;
        let cancel = tunnel.cancel.clone();

        let init = tunnel
            .tx
            .get_or_try_init(|| async {
                let transport = open_xudp(node).await?;
                let (tx, rx) = mpsc::channel(128);
                let state = tunnel.state.clone();
                tokio::spawn(async move {
                    let _ = pump_multi(transport, rx, &state, cancel).await;
                    let mut st = state.lock().unwrap();
                    st.closed = true;
                    st.sessions.clear();
                });
                Ok::<_, anyhow::Error>(tx)
            })
            .await;

        ensure!(
            !tunnel.cancel.is_cancelled() && !init?.is_closed(),
            "XUDP tunnel closed"
        );
        Ok(Box::new(session))
    }
}

async fn open_xudp(node: &Outbound) -> Result<Xudp> {
    let (stream, seed) = timeout(HANDSHAKE, node.open_mux()).await??;
    Ok(match seed {
        Some(seed) => Xudp::new(stream, node.id, seed, true),
        None => Xudp::new_raw(stream, true),
    })
}

struct SendPacket {
    target: Vec<u8>,
    data: Vec<u8>,
    sent: oneshot::Sender<()>,
}

type Packet = (Option<SocketAddr>, Vec<u8>);
type ReplyMap = HashMap<Option<SocketAddr>, mpsc::Sender<Packet>>;
type Peers = Arc<Mutex<Replies>>;

#[derive(Default)]
struct Replies {
    queues: ReplyMap,
    /// Port of the domain association stored under the `None` key.
    domain_port: u16,
}

fn reply_queue(peers: &Replies, sender: Option<SocketAddr>) -> Option<&mpsc::Sender<Packet>> {
    let domain = peers.queues.get(&None);
    let Some(sender) = sender else {
        return domain.or_else(|| {
            if peers.queues.len() == 1 {
                peers.queues.values().next()
            } else {
                None
            }
        });
    };
    if let Some(queue) = peers.queues.get(&Some(sender)) {
        return Some(queue);
    }
    // Unsolicited Fullcone data belongs to the endpoint. Use one stable accounting
    // owner among the live targets of this family, preserving the actual sender.
    let family = peers
        .queues
        .iter()
        .filter(|(peer, _)| peer.is_some_and(|p| same_reply_family(p, sender)))
        .min_by_key(|(peer, _)| *peer)
        .map(|(_, queue)| queue);
    // A domain reply arrives from its resolved address on the requested port. Any
    // other port is third-party Fullcone data whenever an IP target can own it.
    match (domain, family) {
        (Some(domain), Some(_)) if sender.port() == peers.domain_port => Some(domain),
        (domain, family) => family.or(domain),
    }
}

#[derive(Default)]
struct Tunnel {
    tx: OnceCell<mpsc::Sender<SendPacket>>,
    peers: Peers,
    cancel: CancellationToken,
    closed: AtomicBool,
    owner: Option<(Weak<Pool>, Key)>,
}

impl Tunnel {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.tx.get().is_some_and(mpsc::Sender::is_closed)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        self.peers.lock().unwrap().queues.clear();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some((owner, key)) = &self.owner
            && let Some(pool) = owner.upgrade()
        {
            let mut tunnels = pool.tunnels.lock().unwrap();
            if tunnels
                .get(key)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                tunnels.remove(key);
            }
        }
    }
}

async fn pump(
    mut transport: Xudp,
    global: Option<[u8; 8]>,
    mut rx: mpsc::Receiver<SendPacket>,
    peers: &Peers,
    cancel: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            send = rx.recv() => {
                let Some(packet) = send else { return Ok(()) };
                if packet.sent.is_closed() { continue; }
                timeout(HANDSHAKE, transport.send_to(&packet.target, packet.data, global)).await??;
                let _ = packet.sent.send(());
            }
            response = transport.receive() => {
                let (sender, data) = response?;
                let peers = peers.lock().unwrap();
                if let Some(tx) = reply_queue(&peers, sender) {
                    let _ = tx.try_send((sender, data));
                }
            }
        }
    }
}

struct Session {
    tunnel: Arc<Tunnel>,
    target: Vec<u8>,
    peer: Option<SocketAddr>,
    rx: mpsc::Receiver<Packet>,
    sender: Option<SocketAddr>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.tunnel.peers.lock().unwrap().queues.remove(&self.peer);
    }
}

#[async_trait::async_trait]
impl Datagram for Session {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        ensure!(data.len() <= u16::MAX as usize, "XUDP datagram too large");
        let (sent, result) = oneshot::channel();
        let tx = self.tunnel.tx.get().context("missing XUDP tunnel")?;
        tx.send(SendPacket {
            target: self.target.clone(),
            data,
            sent,
        })
        .await
        .map_err(|_| anyhow::anyhow!("XUDP tunnel closed"))?;
        result.await.context("XUDP send failed")
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (sender, packet) = self.rx.recv().await.context("XUDP tunnel closed")?;
        self.sender = self.peer.and(sender);
        Ok(packet)
    }
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.sender
    }
}

#[derive(Default)]
struct MultiState {
    sessions: HashMap<[u8; 2], mpsc::Sender<Packet>>,
    next_id: u16,
    closed: bool,
}

impl MultiState {
    fn alloc_id(&mut self) -> Option<[u8; 2]> {
        for _ in 0..=u16::MAX {
            let sid = self.next_id.to_be_bytes();
            self.next_id = self.next_id.wrapping_add(1);
            if !self.sessions.contains_key(&sid) {
                return Some(sid);
            }
        }
        None
    }
}

enum MultiCmd {
    New {
        session: [u8; 2],
        target: Vec<u8>,
        data: Vec<u8>,
        global: Option<[u8; 8]>,
        started: Arc<AtomicBool>,
        sent: oneshot::Sender<()>,
    },
    Keep {
        session: [u8; 2],
        target: Vec<u8>,
        data: Vec<u8>,
        sent: oneshot::Sender<()>,
    },
    End {
        session: [u8; 2],
    },
}

struct MultiTunnel {
    tx: OnceCell<mpsc::Sender<MultiCmd>>,
    state: Arc<Mutex<MultiState>>,
    cancel: CancellationToken,
    max_sessions: usize,
}

impl MultiTunnel {
    fn close(&self) {
        {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            st.sessions.clear();
        }
        self.cancel.cancel();
    }
}

async fn pump_multi(
    mut transport: Xudp,
    mut rx: mpsc::Receiver<MultiCmd>,
    state: &Arc<Mutex<MultiState>>,
    cancel: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { return Ok(()) };
                match cmd {
                    MultiCmd::New { session, target, data, global, started, sent } => {
                        if sent.is_closed() { continue; }
                        started.store(true, Ordering::Release);
                        timeout(HANDSHAKE, transport.send_session_new(session, &target, data, global)).await??;
                        let _ = sent.send(());
                    }
                    MultiCmd::Keep { session, target, data, sent } => {
                        if sent.is_closed() { continue; }
                        timeout(HANDSHAKE, transport.send_session_keep(session, Some(&target), data)).await??;
                        let _ = sent.send(());
                    }
                    MultiCmd::End { session } => {
                        timeout(HANDSHAKE, transport.send_session_end(session)).await??;
                    }
                }
            }
            frame = transport.receive_frame() => {
                match frame? {
                    XudpFrame::Keep { session, sender, payload } => {
                        let tx = state.lock().unwrap().sessions.get(&session).cloned();
                        if let Some(tx) = tx {
                            let _ = tx.try_send((sender, payload));
                        }
                    }
                    XudpFrame::End { session } => {
                        state.lock().unwrap().sessions.remove(&session);
                    }
                }
            }
        }
    }
}

struct MultiSession {
    pool: Arc<Pool>,
    tunnel: Arc<MultiTunnel>,
    sid: [u8; 2],
    target: Vec<u8>,
    peer: Option<SocketAddr>,
    global: Option<[u8; 8]>,
    started: Arc<AtomicBool>,
    /// A New frame may have reached the server even if its send was cancelled.
    opened: bool,
    rx: mpsc::Receiver<Packet>,
    sender: Option<SocketAddr>,
}

impl Drop for MultiSession {
    fn drop(&mut self) {
        self.tunnel.state.lock().unwrap().sessions.remove(&self.sid);
        if let Some(id) = self.global {
            self.pool.release_global(id);
        }
        if self.opened
            && let Some(tx) = self.tunnel.tx.get()
        {
            match tx.try_send(MultiCmd::End { session: self.sid }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(cmd)) => {
                    let tx = tx.clone();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            let _ = tx.send(cmd).await;
                        });
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }
}

#[async_trait::async_trait]
impl Datagram for MultiSession {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        ensure!(data.len() <= u16::MAX as usize, "XUDP datagram too large");
        let (sent, result) = oneshot::channel();
        let tx = self.tunnel.tx.get().context("missing XUDP tunnel")?;
        let cmd = if self.started.load(Ordering::Acquire) {
            MultiCmd::Keep {
                session: self.sid,
                target: self.target.clone(),
                data,
                sent,
            }
        } else {
            MultiCmd::New {
                session: self.sid,
                target: self.target.clone(),
                data,
                global: self.global,
                started: Arc::clone(&self.started),
                sent,
            }
        };
        tx.send(cmd)
            .await
            .map_err(|_| anyhow::anyhow!("XUDP tunnel closed"))?;
        self.opened = true;
        result.await.context("XUDP send failed")?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (sender, packet) = self.rx.recv().await.context("XUDP tunnel closed")?;
        self.sender = self.peer.and(sender);
        Ok(packet)
    }
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.sender
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{sample_with_xudp, sample_with_xudp_encryption};
    use calibox_transport::{Handler, Stream};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn replies_prefer_exact_targets_and_keep_families_separate() {
        let first = Some(SocketAddr::from(([192, 0, 2, 1], 53)));
        let second = Some(SocketAddr::from(([192, 0, 2, 2], 53)));
        let other = Some(SocketAddr::from(([192, 0, 2, 3], 53)));
        let v6 = Some(SocketAddr::from(([0u16; 8], 53)));
        let mut peers = Replies::default();
        peers.queues.insert(second, mpsc::channel(1).0);
        assert!(reply_queue(&peers, v6).is_none());
        assert!(
            reply_queue(&peers, None)
                .unwrap()
                .same_channel(&peers.queues[&second])
        );
        peers.queues.insert(first, mpsc::channel(1).0);
        peers.queues.insert(v6, mpsc::channel(1).0);
        let mapped = Some("[::ffff:192.0.2.3]:53".parse().unwrap());
        assert!(reply_queue(&peers, mapped).is_none());
        assert!(reply_queue(&peers, None).is_none());
        assert!(
            reply_queue(&peers, second)
                .unwrap()
                .same_channel(&peers.queues[&second])
        );
        assert!(
            reply_queue(&peers, other)
                .unwrap()
                .same_channel(&peers.queues[&first])
        );
        peers.queues.remove(&first);
        assert!(
            reply_queue(&peers, other)
                .unwrap()
                .same_channel(&peers.queues[&second])
        );
    }

    #[test]
    fn shared_domain_takes_its_own_port_and_leaves_third_party_replies_to_ip_targets() {
        let target = Some(SocketAddr::from(([192, 0, 2, 1], 3478)));
        let v6 = Some("[2001:db8::1]:3478".parse().unwrap());
        let resolved = Some(SocketAddr::from(([203, 0, 113, 7], 443)));
        let third_party = Some(SocketAddr::from(([203, 0, 113, 7], 50000)));
        let mut peers = Replies::default();
        peers.queues.insert(None, mpsc::channel(1).0);
        peers.domain_port = 443;
        // A domain alone accepts every address, as on a private tunnel.
        for sender in [None, resolved, third_party] {
            assert!(
                reply_queue(&peers, sender)
                    .unwrap()
                    .same_channel(&peers.queues[&None])
            );
        }
        peers.queues.insert(target, mpsc::channel(1).0);
        peers.queues.insert(v6, mpsc::channel(1).0);
        for (sender, owner) in [
            (None, None),
            (resolved, None),
            (target, target),
            (third_party, target),
            (Some("[2001:db8::2]:50000".parse().unwrap()), v6),
            (Some("[2001:db8::2]:443".parse().unwrap()), None),
        ] {
            assert!(
                reply_queue(&peers, sender)
                    .unwrap()
                    .same_channel(&peers.queues[&owner]),
                "{sender:?}"
            );
        }
        // Without a same-family IP target the domain still owns the packet.
        peers.queues.remove(&target);
        assert!(
            reply_queue(&peers, third_party)
                .unwrap()
                .same_channel(&peers.queues[&None])
        );
    }

    #[test]
    fn tunnel_and_global_id_follow_the_authenticated_source() {
        let pool = Arc::new(Pool::default());
        let mut flow = Flow {
            inbound: "app".into(),
            user: Some(0),
            source: "127.0.0.1:31000".parse().unwrap(),
            host: "192.0.2.1".into(),
            port: 443,
            ingress: Default::default(),
        };
        let (first, id) = pool.tunnel(&flow);
        flow.host = "192.0.2.2".into();
        flow.port = 53;
        let (second, same_id) = pool.tunnel(&flow);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(same_id, id);
        for other in [
            Flow {
                user: Some(1),
                ..flow.clone()
            },
            Flow {
                inbound: "lan".into(),
                ..flow.clone()
            },
            Flow {
                source: "127.0.0.1:31001".parse().unwrap(),
                ..flow.clone()
            },
        ] {
            let (separate, other_id) = pool.tunnel(&other);
            assert!(!Arc::ptr_eq(&first, &separate));
            assert_ne!(other_id, id);
        }
        drop((first, second));
        assert!(pool.tunnels.lock().unwrap().is_empty());
        assert_eq!(pool.tunnel(&flow).1, id);
    }

    #[test]
    fn tunnel_replaces_closed_tunnel_without_evicting_replacement_on_old_drop() {
        let pool = Arc::new(Pool::default());
        let flow = flow("127.0.0.1:31000", "192.0.2.1", 443);

        let (first, id) = pool.tunnel(&flow);
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        assert!(first.tx.set(tx).is_ok());
        assert!(first.is_closed());

        // While `first` is still alive, a new request must evict it and open a fresh tunnel.
        let (second, same_id) = pool.tunnel(&flow);
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!second.is_closed());
        assert_eq!(same_id, id);

        // Dropping the old closed tunnel must not remove the active replacement.
        drop(first);
        let (third, _) = pool.tunnel(&flow);
        assert!(Arc::ptr_eq(&second, &third));

        drop((second, third));
        assert!(pool.tunnels.lock().unwrap().is_empty());
    }

    #[test]
    fn config_validates_xudp_reuse_mode_and_max_sessions() {
        // source mode rejects xudp-max-sessions
        assert!(sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::Source, Some(4)).is_err());
        // multi-session rejects 0 and > 65535
        assert!(
            sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::MultiSession, Some(0)).is_err()
        );
        assert!(
            sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::MultiSession, Some(65536)).is_err()
        );
        // valid configs
        assert!(sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::Source, None).is_ok());
        assert!(sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::MultiSession, None).is_ok());
        assert!(sample_with_xudp(443, "127.0.0.1:1", XudpReuseMode::MultiSession, Some(2)).is_ok());
    }

    #[test]
    fn multi_session_claim_global_deduplicates_active_source_ids() {
        let pool = Pool::new(XudpReuseMode::MultiSession, 4);
        let flow = Flow {
            inbound: "tun".into(),
            user: Some(0),
            source: "10.0.0.2:40000".parse().unwrap(),
            host: "a.example".into(),
            port: 443,
            ingress: Default::default(),
        };
        let first = pool.claim_global(&flow);
        assert!(first.is_some());
        // Second concurrent session from same source must not reuse the active GlobalID
        assert!(pool.claim_global(&flow).is_none());
        pool.release_global(first.unwrap());
        // After releasing, the next session from that source can claim it again
        assert_eq!(pool.claim_global(&flow), first);
    }

    struct TaggedUdp {
        copies: usize,
        tag: String,
        peer: SocketAddr,
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl Datagram for TaggedUdp {
        async fn send(&mut self, data: Vec<u8>) -> Result<()> {
            let mut reply = format!("{}:", self.tag).into_bytes();
            reply.extend_from_slice(&data);
            for _ in 0..self.copies {
                let _ = self.tx.try_send(reply.clone());
            }
            Ok(())
        }
        async fn recv(&mut self) -> Result<Vec<u8>> {
            self.rx.recv().await.context("closed")
        }
        fn reply_peer(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
    }

    struct UdpEchoHandler {
        endpoints_seen: Arc<Mutex<Vec<[u8; 8]>>>,
        copies: usize,
    }

    #[async_trait::async_trait]
    impl Handler for UdpEchoHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            anyhow::bail!("tcp unused in udp test")
        }
        async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
            let (tx, rx) = mpsc::channel(64);
            let peer = flow
                .host
                .parse()
                .map(|ip| SocketAddr::new(ip, flow.port))
                .unwrap_or_else(|_| SocketAddr::from(([198, 51, 100, 1], flow.port)));
            Ok(Some(Box::new(TaggedUdp {
                copies: self.copies,
                tag: format!("{}:{}", flow.host, flow.port),
                peer,
                rx,
                tx,
            })))
        }
        fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
            self.endpoints_seen.lock().unwrap().push(id);
            Some(self)
        }
    }

    fn mock_target_tls13_flight() -> Vec<u8> {
        let mut sh = vec![2, 0, 0, 46, 3, 3];
        sh.extend_from_slice(&[0x11; 32]);
        sh.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut out = Vec::new();
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        out.extend_from_slice(&sh);
        out.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        let fake_enc = vec![0x77; 1200];
        out.extend_from_slice(&[23, 3, 3]);
        out.extend_from_slice(&(fake_enc.len() as u16).to_be_bytes());
        out.extend_from_slice(&fake_enc);
        out
    }

    async fn spawn_loopback_env(
        mode: XudpReuseMode,
        max_sessions: Option<usize>,
    ) -> Result<(
        Outbound,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<[u8; 8]>>>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )> {
        let endpoints_seen = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(UdpEchoHandler {
            endpoints_seen: endpoints_seen.clone(),
            copies: 1,
        });
        let (outbound, accepted, server_task, target_task) =
            spawn_env(mode, max_sessions, None, handler).await?;
        Ok((outbound, accepted, endpoints_seen, server_task, target_task))
    }

    async fn spawn_env(
        mode: XudpReuseMode,
        max_sessions: Option<usize>,
        encryption: Option<(String, String)>,
        handler: Arc<dyn Handler>,
    ) -> Result<(
        Outbound,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )> {
        let target_listener = TcpListener::bind("127.0.0.1:0").await?;
        let target_addr = target_listener.local_addr()?;
        let target_task = tokio::spawn(async move {
            let flight = mock_target_tls13_flight();
            while let Ok((mut s, _)) = target_listener.accept().await {
                let flight = flight.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(&flight).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let server_port = server_listener.local_addr()?.port();
        let (encryption, decryption) = encryption.unzip();
        let (outbound, server) = sample_with_xudp_encryption(
            server_port,
            &target_addr.to_string(),
            mode,
            max_sessions,
            encryption,
            decryption,
        )?;
        let server = Arc::new(server);
        let accepted = Arc::new(AtomicUsize::new(0));

        let accepted_c = accepted.clone();
        let server_task = tokio::spawn(async move {
            while let Ok((stream, peer)) = server_listener.accept().await {
                accepted_c.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = server.accept(stream, peer, "in".into(), handler).await;
                });
            }
        });

        Ok((outbound, accepted, server_task, target_task))
    }

    #[tokio::test]
    async fn source_mode_reuses_tunnel_for_ip_and_first_domain_then_splits_second_domain() {
        let (outbound, accepted, endpoints_seen, server_task, target_task) =
            spawn_loopback_env(XudpReuseMode::Source, None)
                .await
                .unwrap();

        let src: SocketAddr = "10.0.0.10:50001".parse().unwrap();
        let mut ip_assoc = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: src,
                host: "192.0.2.10".into(),
                port: 53,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        ip_assoc.send(b"ping-ip".to_vec()).await.unwrap();
        let reply = timeout(Duration::from_secs(5), ip_assoc.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"192.0.2.10:53:ping-ip");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // First active domain from the same source shares the tunnel.
        let mut dom1 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: src,
                host: "alpha.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        dom1.send(b"hello-a".to_vec()).await.unwrap();
        let reply = timeout(Duration::from_secs(5), dom1.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"alpha.example:443:hello-a");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(endpoints_seen.lock().unwrap().len(), 1);

        // Second concurrent domain from the same source opens a private tunnel (no GlobalID).
        let mut dom2 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: src,
                host: "beta.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        dom2.send(b"hello-b".to_vec()).await.unwrap();
        let reply = timeout(Duration::from_secs(5), dom2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"beta.example:443:hello-b");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        // Private tunnel did not send GlobalID, so endpoints_seen count stays 1.
        assert_eq!(endpoints_seen.lock().unwrap().len(), 1);

        // Dropping dom1 frees the shared domain slot for a subsequent domain.
        drop(dom1);
        let mut dom3 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: src,
                host: "gamma.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        dom3.send(b"hello-g".to_vec()).await.unwrap();
        let reply = timeout(Duration::from_secs(5), dom3.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"gamma.example:443:hello-g");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        server_task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn multi_session_multiplexes_domains_respects_fixed_limit_and_reuses_ended_slots() {
        let (outbound, accepted, _endpoints_seen, server_task, target_task) =
            spawn_loopback_env(XudpReuseMode::MultiSession, Some(2))
                .await
                .unwrap();

        // Session 1 & Session 2 (different domains & different sources) share Tunnel 1.
        let mut s1 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: "10.0.0.1:41001".parse().unwrap(),
                host: "one.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        let mut s2 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: "10.0.0.2:41002".parse().unwrap(),
                host: "two.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();

        s1.send(b"m1".to_vec()).await.unwrap();
        s2.send(b"m2".to_vec()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), s1.recv())
                .await
                .unwrap()
                .unwrap(),
            b"one.example:443:m1"
        );
        assert_eq!(
            timeout(Duration::from_secs(5), s2.recv())
                .await
                .unwrap()
                .unwrap(),
            b"two.example:443:m2"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // Session 3 exceeds xudp-max-sessions=2 -> opens Tunnel 2.
        let mut s3 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: "10.0.0.3:41003".parse().unwrap(),
                host: "three.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        s3.send(b"m3".to_vec()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), s3.recv())
                .await
                .unwrap()
                .unwrap(),
            b"three.example:443:m3"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        // Drop Session 1 -> sends End frame and frees a slot on Tunnel 1.
        drop(s1);
        let mut s4 = outbound
            .associate(Flow {
                inbound: "tun".into(),
                user: Some(0),
                source: "10.0.0.4:41004".parse().unwrap(),
                host: "four.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        s4.send(b"m4".to_vec()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), s4.recv())
                .await
                .unwrap()
                .unwrap(),
            b"four.example:443:m4"
        );
        // Reused Tunnel 1 instead of opening a 3rd VLESS connection!
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        // Verify Session 2 on Tunnel 1 still works after Session 1 ended.
        s2.send(b"m2-again".to_vec()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), s2.recv())
                .await
                .unwrap()
                .unwrap(),
            b"two.example:443:m2-again"
        );

        server_task.abort();
        target_task.abort();
    }

    fn flow(source: &str, host: &str, port: u16) -> Flow {
        Flow {
            inbound: "tun".into(),
            user: Some(0),
            source: source.parse().unwrap(),
            host: host.into(),
            port,
            ingress: Default::default(),
        }
    }

    /// A node whose server accepts TCP and never answers the handshake.
    async fn stalled_node(mode: XudpReuseMode) -> (Outbound, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (outbound, _) = sample_with_xudp(port, "127.0.0.1:1", mode, None).unwrap();
        (outbound, listener)
    }

    #[tokio::test]
    async fn source_mode_cancelled_associate_releases_its_destination() {
        let (outbound, _listener) = stalled_node(XudpReuseMode::Source).await;
        let pool = outbound.tunnels.clone();
        // A second destination keeps the shared tunnel alive across the cancellation.
        let holder = tokio::spawn({
            let outbound = outbound.clone();
            async move {
                let _ = outbound
                    .associate(flow("10.0.0.9:50009", "192.0.2.2", 53))
                    .await;
            }
        });
        for host in ["192.0.2.1", "stun.example"] {
            let pending = outbound.associate(flow("10.0.0.9:50009", host, 53));
            assert!(timeout(Duration::from_millis(200), pending).await.is_err());
        }
        let (shared, _) = pool.tunnel(&flow("10.0.0.9:50009", "192.0.2.1", 53));
        let peers: Vec<_> = shared
            .peers
            .lock()
            .unwrap()
            .queues
            .keys()
            .copied()
            .collect();
        assert_eq!(peers, [Some("192.0.2.2:53".parse().unwrap())]);
        holder.abort();
    }

    #[tokio::test]
    async fn multi_session_cancelled_associate_releases_slot_and_global_id() {
        let (outbound, _listener) = stalled_node(XudpReuseMode::MultiSession).await;
        let pool = outbound.tunnels.clone();
        let holder = tokio::spawn({
            let outbound = outbound.clone();
            async move {
                let _ = outbound
                    .associate(flow("10.0.0.8:50008", "hold.example", 53))
                    .await;
            }
        });
        let pending = outbound.associate(flow("10.0.0.9:50009", "one.example", 53));
        assert!(timeout(Duration::from_millis(200), pending).await.is_err());
        assert_eq!(pool.active_globals.lock().unwrap().len(), 1);
        let tunnels: Vec<_> = pool
            .multi
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0].state.lock().unwrap().sessions.len(), 1);
        holder.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn server_keeps_serving_other_sessions_when_one_floods_replies() {
        let handler = Arc::new(UdpEchoHandler {
            endpoints_seen: Arc::default(),
            copies: 32,
        });
        let (outbound, _accepted, server_task, target_task) =
            spawn_env(XudpReuseMode::MultiSession, Some(4), None, handler)
                .await
                .unwrap();
        let mut noisy = outbound
            .associate(flow("10.0.0.1:41001", "noisy.example", 443))
            .await
            .unwrap()
            .unwrap();
        let mut quiet = outbound
            .associate(flow("10.0.0.2:41002", "quiet.example", 443))
            .await
            .unwrap()
            .unwrap();
        let flood = tokio::spawn(async move {
            for _ in 0..20000 {
                if noisy.send(vec![0; 64]).await.is_err() {
                    break;
                }
            }
            noisy
        });
        let reply = timeout(Duration::from_secs(20), async {
            let _noisy = flood.await.unwrap();
            loop {
                quiet.send(b"ping".to_vec()).await.unwrap();
                if let Ok(reply) = timeout(Duration::from_millis(500), quiet.recv()).await {
                    break reply.unwrap();
                }
            }
        })
        .await
        .expect("XUDP server stalled");
        assert_eq!(reply, b"quiet.example:443:ping");
        server_task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn both_modes_carry_udp_over_vless_encryption() {
        for mode in [XudpReuseMode::Source, XudpReuseMode::MultiSession] {
            let (secret, public) = crate::encryption_tests::gen_mlkem_pair();
            let keys = (
                format!("mlkem768x25519plus.random.0rtt.100-35-50.{public}"),
                format!("mlkem768x25519plus.random.600s.100-35-50.{secret}"),
            );
            let handler = Arc::new(UdpEchoHandler {
                endpoints_seen: Arc::default(),
                copies: 1,
            });
            let (outbound, accepted, server_task, target_task) =
                spawn_env(mode, None, Some(keys), handler).await.unwrap();
            let mut sessions = Vec::new();
            for host in ["192.0.2.10", "alpha.example"] {
                let session = outbound.associate(flow("10.0.0.10:50001", host, 53));
                sessions.push((host, session.await.unwrap().unwrap()));
            }
            for (host, session) in &mut sessions {
                session.send(b"enc".to_vec()).await.unwrap();
                let reply = timeout(Duration::from_secs(5), session.recv()).await;
                assert_eq!(reply.unwrap().unwrap(), format!("{host}:53:enc").as_bytes());
            }
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{mode:?}");
            server_task.abort();
            target_task.abort();
        }
    }
}
