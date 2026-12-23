//! This device in the tailnet: one task that encrypts packets and finds a path for them.
//!
//! Every packet can take the relay of the other node at once. Meanwhile both sides send each
//! other pings on all the addresses they know, and the first pong opens a direct path.
use crate::{
    config::Config,
    control::{Control, Local, Login, Status},
    disco::{self, Message, Transaction},
    key::{Private, Public, Sealer},
    map::{NodeId, Region, RegionId},
    net::Net,
    relay::{self, Incoming, Outgoing},
    state::Identity,
    view::{Routes, View, exit_node},
};
use anyhow::Result;
use boringtun::noise::{
    Packet, Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter,
};
use calibox_transport::CancellationToken;
use calibox_wireguard::Stack;
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::{AbortHandle, JoinSet},
};

/// What Tailscale uses everywhere, because it fits every network.
const MTU: u16 = 1280;
const BATCH: usize = 64;
const TICK: Duration = Duration::from_millis(250);
const IDLE_TICK: Duration = Duration::from_secs(2);
/// A direct path counts as open for this long after a pong.
const TRUST: Duration = Duration::from_millis(6500);
const HEARTBEAT: Duration = Duration::from_secs(3);
/// How often to look for a direct path without one, and for a better one.
const SEARCH: Duration = Duration::from_secs(5);
const IMPROVE: Duration = Duration::from_secs(60);
/// Paths are kept open this long after the last packet.
const ACTIVE: Duration = Duration::from_secs(45);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Shorter than the time after which most routers forget a UDP mapping.
const STUN_INTERVAL: Duration = Duration::from_secs(25);
const STUN_PATIENCE: Duration = Duration::from_secs(3);
/// How long an address from STUN stays valid.
const ENDPOINT_LIFE: Duration = Duration::from_secs(120);
const MEASURE_INTERVAL: Duration = Duration::from_secs(300);
const RELAY_IDLE: Duration = Duration::from_secs(60);
const RELAY_QUEUE: usize = 512;
/// WireGuard repeats a lost handshake after 5 seconds. The first one often gets lost here, because
/// the other node has not heard of this one yet.
const EARLY_RETRY: Duration = Duration::from_millis(700);
const EARLY_RETRIES: u8 = 5;
const HANDSHAKE_LIMIT: u64 = 100;
const MAX_CANDIDATES: usize = 32;

/// Running nodes by the place of their identity. A reloaded configuration takes over the node of
/// the old one, because two with the same key would disturb each other.
static NODES: Mutex<BTreeMap<PathBuf, Arc<Shared>>> = Mutex::new(BTreeMap::new());

struct Shared {
    config: Arc<Config>,
    net: Arc<RwLock<Net>>,
    users: AtomicUsize,
    view: watch::Receiver<Option<Arc<View>>>,
    status: watch::Receiver<Status>,
    network: watch::Sender<u64>,
    stop: CancellationToken,
}

/// Keeps the node running.
pub(crate) struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Handle {
    /// Must be called inside a runtime.
    pub(crate) fn open(config: &Arc<Config>, net: Net, tcp_buffer: usize) -> Result<Self> {
        let mut nodes = NODES.lock();
        if let Some(node) = nodes.get(&config.state_dir)
            && !node.stop.is_cancelled()
        {
            if node.config == *config {
                node.users.fetch_add(1, Ordering::Relaxed);
                // It may have another dialer now.
                *node.net.write() = net;
                node.network.send_modify(|count| *count += 1);
                return Ok(Self(node.clone()));
            }
            node.stop.cancel();
        }
        let identity = Identity::load(&config.state_dir, config.control_url.as_str())?;
        let net = Arc::new(RwLock::new(net));
        let disco = Private::random();
        let (status, status_receiver) = watch::channel(Status::Starting);
        let (login, login_receiver) = watch::channel(None);
        let (local, local_receiver) = watch::channel(Local::default());
        let (network, network_receiver) = watch::channel(0);
        let (view, view_receiver) = watch::channel(None);
        let shared = Arc::new(Shared {
            config: config.clone(),
            net: net.clone(),
            users: AtomicUsize::new(1),
            view: view_receiver,
            status: status_receiver,
            network,
            stop: CancellationToken::new(),
        });
        let control = Control {
            config: config.clone(),
            net: net.clone(),
            identity,
            disco: disco.public(),
            status,
            login,
            local: local_receiver,
            network: network_receiver.clone(),
        };
        let (relayed, from_relays) = mpsc::channel(RELAY_QUEUE);
        let (found, findings) = mpsc::channel(4);
        let driver = Driver {
            shared: shared.clone(),
            tcp_buffer,
            key: Private::random(),
            limiter: Arc::new(RateLimiter::new(&[0; 32].into(), HANDSHAKE_LIMIT)),
            disco,
            stack: None,
            routes: Arc::default(),
            exit: None,
            missing_exit: false,
            view,
            regions: BTreeMap::new(),
            peers: BTreeMap::new(),
            by_key: HashMap::new(),
            by_disco: HashMap::new(),
            next_index: rand::random::<u32>() >> 12,
            by_index: HashMap::new(),
            pings: HashMap::new(),
            v4: None,
            v6: None,
            local,
            addresses: Vec::new(),
            seen: HashMap::new(),
            questions: HashMap::new(),
            latency: BTreeMap::new(),
            stun_at: None,
            measured_at: None,
            racing: false,
            home: 0,
            relays: HashMap::new(),
            relayed,
            found,
            tasks: JoinSet::new(),
            buf: vec![0; 65535 + 148],
        };
        let stop = shared.stop.clone();
        tokio::spawn(async move {
            let run = driver.run(login_receiver, network_receiver, from_relays, findings);
            tokio::select! {
                () = run => {}
                () = control.run() => {}
                () = stop.cancelled() => {}
            }
            stop.cancel();
        });
        nodes.insert(config.state_dir.clone(), shared.clone());
        Ok(Self(shared))
    }

    pub(crate) fn is_running(&self) -> bool {
        !self.0.stop.is_cancelled()
    }

    pub(crate) fn network_changed(&self) {
        self.0.network.send_modify(|count| *count += 1);
    }

    /// The tailnet as last seen, without waiting for the login.
    pub(crate) fn last_view(&self) -> Option<Arc<View>> {
        self.0.view.borrow().clone()
    }

    /// Waits until this device is in the tailnet.
    pub(crate) async fn view(&self) -> Result<Arc<View>> {
        let (mut view, mut status) = (self.0.view.clone(), self.0.status.clone());
        loop {
            match &*status.borrow_and_update() {
                Status::NeedsLogin(url) => anyhow::bail!("open {url} to log in to Tailscale"),
                Status::NeedsApproval => {
                    anyhow::bail!("an admin of the tailnet has to approve this device")
                }
                Status::Failed(error) => anyhow::bail!("Tailscale login failed: {error}"),
                Status::Starting | Status::Running => {}
            }
            if let Some(view) = &*view.borrow_and_update() {
                return Ok(view.clone());
            }
            tokio::select! {
                changed = view.changed() => changed?,
                changed = status.changed() => changed?,
            }
        }
    }
}

struct DirectPath {
    address: SocketAddr,
    latency: Duration,
    trusted_until: Instant,
}

struct Peer {
    key: Public,
    disco: Option<Public>,
    sealer: Option<Sealer>,
    home: Option<RegionId>,
    /// The relay through which its last packet came.
    heard_at: Option<RegionId>,
    index: u32,
    tunnel: Option<Tunn>,
    /// Handshakes sent without an answer, and when the last one was.
    unanswered: Option<(u8, Instant)>,
    candidates: BTreeSet<SocketAddr>,
    best: Option<DirectPath>,
    last_active: Option<Instant>,
    last_search: Option<Instant>,
    last_ping: Option<Instant>,
}

impl Peer {
    fn is_active(&self, now: Instant) -> bool {
        self.last_active.is_some_and(|last| now - last < ACTIVE)
    }

    fn direct(&self, now: Instant) -> Option<SocketAddr> {
        let best = self.best.as_ref()?;
        (now < best.trusted_until).then_some(best.address)
    }
}

struct RelayHandle {
    outgoing: mpsc::Sender<Outgoing>,
    task: AbortHandle,
    last_used: Instant,
}

#[derive(Clone, Copy)]
enum Origin {
    Direct(SocketAddr),
    Relay(RegionId, Public),
}

/// Results of tasks in the background.
enum Finding {
    StunServers(Vec<(RegionId, SocketAddr)>),
    NearestRelay(Option<RegionId>),
}

struct Driver {
    shared: Arc<Shared>,
    tcp_buffer: usize,
    key: Private,
    limiter: Arc<RateLimiter>,
    disco: Private,
    stack: Option<Arc<Stack>>,
    routes: Arc<Routes>,
    exit: Option<NodeId>,
    missing_exit: bool,
    view: watch::Sender<Option<Arc<View>>>,
    regions: BTreeMap<RegionId, Region>,

    peers: BTreeMap<NodeId, Peer>,
    by_key: HashMap<Public, NodeId>,
    by_disco: HashMap<Public, NodeId>,
    /// Tells the sessions of the peers apart.
    next_index: u32,
    by_index: HashMap<u32, NodeId>,
    pings: HashMap<Transaction, (NodeId, SocketAddr, Instant)>,

    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    local: watch::Sender<Local>,
    /// Of this device in its own network.
    addresses: Vec<SocketAddr>,
    /// As servers on the internet see them.
    seen: HashMap<SocketAddr, Instant>,
    questions: HashMap<Transaction, (RegionId, Instant)>,
    latency: BTreeMap<RegionId, Duration>,
    stun_at: Option<Instant>,
    measured_at: Option<Instant>,
    racing: bool,

    home: RegionId,
    relays: HashMap<RegionId, RelayHandle>,
    relayed: mpsc::Sender<Incoming>,
    found: mpsc::Sender<Finding>,
    tasks: JoinSet<()>,
    buf: Vec<u8>,
}

async fn receive(
    socket: Option<&Arc<UdpSocket>>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn work(stack: Option<&Arc<Stack>>) {
    match stack {
        Some(stack) => stack.work().await,
        None => std::future::pending().await,
    }
}

impl Driver {
    async fn run(
        mut self,
        mut login: watch::Receiver<Option<Arc<Login>>>,
        mut network: watch::Receiver<u64>,
        mut from_relays: mpsc::Receiver<Incoming>,
        mut findings: mpsc::Receiver<Finding>,
    ) {
        self.open_sockets();
        let (mut buf4, mut buf6) = (vec![0; 65535], vec![0; 65535]);
        let mut next_tick = Instant::now();
        loop {
            let mut delay = None;
            if let Some(stack) = self.stack.clone() {
                let (packets, wait) = stack.poll();
                delay = wait;
                for packet in packets {
                    self.send_packet(&packet).await;
                }
            }
            let (v4, v6, stack) = (self.v4.clone(), self.v6.clone(), self.stack.clone());
            tokio::select! {
                result = receive(v4.as_ref(), &mut buf4) => {
                    self.receive_batch(v4.as_deref(), result, &mut buf4).await;
                }
                result = receive(v6.as_ref(), &mut buf6) => {
                    self.receive_batch(v6.as_deref(), result, &mut buf6).await;
                }
                Some(first) = from_relays.recv() => {
                    let mut next = Some(first);
                    for _ in 0..BATCH {
                        let Some(message) = next else { break };
                        let origin = Origin::Relay(message.region, message.from);
                        self.receive(&message.packet, origin).await;
                        next = from_relays.try_recv().ok();
                    }
                }
                Some(finding) = findings.recv() => self.use_finding(finding).await,
                Ok(()) = login.changed() => {
                    let login = login.borrow_and_update().clone();
                    if let Some(login) = login {
                        self.apply(&login);
                    }
                }
                Ok(()) = network.changed() => self.network_changed(),
                () = work(stack.as_ref()) => {}
                () = tokio::time::sleep(delay.unwrap_or(IDLE_TICK)), if delay.is_some() => {}
                () = tokio::time::sleep_until(next_tick.into()) => {
                    if self.tick().await {
                        return;
                    }
                    let busy = self.home == 0 || self.peers.values().any(|p| p.tunnel.is_some());
                    next_tick = Instant::now() + if busy { TICK } else { IDLE_TICK };
                }
            }
        }
    }

    // ---- the tailnet

    fn apply(&mut self, login: &Login) {
        let map = &login.map;
        let public = login.key.public();
        if self.key.public() != public {
            self.key = login.key.clone();
            self.limiter = Arc::new(RateLimiter::new(&public.into(), HANDSHAKE_LIMIT));
            self.peers.clear();
            self.close_relays();
        }
        let known: BTreeMap<_, _> = (map.peers.values())
            .filter(|node| node.is_usable())
            .filter_map(|node| Some((node.id, (node.key()?, node))))
            .collect();
        self.peers
            .retain(|id, peer| known.get(id).is_some_and(|(key, _)| *key == peer.key));
        for (id, (key, node)) in known {
            let peer = self.peers.entry(id).or_insert_with(|| {
                self.next_index = (self.next_index + 1) & 0xff_ffff;
                Peer {
                    key,
                    disco: None,
                    sealer: None,
                    home: None,
                    heard_at: None,
                    index: self.next_index,
                    tunnel: None,
                    unanswered: None,
                    candidates: BTreeSet::new(),
                    best: None,
                    last_active: None,
                    last_search: None,
                    last_ping: None,
                }
            });
            peer.home = node.home();
            let disco = node.disco_key();
            if peer.disco != disco {
                // The other side has restarted, and forgotten the session.
                peer.disco = disco;
                peer.sealer = None;
                peer.tunnel = None;
                peer.best = None;
                peer.candidates.clear();
            }
            peer.candidates
                .extend(node.endpoints.iter().take(MAX_CANDIDATES));
        }
        self.by_key = self
            .peers
            .iter()
            .map(|(id, peer)| (peer.key, *id))
            .collect();
        self.by_index = self
            .peers
            .iter()
            .map(|(id, peer)| (peer.index, *id))
            .collect();
        self.by_disco = (self.peers.iter())
            .filter_map(|(id, peer)| Some((peer.disco?, *id)))
            .collect();

        if map.regions.keys().ne(self.regions.keys()) {
            self.measured_at = None;
        }
        self.regions = map.regions.clone();
        if self.home != 0 && !self.regions.contains_key(&self.home) {
            self.home = 0;
        }

        let config = &self.shared.config;
        let distance = |node: &crate::map::Node| self.latency.get(&node.home()?).copied();
        let exit = exit_node(config, map, self.exit, distance);
        let missing = config.exit_node.is_some() && exit.is_none();
        if missing && !self.missing_exit {
            tracing::warn!("the Tailscale exit-node is not available");
        }
        (self.exit, self.missing_exit) = (exit, missing);
        self.routes = Arc::new(Routes::new(map, config.accept_routes, exit));

        let ips: Vec<IpAddr> = map.own.ips().collect();
        let changed = self
            .view
            .borrow()
            .as_ref()
            .is_none_or(|view| view.ips != ips);
        if changed {
            if let Some(stack) = self.stack.take() {
                stack.close();
            }
            self.stack = Some(Arc::new(Stack::new(&ips, MTU, self.tcp_buffer)));
        }
        if let Some(stack) = &self.stack
            && !ips.is_empty()
            && map.own.machine_authorized
        {
            let view = View::new(map, stack.clone(), self.routes.clone());
            self.view.send_replace(Some(Arc::new(view)));
        }
    }

    /// Returns whether nobody needs this node any more.
    async fn tick(&mut self) -> bool {
        while self.tasks.try_join_next().is_some() {}
        let now = Instant::now();
        if self.shared.users.load(Ordering::Relaxed) == 0
            && self.stack.as_ref().is_none_or(|stack| stack.is_idle())
        {
            let mut nodes = NODES.lock();
            if self.shared.users.load(Ordering::Relaxed) == 0 {
                let dir = &self.shared.config.state_dir;
                if nodes
                    .get(dir)
                    .is_some_and(|node| Arc::ptr_eq(node, &self.shared))
                {
                    nodes.remove(dir);
                }
                return true;
            }
        }
        self.limiter.reset_count();
        self.pings
            .retain(|_, (_, _, sent)| now - *sent < PING_TIMEOUT);
        self.questions
            .retain(|_, (_, sent)| now - *sent < PING_TIMEOUT);

        let mut messages = Vec::new();
        for (id, peer) in &mut self.peers {
            let Some(tunnel) = &mut peer.tunnel else {
                continue;
            };
            if let Some((count, sent)) = peer.unanswered
                && count < EARLY_RETRIES
                && now - sent >= EARLY_RETRY
            {
                peer.unanswered = Some((count + 1, now));
                let retry = tunnel.format_handshake_initiation(&mut self.buf, true);
                if let TunnResult::WriteToNetwork(data) = retry {
                    messages.push((*id, data.to_vec()));
                }
                continue;
            }
            match tunnel.update_timers(&mut self.buf) {
                TunnResult::WriteToNetwork(data) => messages.push((*id, data.to_vec())),
                // The session has expired. The next packet starts a new one.
                TunnResult::Err(_) => peer.tunnel = None,
                _ => {}
            }
        }
        for (id, message) in messages {
            self.transmit(id, message).await;
        }

        let due = |last: Option<Instant>, after| last.is_none_or(|last| now - last >= after);
        let mut heartbeats = Vec::new();
        let mut searches = Vec::new();
        for (id, peer) in self.peers.iter().filter(|(_, peer)| peer.is_active(now)) {
            if let Some(address) = peer.direct(now) {
                if due(peer.last_ping, HEARTBEAT) {
                    heartbeats.push((*id, address));
                }
                if due(peer.last_search, IMPROVE) {
                    searches.push(*id);
                }
            }
        }
        let active = self.peers.values().any(|peer| peer.is_active(now));
        for (id, address) in heartbeats {
            self.ping(id, address).await;
        }
        for id in searches {
            self.search(id, now).await;
        }
        self.relays.retain(|region, relay| {
            let keep = *region == self.home || now - relay.last_used < RELAY_IDLE;
            if !keep {
                relay.task.abort();
            }
            keep
        });
        self.find_home(now, active);
        false
    }

    fn network_changed(&mut self) {
        tracing::debug!("Tailscale: the network has changed");
        for peer in self.peers.values_mut() {
            peer.best = None;
            peer.last_search = None;
        }
        self.close_relays();
        self.home = 0;
        self.latency.clear();
        self.seen.clear();
        self.stun_at = None;
        self.measured_at = None;
        self.open_sockets();
    }

    // ---- our own place in the network

    fn open_sockets(&mut self) {
        (self.v4, self.v6) = (None, None);
        self.addresses.clear();
        let net = self.shared.net.read().clone();
        // Another outbound cannot receive packets from any address, so there are only relays.
        if net.dialer.is_none() {
            let open = |v4: bool| -> io::Result<(Arc<UdpSocket>, Option<SocketAddr>)> {
                let allowed = if v4 {
                    net.bind.allows_ipv4()
                } else {
                    net.bind.allows_ipv6()
                };
                if !allowed {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                let socket = calibox_transport::net::udp_socket_with_bind(v4, &net.bind)?;
                calibox_transport::net::tune_udp_socket(&socket, 4 * 1024 * 1024);
                let port = socket.local_addr()?.port();
                // This sends nothing, but tells which address the system would use.
                let probe = || -> io::Result<IpAddr> {
                    let probe = calibox_transport::net::udp_socket_with_bind(v4, &net.bind)?;
                    probe.connect(if v4 {
                        "8.8.8.8:53"
                    } else {
                        "[2001:4860:4860::8888]:53"
                    })?;
                    Ok(probe.local_addr()?.ip())
                };
                let ip = probe()
                    .ok()
                    .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
                let socket = Arc::new(UdpSocket::from_std(socket)?);
                Ok((socket, ip.map(|ip| SocketAddr::new(ip, port))))
            };
            for v4 in [true, false] {
                match open(v4) {
                    Ok((socket, address)) => {
                        *(if v4 { &mut self.v4 } else { &mut self.v6 }) = Some(socket);
                        self.addresses.extend(address);
                    }
                    Err(error) => tracing::debug!(%error, v4, "Tailscale: no UDP socket"),
                }
            }
        }
        self.publish();
    }

    fn endpoints(&self) -> Vec<(SocketAddr, bool)> {
        let seen = self
            .seen
            .keys()
            .filter(|address| !self.addresses.contains(address));
        let mut all: Vec<_> = seen.map(|address| (*address, true)).collect();
        all.extend(self.addresses.iter().map(|address| (*address, false)));
        all.sort();
        all
    }

    fn publish(&self) {
        let local = Local {
            home: self.home,
            endpoints: self.endpoints(),
        };
        self.local.send_if_modified(|old| {
            let changed = *old != local;
            *old = local;
            changed
        });
    }

    fn find_home(&mut self, now: Instant, active: bool) {
        if self.regions.is_empty() {
            return;
        }
        let due = |last: Option<Instant>, after| last.is_none_or(|last| now - last >= after);
        let has_udp = self.v4.is_some() || self.v6.is_some();
        let measure =
            self.measured_at.is_none() || active && due(self.measured_at, MEASURE_INTERVAL);
        if has_udp && (measure || active && due(self.stun_at, STUN_INTERVAL)) {
            self.stun_at = Some(now);
            let mut regions = self.regions.clone();
            if measure {
                self.measured_at = Some(now);
            } else {
                regions.retain(|id, _| *id == self.home);
            }
            let (net, found) = (self.shared.net.read().clone(), self.found.clone());
            self.tasks.spawn(async move {
                let servers = relay::stun_servers(&net, &regions).await;
                let _ = found.send(Finding::StunServers(servers)).await;
            });
        }
        let before = self.seen.len();
        self.seen
            .retain(|_, last| now - *last < ENDPOINT_LIFE || !active);
        if self.seen.len() != before {
            self.publish();
        }

        let nearest = (self.latency.iter())
            .filter(|(id, _)| self.regions.get(id).is_some_and(Region::can_be_home))
            .min_by_key(|(_, latency)| **latency)
            .map(|(id, latency)| (*id, *latency));
        if let Some((id, latency)) = nearest {
            // The first answers come from the nearest servers. Later, only a clear win counts.
            let current = self.latency.get(&self.home);
            if self.home == 0 || current.is_some_and(|current| latency < *current * 2 / 3) {
                self.set_home(id);
            }
        } else if self.home == 0
            && !self.racing
            && (!has_udp || self.stun_at.is_some_and(|at| now - at > STUN_PATIENCE))
        {
            self.racing = true;
            let (net, found) = (self.shared.net.read().clone(), self.found.clone());
            let regions = self.regions.clone();
            self.tasks.spawn(async move {
                let nearest = relay::nearest(&net, &regions).await;
                if nearest.is_none() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                let _ = found.send(Finding::NearestRelay(nearest)).await;
            });
        }
    }

    fn set_home(&mut self, id: RegionId) {
        if self.home == id {
            return;
        }
        tracing::debug!(region = id, "Tailscale: new home relay");
        if let Some(old) = self.relays.get(&self.home) {
            let _ = old.outgoing.try_send(Outgoing::Home(false));
        }
        self.home = id;
        if let Some(relay) = self.relay(id) {
            let _ = relay.outgoing.try_send(Outgoing::Home(true));
        }
        self.publish();
    }

    async fn use_finding(&mut self, finding: Finding) {
        match finding {
            Finding::StunServers(servers) => {
                let now = Instant::now();
                for (region, address) in servers {
                    let id = rand::random();
                    self.questions.insert(id, (region, now));
                    self.send_direct(&disco::stun_request(id), address).await;
                }
            }
            Finding::NearestRelay(region) => {
                self.racing = false;
                if let Some(region) = region.filter(|_| self.home == 0) {
                    self.set_home(region);
                }
            }
        }
    }

    // ---- sending

    async fn send_direct(&self, data: &[u8], to: SocketAddr) -> bool {
        let socket = if to.is_ipv4() { &self.v4 } else { &self.v6 };
        let Some(socket) = socket else {
            return false;
        };
        match socket.send_to(data, to).await {
            Ok(_) => true,
            Err(error) => {
                tracing::trace!(%error, %to, "Tailscale: UDP packet not sent");
                false
            }
        }
    }

    fn close_relays(&mut self) {
        for (_, relay) in self.relays.drain() {
            relay.task.abort();
        }
    }

    fn relay(&mut self, id: RegionId) -> Option<&mut RelayHandle> {
        if !self.relays.contains_key(&id) {
            let (outgoing, receiver) = mpsc::channel(RELAY_QUEUE);
            let client = relay::Client {
                id,
                region: self.regions.get(&id)?.clone(),
                net: self.shared.net.clone(),
                key: self.key.clone(),
                outgoing: receiver,
                incoming: self.relayed.clone(),
                home: id == self.home,
            };
            let relay = RelayHandle {
                outgoing,
                task: self.tasks.spawn(client.run()),
                last_used: Instant::now(),
            };
            self.relays.insert(id, relay);
        }
        self.relays.get_mut(&id)
    }

    fn send_relayed(&mut self, id: NodeId, via: Option<RegionId>, message: Vec<u8>) {
        let Some(peer) = self.peers.get(&id) else {
            return;
        };
        let (key, region) = (peer.key, via.or(peer.home).or(peer.heard_at));
        let Some(relay) = region.and_then(|region| self.relay(region)) else {
            tracing::debug!(peer = id, "Tailscale: no relay reaches this node");
            return;
        };
        relay.last_used = Instant::now();
        // A full queue loses packets, as a slow network does.
        let _ = relay.outgoing.try_send(Outgoing::Packet(key, message));
    }

    /// Sends an encrypted message on the best path.
    async fn transmit(&mut self, id: NodeId, message: Vec<u8>) {
        let now = Instant::now();
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if let Some(address) = peer.direct(now) {
            if self.send_direct(&message, address).await {
                return;
            }
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.best = None;
            }
        } else if peer.last_search.is_none_or(|last| now - last >= SEARCH) {
            self.search(id, now).await;
        }
        self.send_relayed(id, None, message);
    }

    async fn send_packet(&mut self, packet: &[u8]) {
        let Some(id) = Tunn::dst_address(packet).and_then(|ip| self.routes.find(ip)) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let now = Instant::now();
        peer.last_active = Some(now);
        if peer.tunnel.is_none() {
            peer.unanswered = Some((0, now));
        }
        let tunnel = Self::tunnel(&self.key, &self.limiter, peer);
        if let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(packet, &mut self.buf) {
            let message = data.to_vec();
            self.transmit(id, message).await;
        }
    }

    fn tunnel<'a>(key: &Private, limiter: &Arc<RateLimiter>, peer: &'a mut Peer) -> &'a mut Tunn {
        peer.tunnel.get_or_insert_with(|| {
            let limiter = Some(limiter.clone());
            Tunn::new(
                key.0.clone(),
                peer.key.into(),
                None,
                None,
                peer.index,
                limiter,
            )
        })
    }

    // ---- direct paths

    fn seal(&mut self, id: NodeId, message: &Message) -> Option<Vec<u8>> {
        let peer = self.peers.get_mut(&id)?;
        let disco = peer.disco?;
        let sealer = peer.sealer.get_or_insert_with(|| self.disco.sealer(&disco));
        Some(message.seal(&self.disco.public(), sealer))
    }

    async fn ping(&mut self, id: NodeId, address: SocketAddr) {
        let transaction = rand::random();
        let message = Message::Ping {
            id: transaction,
            node: self.key.public(),
        };
        let Some(packet) = self.seal(id, &message) else {
            return;
        };
        if self.send_direct(&packet, address).await {
            let now = Instant::now();
            self.pings.insert(transaction, (id, address, now));
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.last_ping = Some(now);
            }
        }
    }

    /// Tries all addresses of the other node, and asks it to do the same.
    async fn search(&mut self, id: NodeId, now: Instant) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if self.v4.is_none() && self.v6.is_none() {
            return;
        }
        peer.last_search = Some(now);
        let candidates = peer.candidates.clone();
        for address in candidates {
            self.ping(id, address).await;
        }
        let own = self
            .endpoints()
            .iter()
            .map(|(address, _)| *address)
            .collect();
        if let Some(packet) = self.seal(id, &Message::CallMeMaybe(own)) {
            self.send_relayed(id, None, packet);
        }
    }

    async fn receive_disco(&mut self, sender: Public, packet: &[u8], origin: Origin) {
        let Some(&id) = self.by_disco.get(&sender) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let sealer = peer
            .sealer
            .get_or_insert_with(|| self.disco.sealer(&sender));
        let now = Instant::now();
        match Message::open(packet, sealer) {
            Some(Message::Ping {
                id: transaction,
                node,
            }) if node == peer.key => {
                let seen = match origin {
                    Origin::Direct(address) => address,
                    Origin::Relay(region, _) => SocketAddr::from(([127, 3, 3, 40], region)),
                };
                let pong = Message::Pong {
                    id: transaction,
                    seen,
                };
                let untrusted = peer.direct(now).is_none();
                let packet = self.seal(id, &pong);
                match (origin, packet) {
                    (Origin::Direct(address), Some(packet)) => {
                        self.send_direct(&packet, address).await;
                        let peer = self.peers.get_mut(&id).expect("the peer was just there");
                        if peer.candidates.len() < MAX_CANDIDATES {
                            peer.candidates.insert(address);
                        }
                        if untrusted {
                            self.ping(id, address).await;
                        }
                    }
                    (Origin::Relay(region, _), Some(packet)) => {
                        self.send_relayed(id, Some(region), packet);
                    }
                    _ => {}
                }
            }
            Some(Message::Pong {
                id: transaction, ..
            }) => {
                let Some((pinged, address, sent)) = self.pings.remove(&transaction) else {
                    return;
                };
                if pinged != id {
                    return;
                }
                let latency = now - sent;
                let better = peer.direct(now).is_none_or(|current| current == address)
                    || (peer.best.as_ref()).is_some_and(|best| latency < best.latency * 9 / 10);
                if better {
                    if peer
                        .best
                        .as_ref()
                        .is_none_or(|best| best.address != address)
                    {
                        tracing::debug!(peer = id, %address, ?latency, "Tailscale: direct path");
                    }
                    peer.best = Some(DirectPath {
                        address,
                        latency,
                        trusted_until: now + TRUST,
                    });
                }
            }
            // Only the relay proves who asks for these packets.
            Some(Message::CallMeMaybe(addresses)) if matches!(origin, Origin::Relay(..)) => {
                let addresses: Vec<_> = addresses.into_iter().take(MAX_CANDIDATES).collect();
                if peer.candidates.len() + addresses.len() > 2 * MAX_CANDIDATES {
                    peer.candidates.clear();
                }
                peer.candidates.extend(&addresses);
                for address in addresses {
                    self.ping(id, address).await;
                }
            }
            _ => {}
        }
    }

    // ---- receiving

    async fn receive_batch(
        &mut self,
        socket: Option<&UdpSocket>,
        first: io::Result<(usize, SocketAddr)>,
        buf: &mut [u8],
    ) {
        let mut next = first;
        for _ in 0..BATCH {
            match next {
                Ok((len, from)) => self.receive(&buf[..len], Origin::Direct(from)).await,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                // Windows reports an unreachable address on the next receive.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                Err(error) => {
                    tracing::debug!(%error, "Tailscale: UDP receive failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    return;
                }
            }
            let Some(socket) = socket else { return };
            next = socket.try_recv_from(buf);
        }
    }

    async fn receive(&mut self, data: &[u8], origin: Origin) {
        if let Some((id, address)) = disco::stun_response(data) {
            let Some((region, sent)) = self.questions.remove(&id) else {
                return;
            };
            let now = Instant::now();
            self.latency.insert(region, now - sent);
            if self.seen.insert(address, now).is_none() {
                self.publish();
            }
            return;
        }
        if let Some(sender) = disco::sender(data) {
            return self.receive_disco(sender, data, origin).await;
        }
        if let Some((id, replies)) = self.receive_wireguard(data, origin) {
            for reply in replies {
                self.transmit(id, reply).await;
            }
        }
    }

    fn receive_wireguard(&mut self, data: &[u8], origin: Origin) -> Option<(NodeId, Vec<Vec<u8>>)> {
        let id = match origin {
            Origin::Relay(_, key) => *self.by_key.get(&key)?,
            Origin::Direct(_) => match Tunn::parse_incoming_packet(data).ok()? {
                Packet::HandshakeInit(_) => {
                    // The checksum is cheap, and only right if the sender knows our key.
                    let mut buf = [0; 148];
                    let verified = self.limiter.verify_packet(None, data, &mut buf);
                    let Ok(Packet::HandshakeInit(init)) = verified else {
                        return None;
                    };
                    let public = self.key.public().into();
                    let sender = parse_handshake_anon(&self.key.0, &public, &init).ok()?;
                    *self.by_key.get(&sender.peer_static_public)?
                }
                Packet::HandshakeResponse(p) => *self.by_index.get(&(p.receiver_idx >> 8))?,
                Packet::PacketCookieReply(p) => *self.by_index.get(&(p.receiver_idx >> 8))?,
                Packet::PacketData(p) => *self.by_index.get(&(p.receiver_idx >> 8))?,
            },
        };
        let peer = self.peers.get_mut(&id)?;
        if let Origin::Relay(region, _) = origin {
            peer.heard_at = Some(region);
        }
        if matches!(
            Tunn::parse_incoming_packet(data),
            Ok(Packet::HandshakeResponse(_))
        ) {
            peer.unanswered = None;
        }
        let tunnel = Self::tunnel(&self.key, &self.limiter, peer);
        let mut replies = Vec::new();
        let mut result = tunnel.decapsulate(None, data, &mut self.buf);
        let (packet, source) = loop {
            match result {
                TunnResult::WriteToNetwork(reply) => {
                    replies.push(reply.to_vec());
                    // Packets that were waiting for the handshake.
                    result = tunnel.decapsulate(None, &[], &mut self.buf);
                }
                TunnResult::WriteToTunnelV4(packet, source) => break (packet, IpAddr::V4(source)),
                TunnResult::WriteToTunnelV6(packet, source) => break (packet, IpAddr::V6(source)),
                TunnResult::Err(error) => {
                    tracing::trace!(?error, peer = id, "Tailscale: message rejected");
                    return Some((id, replies));
                }
                TunnResult::Done => return Some((id, replies)),
            }
        };
        // A node may only send from addresses that lead back to it.
        if self.routes.find(source) == Some(id) {
            peer.last_active = Some(Instant::now());
            peer.unanswered = None;
            if let Some(stack) = &self.stack {
                stack.receive(packet);
            }
        }
        Some((id, replies))
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(stack) = &self.stack {
            stack.close();
        }
    }
}
