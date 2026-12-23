use crate::{Flow, Handler};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::{collections::HashMap, hash::Hash, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

#[cfg(test)]
const IDLE: Duration = Duration::from_secs(60);
const DEFAULT_CHANNEL_CAP: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_STATELESS_IN_FLIGHT: usize = 16;

static DEFAULT_IDLE_SECS: AtomicU64 = AtomicU64::new(60);
static DEFAULT_CHANNEL_CAPACITY: AtomicUsize = AtomicUsize::new(DEFAULT_CHANNEL_CAP);

/// Configure process-wide default UDP session idle timeout and per-flow queue capacity (`perf`).
pub fn configure_udp_session_defaults(idle: Duration, channel_capacity: usize) {
    DEFAULT_IDLE_SECS.store(idle.as_secs().clamp(5, 3600), Ordering::Relaxed);
    DEFAULT_CHANNEL_CAPACITY.store(channel_capacity.clamp(8, 4096), Ordering::Relaxed);
}

/// Read the active default `(idle_timeout, per_flow_channel_capacity)` for new UDP session tables.
pub fn udp_session_defaults() -> (Duration, usize) {
    (
        Duration::from_secs(DEFAULT_IDLE_SECS.load(Ordering::Relaxed)),
        DEFAULT_CHANNEL_CAPACITY.load(Ordering::Relaxed),
    )
}

/// The send half of a split connected UDP flow.
#[async_trait]
pub trait DatagramSend: Send {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()>;
}

/// The receive half of a split connected UDP flow. recv must be cancellation safe.
#[async_trait]
pub trait DatagramRecv: Send {
    async fn recv(&mut self) -> Result<Vec<u8>>;
    /// A full-cone socket may receive a reply from a different endpoint.
    /// None preserves the original destination, including a Fake-IP mapping.
    fn reply_peer(&self) -> Option<SocketAddr> {
        None
    }
}

/// A connected UDP flow. recv must be cancellation safe. Dropping closes the association.
#[async_trait]
pub trait Datagram: Send {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()>;
    async fn recv(&mut self) -> Result<Vec<u8>>;
    /// A full-cone socket may receive a reply from a different endpoint.
    /// None preserves the original destination, including a Fake-IP mapping.
    fn reply_peer(&self) -> Option<SocketAddr> {
        None
    }
    /// Split into independent send and receive halves so uplink backpressure
    /// cannot block downlink receives. Returns `None` if unsupported, leaving
    /// `self` intact.
    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        None
    }
}

pub type Association = Box<dyn Datagram>;

pub struct Connected(pub tokio::net::UdpSocket);

#[async_trait::async_trait]
impl Datagram for Connected {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        anyhow::ensure!(
            self.0.send(&payload).await? == payload.len(),
            "short UDP send"
        );
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        Ok(recv_packet(&self.0).await?)
    }
}

/// A dual-stack socket can also receive IPv4 as IPv4-mapped IPv6. Keep
/// unsolicited replies in the target's address format and network family.
pub fn same_reply_family(target: SocketAddr, sender: SocketAddr) -> bool {
    match (target, sender) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => true,
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            a.ip().to_ipv4_mapped().is_some() == b.ip().to_ipv4_mapped().is_some()
        }
        _ => false,
    }
}

/// Receive one connected datagram. The per-thread scratch is borrowed only during the read.
pub async fn recv_packet(socket: &tokio::net::UdpSocket) -> std::io::Result<Vec<u8>> {
    receive(socket, |buf| socket.try_recv(buf).map(|len| (len, ())))
        .await
        .map(|(data, ())| data)
}

pub async fn recv_from(socket: &tokio::net::UdpSocket) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    receive(socket, |buf| socket.try_recv_from(buf)).await
}

async fn receive<T>(
    socket: &tokio::net::UdpSocket,
    read: impl Fn(&mut [u8]) -> std::io::Result<(usize, T)>,
) -> std::io::Result<(Vec<u8>, T)> {
    thread_local! {
        static SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65535]);
    }
    loop {
        socket.readable().await?;
        let result: std::io::Result<(Vec<u8>, T)> = SCRATCH.with_borrow_mut(|buf| {
            let (len, peer) = read(buf)?;
            Ok((buf[..len].to_vec(), peer))
        });
        match result {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            _ => return result,
        }
    }
}

pub async fn exchange(mut session: Association, packet: Vec<u8>) -> Result<Vec<u8>> {
    timeout(IO_TIMEOUT, async {
        session.send(packet).await?;
        session.recv().await
    })
    .await?
}

struct SessionEntry {
    tx: mpsc::Sender<Vec<u8>>,
    abort: tokio::task::AbortHandle,
    last_active: u64,
}

/// Each ingress owns its session table and supplies the original return address as K.
/// Include the target and any transport-specific session ID in that key.
pub struct Sessions<K> {
    limit: usize,
    channel_capacity: usize,
    last_overflow: Option<tokio::time::Instant>,
    idle: Duration,
    access_seq: u64,
    inputs: HashMap<K, SessionEntry>,
    output: mpsc::Sender<Reply<K>>,
    replies: mpsc::Receiver<Reply<K>>,
    update_peer: Option<fn(&mut K, SocketAddr)>,
    tasks: JoinSet<K>,
}

impl<K: Clone + Eq + Hash + Send + 'static> Sessions<K> {
    pub fn new(limit: usize) -> Self {
        let (idle, cap) = udp_session_defaults();
        Self::with_tuning(limit, idle, cap)
    }

    pub fn with_tuning(limit: usize, idle: Duration, channel_capacity: usize) -> Self {
        let cap = channel_capacity.clamp(8, 4096);
        let reply_cap = cap.saturating_mul(8).clamp(64, 16384);
        let (output, replies) = mpsc::channel(reply_cap);
        Self {
            limit,
            channel_capacity: cap,
            last_overflow: None,
            idle,
            access_seq: 0,
            inputs: HashMap::new(),
            output,
            replies,
            update_peer: None,
            tasks: JoinSet::new(),
        }
    }

    pub fn idle(&self) -> Duration {
        self.idle
    }

    pub fn channel_capacity(&self) -> usize {
        self.channel_capacity
    }

    /// Only packet-based inbounds that can return the actual source opt in.
    pub fn set_reply_peer(&mut self, update: fn(&mut K, SocketAddr)) {
        self.update_peer = Some(update);
    }

    /// Applies to newly opened associations.
    pub fn set_idle(&mut self, idle: Duration) {
        self.idle = idle;
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    pub fn send(&mut self, key: K, handler: &Arc<dyn Handler>, flow: Flow, packet: Vec<u8>) {
        while let Some(res) = self.tasks.try_join_next() {
            if let Ok(finished) = res
                && let std::collections::hash_map::Entry::Occupied(entry) =
                    self.inputs.entry(finished)
                && entry.get().tx.is_closed()
            {
                entry.remove();
            }
        }
        let packet = match self.inputs.get_mut(&key) {
            Some(entry) => match entry.tx.try_send(packet) {
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    self.inputs.remove(&key);
                    packet
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::debug!("UDP flow queue full, dropping datagram");
                    return;
                }
                Ok(()) => {
                    entry.last_active = self.access_seq.wrapping_add(1);
                    self.access_seq = entry.last_active;
                    return;
                }
            },
            None => packet,
        };
        if self.limit == 0 {
            return;
        }
        if self.inputs.len() > self.tasks.len().saturating_add(64) {
            self.inputs.retain(|_, entry| !entry.tx.is_closed());
        }
        if self.inputs.len() >= self.limit {
            self.inputs.retain(|_, entry| !entry.tx.is_closed());
            while self.inputs.len() >= self.limit {
                let Some(lru_key) = self
                    .inputs
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_active)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some(evicted) = self.inputs.remove(&lru_key) {
                    evicted.abort.abort();
                }
                if self
                    .last_overflow
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                {
                    tracing::warn!(
                        limit = self.limit,
                        "UDP session limit reached, evicting LRU session"
                    );
                    self.last_overflow = Some(tokio::time::Instant::now());
                }
            }
        }
        let (tx, rx) = mpsc::channel(self.channel_capacity);
        let output = self.output.clone();
        let handler = handler.clone();
        let idle = self.idle;
        let task_key = key.clone();
        let abort = self.tasks.spawn(async move {
            if relay(handler, flow, task_key.clone(), packet, rx, output, idle)
                .await
                .is_err()
            {
                tracing::debug!("UDP association ended");
            }
            task_key
        });
        let last_active = self.next_seq();
        self.inputs.insert(
            key,
            SessionEntry {
                tx,
                abort,
                last_active,
            },
        );
    }

    pub async fn recv(&mut self) -> (K, Vec<u8>) {
        let (mut key, peer, packet) = self
            .replies
            .recv()
            .await
            .expect("table owns the output sender");
        if let Some(entry) = self.inputs.get_mut(&key) {
            entry.last_active = self.access_seq.wrapping_add(1);
            self.access_seq = entry.last_active;
        }
        if let (Some(update), Some(peer)) = (self.update_peer, peer) {
            update(&mut key, peer);
        }
        (key, packet)
    }
}

type Reply<K> = (K, Option<SocketAddr>, Vec<u8>);

async fn relay<K: Clone + Send + 'static>(
    handler: Arc<dyn Handler>,
    flow: Flow,
    key: K,
    first: Vec<u8>,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply<K>>,
    idle: Duration,
) -> Result<()> {
    let session = timeout(IO_TIMEOUT, handler.associate(flow.clone())).await??;
    let Some(mut session) = session else {
        // DNS and request/reply handlers process each request independently.
        // Run exchanges concurrently (bounded) so one slow/failing query never
        // head-of-line blocks or aborts the session for other queued packets.
        let mut in_flight: JoinSet<Result<Vec<u8>>> = JoinSet::new();
        let spawn_exchange = |set: &mut JoinSet<Result<Vec<u8>>>, pkt: Vec<u8>| {
            let handler = handler.clone();
            let flow = flow.clone();
            set.spawn(async move {
                match timeout(IO_TIMEOUT, handler.exchange(flow, pkt)).await {
                    Ok(res) => res,
                    Err(_) => Err(anyhow::anyhow!("UDP exchange timed out")),
                }
            });
        };
        spawn_exchange(&mut in_flight, first);
        let deadline = tokio::time::sleep(idle);
        tokio::pin!(deadline);
        let mut input_closed = false;
        while !input_closed || !in_flight.is_empty() {
            tokio::select! {
                _ = &mut deadline, if in_flight.is_empty() => return Ok(()),
                Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                    deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                    match res {
                        Ok(Ok(reply)) => {
                            if output.send((key.clone(), None, reply)).await.is_err() {
                                return Ok(());
                            }
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "stateless UDP exchange failed");
                        }
                        Err(error) => {
                            tracing::debug!(%error, "stateless UDP exchange task failed");
                        }
                    }
                }
                packet = input.recv(), if !input_closed && in_flight.len() < MAX_STATELESS_IN_FLIGHT => {
                    match packet {
                        Some(pkt) => {
                            deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                            spawn_exchange(&mut in_flight, pkt);
                        }
                        None => {
                            input_closed = true;
                        }
                    }
                }
            }
        }
        return Ok(());
    };
    timeout(IO_TIMEOUT, session.send(first)).await??;
    let throttle = (idle / 4).min(Duration::from_secs(1));
    let mut last_reset = tokio::time::Instant::now();
    let deadline = tokio::time::sleep_until(last_reset + idle);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Ok(()),
            packet = input.recv() => {
                let now = tokio::time::Instant::now();
                if now.saturating_duration_since(last_reset) >= throttle {
                    last_reset = now;
                    deadline.as_mut().reset(now + idle);
                }
                timeout(IO_TIMEOUT, session.send(packet.context("UDP ingress closed")?)).await??;
            }
            reply = session.recv() => {
                let now = tokio::time::Instant::now();
                if now.saturating_duration_since(last_reset) >= throttle {
                    last_reset = now;
                    deadline.as_mut().reset(now + idle);
                }
                if output.send((key.clone(), session.reply_peer(), reply?)).await.is_err() { return Ok(()) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Stream;

    struct Echo;

    #[async_trait]
    impl Handler for Echo {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            unreachable!()
        }
        async fn exchange(&self, _: Flow, packet: Vec<u8>) -> Result<Vec<u8>> {
            Ok(packet)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_is_reused_after_idle_and_on_drop() {
        let handler: Arc<dyn Handler> = Arc::new(Echo);
        let flow = Flow {
            user: None,
            inbound: "test".into(),
            source: "127.0.0.1:32000".parse().unwrap(),
            host: "localhost".into(),
            port: 53,
            ingress: Default::default(),
        };
        let mut sessions = Sessions::new(1);
        sessions.send(1, &handler, flow.clone(), vec![1]);
        assert_eq!(sessions.recv().await, (1, vec![1]));
        tokio::time::advance(IDLE).await;
        sessions.tasks.join_next().await.unwrap().unwrap();
        sessions.send(2, &handler, flow, vec![3]);
        assert_eq!(sessions.recv().await, (2, vec![3]));
        let input = sessions.inputs[&2].tx.clone();
        drop(sessions);
        timeout(IO_TIMEOUT, input.closed()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn evicts_lru_session_when_at_capacity() {
        let handler: Arc<dyn Handler> = Arc::new(Echo);
        let flow = Flow {
            user: None,
            inbound: "test".into(),
            source: "127.0.0.1:32000".parse().unwrap(),
            host: "localhost".into(),
            port: 53,
            ingress: Default::default(),
        };
        let mut sessions = Sessions::new(2);
        sessions.send(1, &handler, flow.clone(), vec![10]);
        assert_eq!(sessions.recv().await, (1, vec![10]));
        sessions.send(2, &handler, flow.clone(), vec![20]);
        assert_eq!(sessions.recv().await, (2, vec![20]));

        // Touch session 1 so session 2 becomes the least-recently-used entry.
        sessions.send(1, &handler, flow.clone(), vec![11]);
        assert_eq!(sessions.recv().await, (1, vec![11]));

        let evicted_tx = sessions.inputs[&2].tx.clone();

        // Admitting session 3 at capacity=2 evicts session 2 and serves session 3 immediately.
        sessions.send(3, &handler, flow, vec![30]);
        assert!(sessions.inputs.contains_key(&1));
        assert!(!sessions.inputs.contains_key(&2));
        assert!(sessions.inputs.contains_key(&3));
        assert_eq!(sessions.recv().await, (3, vec![30]));
        timeout(IO_TIMEOUT, evicted_tx.closed()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn custom_tuning_controls_idle_timeout_and_burst_queue_depth() {
        let handler: Arc<dyn Handler> = Arc::new(Echo);
        let flow = Flow {
            user: None,
            inbound: "test".into(),
            source: "127.0.0.1:32001".parse().unwrap(),
            host: "localhost".into(),
            port: 53,
            ingress: Default::default(),
        };
        let custom_idle = Duration::from_secs(12);
        let mut sessions = Sessions::with_tuning(4, custom_idle, 128);
        assert_eq!(sessions.idle(), custom_idle);
        assert_eq!(sessions.channel_capacity(), 128);

        // Queue 80 packets back-to-back (> legacy 32 cap) without dropping any datagram.
        for i in 0u8..80 {
            sessions.send(7, &handler, flow.clone(), vec![i]);
        }
        let mut received = Vec::with_capacity(80);
        for _ in 0..80 {
            let (k, pkt) = sessions.recv().await;
            assert_eq!(k, 7);
            received.push(pkt[0]);
        }
        received.sort_unstable();
        assert_eq!(received, (0u8..80).collect::<Vec<_>>());

        // Advancing by 12s expires the session cleanly.
        tokio::time::advance(custom_idle).await;
        assert_eq!(sessions.tasks.join_next().await.unwrap().unwrap(), 7);
    }
}
