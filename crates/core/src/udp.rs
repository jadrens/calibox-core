use crate::{Flow, Handler};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::{collections::HashMap, hash::Hash, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

const IDLE: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Each ingress owns its session table and supplies the original return address as K.
/// Include the target and any transport-specific session ID in that key.
pub struct Sessions<K> {
    limit: usize,
    last_overflow: Option<tokio::time::Instant>,
    idle: Duration,
    inputs: HashMap<K, mpsc::Sender<Vec<u8>>>,
    output: mpsc::Sender<Reply<K>>,
    replies: mpsc::Receiver<Reply<K>>,
    update_peer: Option<fn(&mut K, SocketAddr)>,
    tasks: JoinSet<()>,
}

impl<K: Clone + Eq + Hash + Send + 'static> Sessions<K> {
    pub fn new(limit: usize) -> Self {
        let (output, replies) = mpsc::channel(256);
        Self {
            limit,
            last_overflow: None,
            idle: IDLE,
            inputs: HashMap::new(),
            output,
            replies,
            update_peer: None,
            tasks: JoinSet::new(),
        }
    }

    /// Only packet-based inbounds that can return the actual source opt in.
    pub fn set_reply_peer(&mut self, update: fn(&mut K, SocketAddr)) {
        self.update_peer = Some(update);
    }

    /// Applies to newly opened associations.
    pub fn set_idle(&mut self, idle: Duration) {
        self.idle = idle;
    }

    pub fn send(&mut self, key: K, handler: &Arc<dyn Handler>, flow: Flow, packet: Vec<u8>) {
        while self.tasks.try_join_next().is_some() {}
        let packet = match self.inputs.get(&key) {
            Some(tx) => match tx.try_send(packet) {
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::debug!("UDP flow queue full, dropping datagram");
                    return;
                }
                Ok(()) => return,
            },
            None => packet,
        };
        if self.inputs.len() >= self.limit {
            self.inputs.retain(|_, tx| !tx.is_closed());
            if self.inputs.len() >= self.limit {
                if self
                    .last_overflow
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                {
                    tracing::warn!(limit = self.limit, "UDP session limit reached");
                    self.last_overflow = Some(tokio::time::Instant::now());
                }
                return;
            }
        }
        let (tx, rx) = mpsc::channel(32);
        self.inputs.insert(key.clone(), tx);
        let output = self.output.clone();
        let handler = handler.clone();
        let idle = self.idle;
        self.tasks.spawn(async move {
            if relay(handler, flow, key, packet, rx, output, idle)
                .await
                .is_err()
            {
                tracing::debug!("UDP association ended");
            }
        });
    }

    pub async fn recv(&mut self) -> (K, Vec<u8>) {
        let (mut key, peer, packet) = self
            .replies
            .recv()
            .await
            .expect("table owns the output sender");
        if let (Some(update), Some(peer)) = (self.update_peer, peer) {
            update(&mut key, peer);
        }
        (key, packet)
    }
}

type Reply<K> = (K, Option<SocketAddr>, Vec<u8>);

async fn relay<K: Clone>(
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
        let mut packet = first;
        loop {
            let reply = timeout(IO_TIMEOUT, handler.exchange(flow.clone(), packet)).await??;
            output
                .send((key.clone(), None, reply))
                .await
                .map_err(|_| anyhow::anyhow!("UDP ingress closed"))?;
            let Some(next) = timeout(idle, input.recv()).await? else {
                return Ok(());
            };
            packet = next;
        }
    };
    timeout(IO_TIMEOUT, session.send(first)).await??;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(idle) => return Ok(()),
            packet = input.recv() => {
                timeout(IO_TIMEOUT, session.send(packet.context("UDP ingress closed")?)).await??;
            }
            reply = session.recv() => {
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
        };
        let mut sessions = Sessions::new(1);
        sessions.send(1, &handler, flow.clone(), vec![1]);
        assert_eq!(sessions.recv().await, (1, vec![1]));
        sessions.send(2, &handler, flow.clone(), vec![2]);
        assert!(!sessions.inputs.contains_key(&2));
        tokio::time::advance(IDLE).await;
        sessions.tasks.join_next().await.unwrap().unwrap();
        sessions.send(2, &handler, flow, vec![3]);
        assert_eq!(sessions.recv().await, (2, vec![3]));
        let input = sessions.inputs[&2].clone();
        drop(sessions);
        timeout(IO_TIMEOUT, input.closed()).await.unwrap();
    }
}
