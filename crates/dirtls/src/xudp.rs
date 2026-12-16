//! Multiplex numeric destinations behind one authenticated UDP source.
use super::{
    HANDSHAKE, Outbound,
    vless::{self, Xudp},
};
use anyhow::{Context, Result, ensure};
use calibox_transport::{
    Flow,
    udp::{Association, Datagram, same_reply_family},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::{
    sync::{OnceCell, mpsc, oneshot},
    time::timeout,
};

#[derive(Clone, Hash, Eq, PartialEq)]
struct Key {
    inbound: String,
    user: Option<usize>,
    source: SocketAddr,
}

pub(super) struct Pool {
    secret: [u8; 32],
    tunnels: Mutex<HashMap<Key, Weak<Tunnel>>>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            secret: rand::random(),
            tunnels: Mutex::default(),
        }
    }
}

struct SendPacket {
    target: Vec<u8>,
    data: Vec<u8>,
    sent: oneshot::Sender<()>,
}

type Packet = (Option<SocketAddr>, Vec<u8>);
type ReplyMap = HashMap<Option<SocketAddr>, mpsc::Sender<Packet>>;
type Peers = Arc<Mutex<ReplyMap>>;

fn reply_queue(peers: &ReplyMap, sender: Option<SocketAddr>) -> Option<&mpsc::Sender<Packet>> {
    // Domain associations own a private tunnel and accept any resolved address.
    if let Some(queue) = peers.get(&sender).or_else(|| peers.get(&None)) {
        return Some(queue);
    }
    let Some(sender) = sender else {
        return if peers.len() == 1 {
            peers.values().next()
        } else {
            None
        };
    };
    // Unsolicited Fullcone data belongs to the endpoint. Use one stable accounting
    // owner among the live targets of this family, preserving the actual sender.
    peers
        .iter()
        .filter(|(peer, _)| peer.is_some_and(|p| same_reply_family(p, sender)))
        .min_by_key(|(peer, _)| *peer)
        .map(|(_, queue)| queue)
}

#[derive(Default)]
struct Tunnel {
    tx: OnceCell<mpsc::Sender<SendPacket>>,
    peers: Peers,
    owner: Option<(Weak<Pool>, Key)>,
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

impl Pool {
    fn tunnel(self: &Arc<Self>, flow: &Flow) -> (Arc<Tunnel>, [u8; 8]) {
        let key = Key {
            inbound: flow.inbound.clone(),
            user: flow.user,
            source: flow.source,
        };
        let mut hash = Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC key");
        hash.update(&key.user.unwrap_or(usize::MAX).to_be_bytes());
        hash.update(key.source.to_string().as_bytes());
        hash.update(&[0]);
        hash.update(key.inbound.as_bytes());
        let mut global = [0; 8];
        global.copy_from_slice(&hash.finalize().into_bytes()[..8]);
        let mut tunnels = self.tunnels.lock().unwrap();
        let entry = tunnels.entry(key.clone()).or_default();
        if let Some(tunnel) = entry.upgrade() {
            return (tunnel, global);
        }
        let tunnel = Arc::new(Tunnel {
            owner: Some((Arc::downgrade(self), key)),
            tx: OnceCell::new(),
            peers: Peers::default(),
        });
        *entry = Arc::downgrade(&tunnel);
        (tunnel, global)
    }

    pub(super) async fn associate(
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
        // A resolver can return a different IP for each domain. Keep those replies unambiguous.
        let (tunnel, global) = if peer.is_some() {
            let (shared, id) = self.tunnel(&flow);
            (shared, Some(id))
        } else {
            (Arc::new(Tunnel::default()), None)
        };
        let tx = tunnel
            .tx
            .get_or_try_init(|| async {
                let stream = timeout(HANDSHAKE, node.fallback(node.dial().await?, None)).await??;
                let transport = Xudp::new(stream, node.id, node.seed.clone(), true);
                let (tx, rx) = mpsc::channel(64);
                let peers = tunnel.peers.clone();
                tokio::spawn(async move {
                    let _ = pump(transport, global, rx, &peers).await;
                    peers.lock().unwrap().clear();
                });
                Ok::<_, anyhow::Error>(tx)
            })
            .await?;
        let (reply, rx) = mpsc::channel(32);
        {
            let mut peers = tunnel.peers.lock().unwrap();
            ensure!(!tx.is_closed(), "XUDP tunnel closed");
            ensure!(!peers.contains_key(&peer), "duplicate XUDP destination");
            peers.insert(peer, reply);
        }
        Ok(Box::new(Session {
            tunnel,
            target,
            peer,
            rx,
            sender: None,
        }))
    }
}

async fn pump(
    mut transport: Xudp,
    global: Option<[u8; 8]>,
    mut rx: mpsc::Receiver<SendPacket>,
    peers: &Peers,
) -> Result<()> {
    loop {
        tokio::select! {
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
        self.tunnel.peers.lock().unwrap().remove(&self.peer);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_prefer_exact_targets_and_keep_families_separate() {
        let first = Some(SocketAddr::from(([192, 0, 2, 1], 53)));
        let second = Some(SocketAddr::from(([192, 0, 2, 2], 53)));
        let other = Some(SocketAddr::from(([192, 0, 2, 3], 53)));
        let v6 = Some(SocketAddr::from(([0u16; 8], 53)));
        let mut peers = ReplyMap::new();
        peers.insert(second, mpsc::channel(1).0);
        assert!(reply_queue(&peers, v6).is_none());
        assert!(
            reply_queue(&peers, None)
                .unwrap()
                .same_channel(&peers[&second])
        );
        peers.insert(first, mpsc::channel(1).0);
        peers.insert(v6, mpsc::channel(1).0);
        let mapped = Some("[::ffff:192.0.2.3]:53".parse().unwrap());
        assert!(reply_queue(&peers, mapped).is_none());
        assert!(reply_queue(&peers, None).is_none());
        assert!(
            reply_queue(&peers, second)
                .unwrap()
                .same_channel(&peers[&second])
        );
        assert!(
            reply_queue(&peers, other)
                .unwrap()
                .same_channel(&peers[&first])
        );
        peers.remove(&first);
        assert!(
            reply_queue(&peers, other)
                .unwrap()
                .same_channel(&peers[&second])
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
}
