//! One protected DIRECT UDP socket per local or authenticated source and address family.
//! Route and account each destination separately before sharing the socket.
use crate::engine::Engine;
use anyhow::{Context, Result, ensure};
use calibox_transport::{
    Flow, Handler, Stream, TcpSession,
    udp::{Association, Datagram, same_reply_family},
};
use parking_lot::Mutex;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};

#[derive(Clone)]
pub struct PacketHandler {
    pub endpoint: Option<[u8; 8]>,
    pub engine: Arc<Engine>,
    pub mappings: Mappings,
}

#[async_trait::async_trait]
impl Handler for PacketHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.engine.connect(flow).await
    }
    async fn open_tcp(&self, flow: Flow) -> Result<TcpSession> {
        self.engine.open_tcp(flow).await
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        self.engine.associate_udp(flow, Some(self)).await
    }
    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        self.engine.exchange(flow, payload).await
    }
}

#[derive(Clone, Hash, Eq, PartialEq)]
enum Source {
    Local(SocketAddr),
    Tunnel(String, usize, [u8; 8]),
}
type Key = (Source, bool);
type Packet = (SocketAddr, Vec<u8>);
type Peers = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>>;

#[derive(Default, Clone)]
pub struct Mappings(Arc<Mutex<HashMap<Key, Binding>>>);

struct Binding {
    socket: Arc<UdpSocket>,
    peers: Peers,
    pump: JoinHandle<()>,
    expiry: Option<JoinHandle<()>>,
}

impl Binding {
    fn new(v4: bool) -> Result<Self> {
        let address = if v4 { "0.0.0.0:0" } else { "[::]:0" };
        let socket = Arc::new(UdpSocket::from_std(calibox_transport::net::udp_socket(
            address,
        )?)?);
        let peers = Peers::default();
        let pump = tokio::spawn(receive(socket.clone(), peers.clone()));
        Ok(Self {
            socket,
            peers,
            pump,
            expiry: None,
        })
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        self.pump.abort();
        if let Some(task) = self.expiry.take() {
            task.abort();
        }
    }
}

async fn receive(socket: Arc<UdpSocket>, peers: Peers) {
    while let Ok((packet, sender)) = calibox_transport::udp::recv_from(&socket).await {
        let peers = peers.lock();
        // Previously unseen senders belong to the same internal endpoint.
        // Match XUDP's accounting owner for unsolicited packets in this family.
        let destination = peers.get(&sender).or_else(|| {
            peers
                .iter()
                .filter(|(target, _)| same_reply_family(**target, sender))
                .min_by_key(|(target, _)| *target)
                .map(|(_, tx)| tx)
        });
        if let Some(tx) = destination {
            let _ = tx.try_send((sender, packet));
        }
    }
    peers.lock().clear();
}

impl PacketHandler {
    pub fn direct(&self, flow: &Flow, target: SocketAddr) -> Result<Association> {
        let source = match self.endpoint {
            Some(id) => Source::Tunnel(
                flow.inbound.clone(),
                flow.user.context("missing authenticated user")?,
                id,
            ),
            None => Source::Local(flow.source),
        };
        self.mappings.associate(source, target)
    }
}

impl Mappings {
    fn associate(&self, source: Source, target: SocketAddr) -> Result<Association> {
        let key = (source, target.is_ipv4());
        let mut table = self.0.lock();
        let binding = match table.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(Binding::new(key.1)?),
        };
        let (tx, rx) = mpsc::channel(32);
        let mut peers = binding.peers.lock();
        ensure!(!binding.pump.is_finished(), "UDP receive loop stopped");
        ensure!(!peers.contains_key(&target), "duplicate UDP target");
        if let Some(task) = binding.expiry.take() {
            task.abort();
        }
        peers.insert(target, tx);
        Ok(Box::new(Session {
            mappings: self.clone(),
            key,
            target,
            socket: binding.socket.clone(),
            rx,
            peer: None,
        }))
    }
}

struct Session {
    mappings: Mappings,
    key: Key,
    target: SocketAddr,
    socket: Arc<UdpSocket>,
    rx: mpsc::Receiver<Packet>,
    peer: Option<SocketAddr>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut table = self.mappings.0.lock();
        if let Some(binding) = table.get(&self.key)
            && Arc::ptr_eq(&binding.socket, &self.socket)
        {
            let mut peers = binding.peers.lock();
            peers.remove(&self.target);
            if peers.is_empty() {
                drop(peers);
                if matches!(self.key.0, Source::Tunnel(..)) && table.len() <= 2048 {
                    // Keep the protected port briefly for an authenticated reconnect.
                    let key = self.key.clone();
                    let mappings = Arc::downgrade(&self.mappings.0);
                    let socket = Arc::downgrade(&self.socket);
                    let binding = table.get_mut(&key).unwrap();
                    binding.expiry = Some(tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        if let Some(mappings) = mappings.upgrade() {
                            let mut table = mappings.lock();
                            if let Some(binding) = table.get(&key)
                                && socket.ptr_eq(&Arc::downgrade(&binding.socket))
                                && binding.peers.lock().is_empty()
                            {
                                table.remove(&key);
                            }
                        }
                    }));
                } else {
                    table.remove(&self.key);
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl Datagram for Session {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        self.socket.send_to(&data, self.target).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (sender, payload) = self.rx.recv().await.context("UDP binding closed")?;
        self.peer = Some(sender);
        Ok(payload)
    }
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.peer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn global_id_reconnects_only_within_the_same_inbound_and_user() -> Result<()> {
        let mappings = Mappings::default();
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let probe = async |name: &str, user, global| -> Result<SocketAddr> {
            let source = Source::Tunnel(name.into(), user, global);
            let mut session = mappings.associate(source, target.local_addr()?)?;
            session.send(vec![1]).await?;
            Ok(timeout(Duration::from_secs(2), target.recv_from(&mut [0]))
                .await??
                .1)
        };
        let external = probe("a", 0, [1; 8]).await?;
        assert_eq!(probe("a", 0, [1; 8]).await?, external);
        assert_ne!(probe("b", 0, [1; 8]).await?, external);
        assert_ne!(probe("a", 1, [1; 8]).await?, external);
        assert_ne!(probe("a", 0, [2; 8]).await?, external);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dual_stack_socket_keeps_mapped_replies_out_of_ipv6_sessions() -> Result<()> {
        let socket = Arc::new(UdpSocket::bind("[::]:0").await?);
        let port = socket.local_addr()?.port();
        let peers = Peers::default();
        let (tx, mut rx) = mpsc::channel(2);
        peers.lock().insert("[2001:db8::1]:53".parse()?, tx);
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await?;
        let ipv6 = UdpSocket::bind("[::1]:0").await?;
        // Queue both datagrams before starting the pump so the order is fixed.
        ipv4.send_to(&[4], ("127.0.0.1", port)).await?;
        ipv6.send_to(&[6], ("::1", port)).await?;
        let pump = tokio::spawn(receive(socket, peers));
        let packet = timeout(Duration::from_secs(2), rx.recv()).await?;
        pump.abort();
        assert_eq!(packet, Some((ipv6.local_addr()?, vec![6])));
        Ok(())
    }

    #[tokio::test]
    async fn shares_port_accepts_new_peer_and_releases_last_mapping() -> Result<()> {
        timeout(Duration::from_secs(3), async {
            let mappings = Mappings::default();
            let source = "192.0.2.10:3067".parse()?;
            let a = UdpSocket::bind("127.0.0.1:0").await?;
            let b = UdpSocket::bind("127.0.0.1:0").await?;
            let c = UdpSocket::bind("127.0.0.1:0").await?;
            let mut first = mappings.associate(Source::Local(source), a.local_addr()?)?;
            let mut second = mappings.associate(Source::Local(source), b.local_addr()?)?;
            first.send(vec![1]).await?;
            second.send(vec![2]).await?;
            let mut buf = [0; 1];
            let (_, external) = a.recv_from(&mut buf).await?;
            assert_eq!(b.recv_from(&mut buf).await?.1, external);
            b.send_to(&[3], external).await?;
            assert_eq!(second.recv().await?, [3]);
            assert_eq!(second.reply_peer(), Some(b.local_addr()?));
            c.send_to(&[5], external).await?;
            let owner = if a.local_addr()? < b.local_addr()? {
                &mut first
            } else {
                &mut second
            };
            assert_eq!(owner.recv().await?, [5]);
            assert_eq!(owner.reply_peer(), Some(c.local_addr()?));
            drop(second);
            c.send_to(&[4], external).await?;
            assert_eq!(first.recv().await?, [4]);
            assert_eq!(first.reply_peer(), Some(c.local_addr()?));
            drop(first);
            assert!(mappings.0.lock().is_empty());
            Ok(())
        })
        .await?
    }
}
