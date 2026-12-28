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
    async fn relay_tcp(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        self.engine.relay_tcp(client, flow, reply).await
    }
    async fn relay_tcp_with_prefix(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        self.engine
            .relay_tcp_with_prefix(client, flow, prefix, reply)
            .await
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
        self.engine.direct_tcp(stream)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<tokio::net::TcpStream>> {
        self.engine
            .relay_direct_tcp(client, flow, prefix, reply, meter)
            .await
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp_observed(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
        on_dial: &(dyn Fn(bool) + Sync),
    ) -> Result<Option<tokio::net::TcpStream>> {
        self.engine
            .relay_direct_tcp_observed(client, flow, prefix, reply, meter, on_dial)
            .await
    }
    fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
        Some(Arc::new(Self {
            endpoint: Some(id),
            engine: self.engine.clone(),
            mappings: self.mappings.clone(),
        }))
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        self.engine.associate_udp(flow, Some(self)).await
    }
    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        self.engine.exchange(flow, payload).await
    }
    async fn path(&self, flow: &Flow, network: &'static str) -> calibox_transport::Path {
        self.engine.path(flow, network).await
    }
    async fn count_packets(
        &self,
        flow: Flow,
        network: &'static str,
    ) -> Result<Option<Box<dyn calibox_transport::PacketCount>>> {
        self.engine.count_packets(flow, network).await
    }
    async fn open_packets(
        &self,
        flow: Flow,
        deliver: calibox_transport::Deliver,
    ) -> Result<Option<Box<dyn calibox_transport::PacketFlow>>> {
        self.engine.open_packets(flow, deliver).await
    }
    async fn ping_icmp(
        &self,
        flow: Flow,
        echo: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        self.engine.ping_icmp(flow, echo).await
    }
    fn has_tunnels(&self) -> bool {
        self.engine.has_tunnels()
    }
    fn wants_ingress(&self) -> bool {
        self.engine.wants_ingress()
    }
    fn on_network_changed(&self) {
        self.engine.on_network_changed();
    }
}

#[derive(Clone, Hash, Eq, PartialEq)]
enum Source {
    Local(String, Option<usize>, SocketAddr),
    Tunnel(String, usize, [u8; 8]),
}
type Key = (Source, bool, calibox_transport::net::BindOptions);
type Packet = (SocketAddr, Vec<u8>);
type Peers = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>>;

#[derive(Clone)]
pub struct Mappings {
    table: Arc<Mutex<HashMap<Key, Binding>>>,
    channel_capacity: usize,
    max_bindings: usize,
    idle_ttl: std::time::Duration,
}

impl Default for Mappings {
    fn default() -> Self {
        Self::with_tuning(32, 2048, std::time::Duration::from_secs(60))
    }
}

struct Binding {
    socket: Arc<UdpSocket>,
    peers: Peers,
    pump: JoinHandle<()>,
    expiry: Option<JoinHandle<()>>,
}

impl Binding {
    fn new(v4: bool, bind: &calibox_transport::net::BindOptions) -> Result<Self> {
        let socket = Arc::new(UdpSocket::from_std(
            calibox_transport::net::udp_socket_with_bind(v4, bind)?,
        )?);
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
    let mut consecutive_errors = 0usize;
    loop {
        match calibox_transport::udp::recv_from(&socket).await {
            Ok((packet, sender)) => {
                consecutive_errors = 0;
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
            Err(error) => {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::HostUnreachable
                        | std::io::ErrorKind::NetworkUnreachable
                ) {
                    tracing::debug!(%error, "ignoring transient fullcone UDP recv error");
                    continue;
                }
                let fatal = matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::UnexpectedEof
                );
                consecutive_errors += 1;
                tracing::debug!(%error, consecutive_errors, "fullcone UDP recv error");
                if fatal || consecutive_errors >= 64 {
                    break;
                }
            }
        }
    }
    peers.lock().clear();
}

impl PacketHandler {
    pub fn direct(
        &self,
        flow: &Flow,
        target: SocketAddr,
        preserve_dest: bool,
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<Association> {
        let source = match self.endpoint {
            Some(id) => Source::Tunnel(
                flow.origin.client.inbound.clone(),
                flow.origin
                    .client
                    .user
                    .context("missing authenticated user")?,
                id,
            ),
            None => Source::Local(
                flow.origin.client.inbound.clone(),
                flow.origin.client.user,
                flow.origin.client.source,
            ),
        };
        self.mappings.associate(source, target, preserve_dest, bind)
    }
}

impl Mappings {
    pub fn with_tuning(
        channel_capacity: usize,
        max_bindings: usize,
        idle_ttl: std::time::Duration,
    ) -> Self {
        Self {
            table: Arc::default(),
            channel_capacity: channel_capacity.clamp(8, 4096),
            max_bindings,
            idle_ttl,
        }
    }

    pub fn clear(&self) {
        let mut table = self.table.lock();
        for (_, binding) in table.drain() {
            binding.peers.lock().clear();
        }
    }

    fn associate(
        &self,
        source: Source,
        target: SocketAddr,
        preserve_dest: bool,
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<Association> {
        let key = (source, target.is_ipv4(), bind.clone());
        let mut table = self.table.lock();
        if let Some(existing) = table.get(&key)
            && existing.pump.is_finished()
        {
            table.remove(&key);
        }
        if !table.contains_key(&key) && self.max_bindings > 0 && table.len() >= self.max_bindings {
            table.retain(|_, binding| {
                let keep = !binding.pump.is_finished() && !binding.peers.lock().is_empty();
                if !keep && let Some(task) = binding.expiry.take() {
                    task.abort();
                }
                keep
            });
            if table.len() >= self.max_bindings {
                return Err(std::io::Error::other(format!(
                    "fullcone UDP binding limit reached ({})",
                    self.max_bindings
                ))
                .into());
            }
        }
        let binding = match table.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Binding::new(key.1, bind)?)
            }
        };
        let (tx, rx) = mpsc::channel(self.channel_capacity);
        let mut peers = binding.peers.lock();
        ensure!(!binding.pump.is_finished(), "UDP receive loop stopped");
        if peers.contains_key(&target) {
            drop(peers);
            drop(table);
            let socket = UdpSocket::from_std(calibox_transport::net::udp_socket_with_bind(
                target.is_ipv4(),
                bind,
            )?)?;
            return Ok(Box::new(PrivateSession {
                socket,
                target,
                preserve_dest,
                peer: None,
            }));
        }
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
            preserve_dest,
        }))
    }
}

struct PrivateSession {
    socket: UdpSocket,
    target: SocketAddr,
    preserve_dest: bool,
    peer: Option<SocketAddr>,
}

#[async_trait::async_trait]
impl Datagram for PrivateSession {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        self.socket.send_to(&data, self.target).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (payload, sender) = calibox_transport::udp::recv_from(&self.socket).await?;
        self.peer = Some(sender);
        Ok(payload)
    }
    fn reply_peer(&self) -> Option<SocketAddr> {
        if self.preserve_dest && self.peer == Some(self.target) {
            None
        } else {
            self.peer
        }
    }
}

struct Session {
    mappings: Mappings,
    key: Key,
    target: SocketAddr,
    socket: Arc<UdpSocket>,
    rx: mpsc::Receiver<Packet>,
    peer: Option<SocketAddr>,
    preserve_dest: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut table = self.mappings.table.lock();
        if let Some(binding) = table.get(&self.key)
            && Arc::ptr_eq(&binding.socket, &self.socket)
        {
            let mut peers = binding.peers.lock();
            peers.remove(&self.target);
            if peers.is_empty() {
                let pump_alive = !binding.pump.is_finished();
                drop(peers);
                if pump_alive
                    && matches!(self.key.0, Source::Tunnel(..))
                    && self.mappings.max_bindings > 0
                    && table.len() <= self.mappings.max_bindings
                    && let Ok(handle) = tokio::runtime::Handle::try_current()
                {
                    // Keep the protected port briefly for an authenticated reconnect.
                    let key = self.key.clone();
                    let mappings = Arc::downgrade(&self.mappings.table);
                    let socket = Arc::downgrade(&self.socket);
                    let idle_ttl = self.mappings.idle_ttl;
                    let binding = table.get_mut(&key).unwrap();
                    if let Some(prev) = binding.expiry.take() {
                        prev.abort();
                    }
                    binding.expiry = Some(handle.spawn(async move {
                        tokio::time::sleep(idle_ttl).await;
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
        if self.preserve_dest && self.peer == Some(self.target) {
            None
        } else {
            self.peer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn global_id_reconnects_only_within_the_same_inbound_and_user() -> Result<()> {
        let mappings = Mappings::default();
        let default_bind = calibox_transport::net::BindOptions::default();
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let probe = async |name: &str, user, global| -> Result<SocketAddr> {
            let source = Source::Tunnel(name.into(), user, global);
            let mut session =
                mappings.associate(source, target.local_addr()?, false, &default_bind)?;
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
            let default_bind = calibox_transport::net::BindOptions::default();
            let source = "192.0.2.10:3067".parse()?;
            let a = UdpSocket::bind("127.0.0.1:0").await?;
            let b = UdpSocket::bind("127.0.0.1:0").await?;
            let c = UdpSocket::bind("127.0.0.1:0").await?;
            let mut first = mappings.associate(
                Source::Local("in".into(), None, source),
                a.local_addr()?,
                false,
                &default_bind,
            )?;
            let mut second = mappings.associate(
                Source::Local("in".into(), None, source),
                b.local_addr()?,
                false,
                &default_bind,
            )?;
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
            assert!(mappings.table.lock().is_empty());
            Ok(())
        })
        .await?
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn transient_icmp_udp_error_does_not_stop_fullcone_receive_loop() -> Result<()> {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let listen = socket.local_addr()?;
        let peers = Peers::default();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let (tx, mut rx) = mpsc::channel(4);
        peers.lock().insert(peer_sock.local_addr()?, tx);

        let pump = tokio::spawn(receive(socket.clone(), peers));

        // Sending to an unbound localhost port can enqueue ICMP Port Unreachable (ECONNREFUSED)
        // on Linux UDP sockets; subsequent valid packets must still arrive.
        let probe = UdpSocket::bind("127.0.0.1:0").await?;
        let closed_port = probe.local_addr()?;
        drop(probe);
        let _ = socket.send_to(b"unreachable", closed_port).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        peer_sock.send_to(b"after-icmp", listen).await?;
        let received = timeout(Duration::from_secs(2), rx.recv()).await?;
        pump.abort();
        assert_eq!(
            received,
            Some((peer_sock.local_addr()?, b"after-icmp".to_vec()))
        );
        Ok(())
    }

    #[tokio::test]
    async fn preserve_dest_hides_target_peer_and_duplicate_target_falls_back_to_private_socket()
    -> Result<()> {
        timeout(Duration::from_secs(3), async {
            let mappings = Mappings::default();
            let default_bind = calibox_transport::net::BindOptions::default();
            let source = "192.0.2.20:4000".parse()?;
            let target = UdpSocket::bind("127.0.0.1:0").await?;
            let third_party = UdpSocket::bind("127.0.0.1:0").await?;

            let mut first = mappings.associate(
                Source::Local("in".into(), None, source),
                target.local_addr()?,
                true,
                &default_bind,
            )?;
            first.send(vec![1]).await?;
            let mut buf = [0u8; 4];
            let (_, ext1) = target.recv_from(&mut buf).await?;
            target.send_to(&[2], ext1).await?;
            assert_eq!(first.recv().await?, [2]);
            // Same target with preserve_dest=true must preserve original destination (None).
            assert_eq!(first.reply_peer(), None);
            // Third-party peer still surfaces its real address.
            third_party.send_to(&[3], ext1).await?;
            assert_eq!(first.recv().await?, [3]);
            assert_eq!(first.reply_peer(), Some(third_party.local_addr()?));

            // Duplicate target on the same source falls back to a dedicated private socket.
            let mut dup = mappings.associate(
                Source::Local("in".into(), None, source),
                target.local_addr()?,
                true,
                &default_bind,
            )?;
            dup.send(vec![4]).await?;
            let (_, ext2) = target.recv_from(&mut buf).await?;
            assert_ne!(ext1, ext2);
            target.send_to(&[5], ext2).await?;
            assert_eq!(dup.recv().await?, [5]);
            assert_eq!(dup.reply_peer(), None);
            Ok(())
        })
        .await?
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fullcone_isolates_mappings_across_distinct_bind_addresses() -> Result<()> {
        let mappings = Mappings::default();
        let source = "192.0.2.30:5000".parse()?;
        let target_a = UdpSocket::bind("127.0.0.1:0").await?;
        let target_b = UdpSocket::bind("127.0.0.1:0").await?;

        let bind1 = calibox_transport::net::BindOptions::default()
            .with_ips(Some(std::net::Ipv4Addr::new(127, 0, 0, 1)), None);
        let bind2 = calibox_transport::net::BindOptions::default()
            .with_ips(Some(std::net::Ipv4Addr::new(127, 0, 0, 2)), None);

        let mut s1 = mappings.associate(
            Source::Local("in".into(), None, source),
            target_a.local_addr()?,
            false,
            &bind1,
        )?;
        let mut s2 = mappings.associate(
            Source::Local("in".into(), None, source),
            target_b.local_addr()?,
            false,
            &bind2,
        )?;
        s1.send(vec![0xaa]).await?;
        s2.send(vec![0xbb]).await?;

        let mut buf = [0u8; 4];
        let (_, peer1) = timeout(Duration::from_secs(2), target_a.recv_from(&mut buf)).await??;
        let (_, peer2) = timeout(Duration::from_secs(2), target_b.recv_from(&mut buf)).await??;
        assert_eq!(
            peer1.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            peer2.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2))
        );
        Ok(())
    }

    #[tokio::test]
    async fn zero_max_bindings_releases_tunnel_port_immediately_on_drop() -> Result<()> {
        let mappings = Mappings::with_tuning(64, 0, Duration::from_secs(30));
        let default_bind = calibox_transport::net::BindOptions::default();
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let session = mappings.associate(
            Source::Tunnel("in".into(), 0, [9; 8]),
            target.local_addr()?,
            false,
            &default_bind,
        )?;
        assert_eq!(mappings.table.lock().len(), 1);
        drop(session);
        assert!(mappings.table.lock().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn m9_max_bindings_enforced_sweeps_idle_and_removes_dead_pump_on_drop() -> Result<()> {
        let mappings = Mappings::with_tuning(32, 2, Duration::from_secs(60));
        let default_bind = calibox_transport::net::BindOptions::default();
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let target_addr = target.local_addr()?;

        // 1. Two active bindings fill max_bindings=2; a 3rd active binding fails with io::Error.
        let s1 = mappings.associate(
            Source::Local("in".into(), None, "192.0.2.1:1001".parse()?),
            target_addr,
            false,
            &default_bind,
        )?;
        let s2 = mappings.associate(
            Source::Local("in".into(), None, "192.0.2.1:1002".parse()?),
            target_addr,
            false,
            &default_bind,
        )?;
        let err = mappings
            .associate(
                Source::Local("in".into(), None, "192.0.2.1:1003".parse()?),
                target_addr,
                false,
                &default_bind,
            )
            .err()
            .expect("3rd binding must be rejected when max_bindings=2 is full");
        assert!(err.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(mappings.table.lock().len(), 2);
        drop(s1);
        drop(s2);
        assert!(mappings.table.lock().is_empty());

        // 2. Idle tunnel binding is swept (and its expiry task aborted) to make room for a new binding.
        let t1 = mappings.associate(
            Source::Tunnel("in".into(), 0, [1; 8]),
            target_addr,
            false,
            &default_bind,
        )?;
        let t2 = mappings.associate(
            Source::Tunnel("in".into(), 0, [2; 8]),
            target_addr,
            false,
            &default_bind,
        )?;
        drop(t1);
        // t1 is now idle (retained for idle_ttl with an expiry task).
        assert_eq!(mappings.table.lock().len(), 2);
        let t3 = mappings.associate(
            Source::Tunnel("in".into(), 0, [3; 8]),
            target_addr,
            false,
            &default_bind,
        )?;
        assert_eq!(mappings.table.lock().len(), 2);
        drop(t2);
        drop(t3);

        // 3. Dead pump on Tunnel session removes binding immediately on Drop instead of retaining 60s.
        let mappings2 = Mappings::with_tuning(32, 4, Duration::from_secs(60));
        let dead_sess = mappings2.associate(
            Source::Tunnel("in".into(), 0, [7; 8]),
            target_addr,
            false,
            &default_bind,
        )?;
        {
            let table = mappings2.table.lock();
            let binding = table.values().next().unwrap();
            binding.pump.abort();
        }
        // Wait for the aborted pump JoinHandle to report is_finished().
        for _ in 0..50 {
            if mappings2
                .table
                .lock()
                .values()
                .next()
                .is_some_and(|b| b.pump.is_finished())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        drop(dead_sess);
        assert!(
            mappings2.table.lock().is_empty(),
            "dead-pump tunnel binding must be removed immediately on Session drop"
        );
        Ok(())
    }

    #[tokio::test]
    async fn socks5_direct_udp_fullcone_delivers_alternate_port_reply_and_isolates_users()
    -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let reserve = || -> Result<u16> {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            Ok(l.local_addr()?.port())
        };
        let strict_port = reserve()?;
        let cone_port = reserve()?;
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"
config:
  data-dir: '{}'
dns:
  enable: false
users:
  - {{ name: alice, password: pw1 }}
  - {{ name: bob, password: pw2 }}
inbounds:
  - {{ name: socks-strict, type: socks5, listen: '127.0.0.1:{strict_port}' }}
  - name: socks-cone
    type: mixed
    listen: '127.0.0.1:{cone_port}'
    fullcone: true
    users:
      - {{ user: alice }}
      - {{ user: bob }}
route:
  - MATCH,DIRECT
"#,
            dir.path().display()
        );
        let cfg = calibox_config::Config::parse(&dir.path().join("config.yaml"), &yaml)?;
        let perf = cfg.perf.resolve();
        let engine = Arc::new(Engine::build(
            &cfg,
            Arc::new(crate::platform::Native),
            false,
            None,
        )?);
        let mut tasks = Vec::new();
        for inbound in &cfg.inbounds {
            let use_nat = inbound
                .node
                .option("fullcone")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let svc = calibox_inbound::Listener::new_with_perf(inbound, perf)?
                .start(crate::packet_handler(engine.clone(), use_nat))
                .await?;
            tasks.push(tokio::spawn(svc));
        }

        // Server receives on port A (e.g. 19283) and replies from port B (e.g. 19284).
        let recv_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let reply_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let recv_addr = recv_sock.local_addr()?;
        let reply_addr = reply_sock.local_addr()?;

        let open_udp = async |port: u16,
                              auth: Option<(&str, &str)>|
               -> Result<(tokio::net::TcpStream, SocketAddr)> {
            let mut ctrl = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            let mut r2 = [0u8; 2];
            if let Some((u, p)) = auth {
                ctrl.write_all(&[5, 1, 2]).await?;
                ctrl.read_exact(&mut r2).await?;
                assert_eq!(r2, [5, 2]);
                let mut frame = vec![1, u.len() as u8];
                frame.extend_from_slice(u.as_bytes());
                frame.push(p.len() as u8);
                frame.extend_from_slice(p.as_bytes());
                ctrl.write_all(&frame).await?;
                ctrl.read_exact(&mut r2).await?;
                assert_eq!(r2, [1, 0]);
            } else {
                ctrl.write_all(&[5, 1, 0]).await?;
                ctrl.read_exact(&mut r2).await?;
                assert_eq!(r2, [5, 0]);
            }
            ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut rep = [0u8; 10];
            ctrl.read_exact(&mut rep).await?;
            assert_eq!(rep[1], 0);
            let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
            Ok((ctrl, SocketAddr::from(([127, 0, 0, 1], relay_port))))
        };

        let build_dgram = |dst: SocketAddr, payload: &[u8]| -> Vec<u8> {
            let mut pkt = vec![0, 0, 0];
            calibox_transport::AddressFormat::SOCKS
                .put(&mut pkt, &dst.into())
                .unwrap();
            pkt.extend_from_slice(payload);
            pkt
        };

        // 1. Default fullcone=false: reply from alternate port B is dropped, same-port reply arrives.
        let (_strict_ctrl, strict_relay) = open_udp(strict_port, None).await?;
        let client_strict = UdpSocket::bind("127.0.0.1:0").await?;
        client_strict
            .send_to(&build_dgram(recv_addr, b"ping-strict"), strict_relay)
            .await?;
        let mut sbuf = [0u8; 64];
        let (n, strict_ext) =
            timeout(Duration::from_secs(2), recv_sock.recv_from(&mut sbuf)).await??;
        assert_eq!(&sbuf[..n], b"ping-strict");
        reply_sock.send_to(b"from-other-port", strict_ext).await?;
        assert!(
            timeout(
                Duration::from_millis(80),
                client_strict.recv_from(&mut sbuf)
            )
            .await
            .is_err(),
            "connected UDP socket must drop replies from a different source port when fullcone=false"
        );
        recv_sock.send_to(b"from-same-port", strict_ext).await?;
        let (n, _) = timeout(Duration::from_secs(2), client_strict.recv_from(&mut sbuf)).await??;
        assert_eq!(&sbuf[10..n], b"from-same-port");

        // 2. fullcone=true (even with top-level user account): reply from alternate port B arrives
        //    with port B encoded in the SOCKS5 UDP reply header, and distinct users get distinct ports.
        let (_cone_ctrl_a, cone_relay_a) = open_udp(cone_port, Some(("alice", "pw1"))).await?;
        let client_a = UdpSocket::bind("127.0.0.1:0").await?;
        client_a
            .send_to(&build_dgram(recv_addr, b"ping-cone"), cone_relay_a)
            .await?;
        let (n, ext_a) = timeout(Duration::from_secs(2), recv_sock.recv_from(&mut sbuf)).await??;
        assert_eq!(&sbuf[..n], b"ping-cone");
        reply_sock.send_to(b"pong-from-19284", ext_a).await?;
        let (n, _) = timeout(Duration::from_secs(2), client_a.recv_from(&mut sbuf)).await??;
        let expected_hdr = build_dgram(reply_addr, b"pong-from-19284");
        assert_eq!(&sbuf[..n], &expected_hdr[..]);

        let (_cone_ctrl_b, cone_relay_b) = open_udp(cone_port, Some(("bob", "pw2"))).await?;
        let client_b = UdpSocket::bind("127.0.0.1:0").await?;
        client_b
            .send_to(&build_dgram(recv_addr, b"ping-bob"), cone_relay_b)
            .await?;
        let (_, ext_b) = timeout(Duration::from_secs(2), recv_sock.recv_from(&mut sbuf)).await??;
        assert_ne!(
            ext_a, ext_b,
            "distinct authenticated users must not share a FullCone binding"
        );

        for t in tasks {
            t.abort();
        }
        Ok(())
    }
}
