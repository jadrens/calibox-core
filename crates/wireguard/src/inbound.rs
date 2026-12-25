use crate::{
    TICK,
    config::{self, InboundConfig},
    packet_buffer,
};
use anyhow::Result;
use boringtun::noise::{Packet, Tunn, TunnResult, handshake, rate_limiter::RateLimiter};
use calibox_transport::Handler;
use ipnet::IpNet;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

/// Handshakes per second, over all peers, before clients have to prove their address.
const HANDSHAKE_LIMIT: u64 = 100;
const MAX_DATAGRAM: usize = 65535;
/// How many messages without a packet to skip before other work gets a turn.
const MAX_READS: usize = 64;

struct Peer {
    config: config::Peer,
    tunnel: Tunn,
    /// Where the last valid message came from. Clients can move.
    endpoint: Option<SocketAddr>,
}

fn new_tunnel(private: &StaticSecret, peer: &config::Peer, index: usize) -> Tunn {
    Tunn::new(
        private.clone(),
        peer.public_key.public(),
        peer.preshared_key.as_ref().map(|key| key.0),
        (peer.persistent_keepalive > 0).then_some(peer.persistent_keepalive),
        index as u32,
        None,
    )
}

struct Buffers {
    datagram: Vec<u8>,
    packet: Vec<u8>,
}

struct Server {
    socket: UdpSocket,
    private: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    peers: Vec<Mutex<Peer>>,
    by_key: HashMap<[u8; 32], usize>,
    /// The longest prefix comes first.
    routes: Vec<(IpNet, usize)>,
    buffers: Mutex<Buffers>,
}

impl Server {
    fn new(socket: UdpSocket, config: &InboundConfig) -> Self {
        let private = config.private_key.secret();
        let public = PublicKey::from(&private);
        let peers = config.peers.iter().enumerate().map(|(i, peer)| {
            Mutex::new(Peer {
                tunnel: new_tunnel(&private, peer, i),
                config: peer.clone(),
                endpoint: None,
            })
        });
        let mut routes: Vec<_> = (config.peers.iter().enumerate())
            .flat_map(|(i, peer)| peer.allowed_ips.iter().map(move |net| (net.trunc(), i)))
            .collect();
        routes.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        Self {
            peers: peers.collect(),
            by_key: (config.peers.iter().enumerate())
                .map(|(i, peer)| (peer.public_key.0, i))
                .collect(),
            limiter: Arc::new(RateLimiter::new(&public, HANDSHAKE_LIMIT)),
            socket,
            private,
            public,
            routes,
            buffers: Mutex::new(Buffers {
                datagram: vec![0; MAX_DATAGRAM],
                packet: packet_buffer(MAX_DATAGRAM),
            }),
        }
    }

    fn peer_for(&self, ip: IpAddr) -> Option<usize> {
        self.routes
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, peer)| *peer)
    }

    /// UDP may drop packets, so a full socket buffer is not an error.
    fn send(&self, data: &[u8], to: SocketAddr) {
        if let Err(error) = self.socket.try_send_to(data, to) {
            tracing::debug!(%error, "WireGuard reply dropped");
        }
    }

    /// Handles one datagram. Returns the length of the IP packet written to `out`, if any.
    fn receive(
        &self,
        datagram: &[u8],
        from: SocketAddr,
        buf: &mut [u8],
        out: &mut [u8],
    ) -> Option<usize> {
        // Only these prove that the client is at this address now. The others can be replayed.
        let mut proves_address = false;
        let index = match self.limiter.verify_packet(Some(from.ip()), datagram, buf) {
            Ok(Packet::HandshakeInit(init)) => {
                let client =
                    handshake::parse_handshake_anon(&self.private, &self.public, &init).ok()?;
                *self.by_key.get(&client.peer_static_public)?
            }
            Ok(Packet::PacketCookieReply(p)) => (p.receiver_idx >> 8) as usize,
            Ok(Packet::HandshakeResponse(p)) => {
                proves_address = true;
                (p.receiver_idx >> 8) as usize
            }
            Ok(Packet::PacketData(p)) => {
                proves_address = true;
                (p.receiver_idx >> 8) as usize
            }
            Err(TunnResult::WriteToNetwork(cookie)) => {
                self.send(cookie, from);
                return None;
            }
            Err(_) => return None,
        };
        let peer = &mut *self.peers.get(index)?.lock();
        let mut result = peer.tunnel.decapsulate(Some(from.ip()), datagram, buf);
        if let TunnResult::Err(error) = result {
            tracing::debug!(?error, peer = index, "WireGuard message rejected");
            return None;
        }
        if proves_address {
            peer.endpoint = Some(from);
        }
        let (packet, source) = loop {
            match result {
                TunnResult::WriteToTunnelV4(packet, source) => break (packet, IpAddr::V4(source)),
                TunnResult::WriteToTunnelV6(packet, source) => break (packet, IpAddr::V6(source)),
                // Packets may have been waiting for this handshake.
                TunnResult::WriteToNetwork(reply) => self.send(reply, from),
                TunnResult::Done | TunnResult::Err(_) => return None,
            }
            result = peer.tunnel.decapsulate(None, &[], buf);
        };
        if self.peer_for(source) != Some(index) {
            tracing::debug!(%source, peer = index, "source address is not in allowed-ips");
            return None;
        }
        out.get_mut(..packet.len())?.copy_from_slice(packet);
        Some(packet.len())
    }

    async fn run_timers(&self) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut buf = packet_buffer(0);
        loop {
            tick.tick().await;
            self.limiter.reset_count();
            for (index, peer) in self.peers.iter().enumerate() {
                let peer = &mut *peer.lock();
                match peer.tunnel.update_timers(&mut buf) {
                    TunnResult::WriteToNetwork(data) => {
                        if let Some(to) = peer.endpoint {
                            self.send(data, to);
                        }
                    }
                    // The client has been away for long and has to connect again. The old state
                    // would stay expired even then.
                    TunnResult::Err(_) => {
                        peer.tunnel = new_tunnel(&self.private, &peer.config, index);
                        peer.endpoint = None;
                    }
                    _ => {}
                }
            }
        }
    }
}

impl Server {
    /// Returns the next packet for the stack, if one has already arrived.
    fn try_read(&self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let buffers = &mut *self.buffers.lock();
        for _ in 0..MAX_READS {
            let (len, from) = match self.socket.try_recv_from(&mut buffers.datagram) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                // Windows reports an unreachable client on the next receive.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(error) => return Err(error),
            };
            let datagram = &buffers.datagram[..len];
            if let Some(n) = self.receive(datagram, from, &mut buffers.packet, out) {
                return Ok(Some(n));
            }
        }
        Ok(None)
    }
}

/// The decrypted side of the server.
struct Device(Arc<Server>);

impl calibox_tun::PacketDevice for Device {
    async fn read_packet(&self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            self.0.socket.readable().await?;
            if let Some(n) = self.0.try_read(out)? {
                return Ok(n);
            }
        }
    }

    fn try_read_packet_vec(&self, out: &mut Vec<u8>) -> io::Result<Option<usize>> {
        self.0.try_read(out)
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        let server = &self.0;
        let mut buf = packet_buffer(packet.len());
        let message = Tunn::dst_address(packet)
            .and_then(|ip| server.peer_for(ip))
            .and_then(|index| {
                let peer = &mut *server.peers[index].lock();
                // Without an endpoint, there is nobody to start a handshake with.
                let to = peer.endpoint?;
                match peer.tunnel.encapsulate(packet, &mut buf) {
                    TunnResult::WriteToNetwork(data) => Some((data.len(), to)),
                    _ => None,
                }
            });
        if let Some((len, to)) = message
            && let Err(error) = server.socket.send_to(&buf[..len], to).await
        {
            tracing::debug!(%error, "WireGuard packet dropped");
        }
        Ok(packet.len())
    }
}

/// Binds the port, so that errors show up before the service starts.
pub fn prepare(
    listen: SocketAddr,
    inbound: String,
    config: InboundConfig,
    interface: Option<&str>,
    tcp_buffer: u32,
    relay_buffer: usize,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    config.check()?;
    let socket = calibox_transport::net::bind_udp_with_interface(listen, interface)?;
    calibox_transport::net::tune_udp_socket(&socket, 4 * 1024 * 1024);
    let server = Arc::new(Server::new(socket, &config));
    let stack = calibox_tun::Config {
        stack: calibox_tun::Stack::Smoltcp,
        mtu: config.mtu,
        forward_icmp: config.forward_icmp.clone(),
        endpoint_independent_nat: config.endpoint_independent_nat,
        tcp_buffer_size: Some(tcp_buffer),
        relay_buffer_size: Some(relay_buffer),
        ..Default::default()
    };
    Ok(async move {
        tokio::select! {
            result = calibox_tun::run_device(Device(server.clone()), stack, inbound, handler) => result,
            () = server.run_timers() => unreachable!("the timers never stop"),
        }
    })
}
