//! Translate TUN traffic to device-bound Linux sockets, then restore the
//! original endpoints before passing a stream or datagram into the core.
use std::{
    future::pending,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use netstack_smoltcp::IpFilters;
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::interval,
};
use tracing::debug;

use super::{
    Config, Dispatcher, Endpoints, Incoming, PacketDevice, Stack, defragment, frag::Reassembler,
    nat::Table, packet_builder, parse, udp_packet, udp_session_limit, write_fragmented,
};

struct Relay {
    tcp: TcpListener,
    tcp_addr: SocketAddr,
    udp: Option<UdpSocket>,
    udp_addr: Option<SocketAddr>,
    peer_ip: Option<IpAddr>,
}

fn synthetic_peer_ip(net: IpNet) -> Option<IpAddr> {
    match net {
        IpNet::V4(v4) => match v4.prefix_len() {
            32 => None,
            31 => Some(IpAddr::V4(Ipv4Addr::from(u32::from(v4.addr()) ^ 1))),
            _ => {
                let network = u32::from(v4.network());
                let first = network + 1;
                let second = network + 2;
                let local = u32::from(v4.addr());
                Some(IpAddr::V4(Ipv4Addr::from(if local == first {
                    second
                } else {
                    first
                })))
            }
        },
        IpNet::V6(v6) => match v6.prefix_len() {
            128 => None,
            127 => Some(IpAddr::V6(Ipv6Addr::from(u128::from(v6.addr()) ^ 1))),
            _ => {
                let network = u128::from(v6.network());
                let first = network + 1;
                let second = network + 2;
                let local = u128::from(v6.addr());
                Some(IpAddr::V6(Ipv6Addr::from(if local == first {
                    second
                } else {
                    first
                })))
            }
        },
    }
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct UdpKey {
    endpoints: Endpoints,
    rewritten_peer: bool,
}

enum Event {
    Packet(usize),
    Accept(TcpStream, SocketAddr),
    Datagram(SocketAddr, Vec<u8>),
}

impl Relay {
    async fn bind(config: &Config, net: IpNet, inherited_fd: bool) -> Result<Self> {
        let ip = net.addr();
        let addr = SocketAddr::new(ip, 0);
        let device = (!inherited_fd).then_some(config.device.as_bytes());
        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(dev) = device {
            socket.bind_device(Some(dev))?;
        }
        socket.bind(addr)?;
        let tcp = socket.listen(1024)?;
        let tcp_addr = tcp.local_addr()?;
        let udp = if config.stack == Stack::System {
            let socket = UdpSocket::bind(addr).await?;
            if let Some(dev) = device {
                socket.bind_device(Some(dev))?;
            }
            Some(socket)
        } else {
            None
        };
        let udp_addr = udp.as_ref().map(|socket| socket.local_addr()).transpose()?;
        let peer_ip = if inherited_fd {
            let peer = synthetic_peer_ip(net);
            if peer.is_none() {
                tracing::warn!(
                    %net,
                    "inherited TUN uses host prefix; kernel relay replies require target routes into the TUN (use /30 or /126 for subnet peer)"
                );
            }
            peer
        } else {
            None
        };
        debug!(%tcp_addr, ?udp_addr, ?peer_ip, inherited_fd, "TUN kernel relay bound");
        Ok(Self {
            tcp,
            tcp_addr,
            udp,
            udp_addr,
            peer_ip,
        })
    }

    async fn receive(relay: Option<&Self>, buf: &mut [u8]) -> Result<Event> {
        let Some(relay) = relay else {
            return pending().await;
        };
        tokio::select! {
            result = calibox_transport::net::accept(&relay.tcp) => {
                let (stream, peer) = result?;
                Ok(Event::Accept(stream, peer))
            }
            result = async {
                let Some(socket) = &relay.udp else { return pending().await };
                let (n, peer) = socket.recv_from(buf).await?;
                Ok(Event::Datagram(peer, buf[..n].to_vec()))
            } => result,
        }
    }
}

fn translate(
    table: &mut Table,
    local: SocketAddr,
    peer_ip: Option<IpAddr>,
    endpoints: Endpoints,
    create: bool,
) -> Option<Endpoints> {
    if endpoints.source == local {
        let original = table.original(endpoints.target)?;
        Some(Endpoints {
            source: original.target,
            target: original.source,
        })
    } else {
        let peer = table.peer(endpoints, peer_ip, create)?;
        Some(Endpoints {
            source: peer,
            target: local,
        })
    }
}

pub(super) async fn run(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    inherited_fd: bool,
) -> Result<()> {
    let mut v4 = None;
    let mut v6 = None;
    for net in config.validated_nets()? {
        let ip = net.addr();
        let family = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if family.is_none() {
            *family = Some(
                Relay::bind(&config, net, inherited_fd)
                    .await
                    .with_context(|| format!("bind TUN relay on {ip}"))?,
            );
        }
    }
    let mtu = config.mtu;
    let mut tcp_map = Table::default();
    let mut udp_map = Table::default();
    let mut tcp = JoinSet::new();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<SocketAddr>();
    let (icmp_tx, mut icmp_rx) = mpsc::channel::<Vec<u8>>(dispatcher.icmp_concurrency());
    // Mixed returns a packet for the TUN. System sends through the UDP socket
    // unless EIM rewrote the reply source to a third-party peer.
    let mut udp =
        calibox_transport::udp::Sessions::<UdpKey>::new(udp_session_limit(config.max_udp_sessions));
    if config.endpoint_independent_nat {
        udp.set_reply_peer(|key, peer| {
            key.endpoints.target = peer;
            key.rewritten_peer = true;
        });
    }
    let mut reassembler = Reassembler::default();
    let mut tick = interval(Duration::from_secs(10));
    let filters = IpFilters::with_non_broadcast();
    let buf_len = usize::from(mtu).max(1500) + 64;
    let mut buf = vec![0; buf_len];
    let mut buf4 = vec![0; 65535];
    let mut buf6 = vec![0; 65535];
    let relay = |ip: SocketAddr| {
        if ip.is_ipv4() {
            v4.as_ref()
        } else {
            v6.as_ref()
        }
    };
    loop {
        let event = tokio::select! {
            _ = tick.tick() => {
                let now = Instant::now();
                tcp_map.expire(now);
                udp_map.expire(now);
                reassembler.expire(now);
                continue;
            }
            result = device.read_packet(&mut buf) => Event::Packet(result.context("read TUN packet")?),
            Some(peer) = closed_rx.recv() => {
                tcp_map.close(peer);
                continue;
            }
            Some(result) = tcp.join_next() => {
                match result {
                    Ok(failed) => {
                        if failed { debug!("TUN TCP connection failed"); }
                    }
                    Err(err) => tracing::warn!(%err, "TUN TCP task panicked"),
                }
                continue;
            }
            (key, reply) = udp.recv() => {
                let pair = key.endpoints;
                if config.stack == Stack::Mixed || key.rewritten_peer {
                    if let Ok(packet) = udp_packet(pair.target, pair.source, &reply)
                        && let Err(error) = write_fragmented(&device, packet, mtu).await
                    {
                        debug!(%error, "TUN UDP reply write failed");
                    }
                } else if let (Some(peer), Some(socket)) = (
                    udp_map.peer(pair, None, false), relay(pair.target).and_then(|r| r.udp.as_ref())
                ) && socket.send_to(&reply, peer).await.is_err() {
                    debug!("TUN UDP reply failed");
                }
                continue;
            }
            Some(packet) = icmp_rx.recv() => {
                if let Err(error) = write_fragmented(&device, packet, mtu).await {
                    debug!(%error, "TUN ICMP reply write failed");
                }
                continue;
            }
            result = Relay::receive(v4.as_ref(), &mut buf4) => match result {
                Ok(event) => event,
                Err(error) => {
                    debug!(%error, "TUN v4 kernel relay receive failed");
                    continue;
                }
            },
            result = Relay::receive(v6.as_ref(), &mut buf6) => match result {
                Ok(event) => event,
                Err(error) => {
                    debug!(%error, "TUN v6 kernel relay receive failed");
                    continue;
                }
            },
        };
        match event {
            Event::Packet(n) => {
                ensure!(n > 0, "TUN device closed");
                let Some(bytes) = defragment(&buf[..n], &mut reassembler) else {
                    continue;
                };
                let packet = match parse(&bytes, &filters, &config.forward_icmp) {
                    Some(Incoming::Tcp {
                        source,
                        target,
                        dscp,
                        segment,
                    }) => {
                        let Some(socket) = relay(target) else {
                            continue;
                        };
                        let endpoints = Endpoints { source, target };
                        let opening = segment.syn() && !segment.ack();
                        if opening {
                            if !dispatcher.tcp_available() {
                                continue;
                            }
                            if config.max_tcp_sessions > 0
                                && !tcp_map.has_opening(endpoints)
                                && tcp_map.len() >= config.max_tcp_sessions
                            {
                                tcp_map.expire(Instant::now());
                                if tcp_map.len() >= config.max_tcp_sessions {
                                    dispatcher.report_overflow();
                                    continue;
                                }
                            }
                        }
                        let Some(pair) = translate(
                            &mut tcp_map,
                            socket.tcp_addr,
                            socket.peer_ip,
                            endpoints,
                            opening,
                        ) else {
                            continue;
                        };
                        if opening {
                            tcp_map.set_dscp(pair.source, dscp);
                        }
                        let mut header = segment.to_header();
                        header.source_port = pair.source.port();
                        header.destination_port = pair.target.port();
                        let mut packet = Vec::with_capacity(bytes.len());
                        match packet_builder(pair.source, pair.target) {
                            Ok(builder) => {
                                if let Err(error) = builder
                                    .tcp_header(header)
                                    .write(&mut packet, segment.payload())
                                {
                                    debug!(%error, "TUN TCP packet build failed");
                                    continue;
                                }
                            }
                            Err(error) => {
                                debug!(%error, "TUN TCP packet endpoint mismatch");
                                continue;
                            }
                        }
                        packet
                    }
                    Some(Incoming::Udp {
                        source,
                        target,
                        dscp,
                        data,
                    }) if config.stack == Stack::Mixed => {
                        dispatcher.udp_with_key(
                            &mut udp,
                            UdpKey {
                                endpoints: Endpoints { source, target },
                                rewritten_peer: false,
                            },
                            source,
                            target,
                            Some(dscp),
                            data.to_vec(),
                        );
                        continue;
                    }
                    Some(Incoming::Udp {
                        source,
                        target,
                        dscp,
                        data,
                    }) => {
                        let Some(relay_entry) = relay(target) else {
                            continue;
                        };
                        let Some(local) = relay_entry.udp_addr else {
                            continue;
                        };
                        let Some(pair) = translate(
                            &mut udp_map,
                            local,
                            relay_entry.peer_ip,
                            Endpoints { source, target },
                            true,
                        ) else {
                            continue;
                        };
                        udp_map.set_dscp(pair.source, dscp);
                        match udp_packet(pair.source, pair.target, data) {
                            Ok(pkt) => pkt,
                            Err(error) => {
                                debug!(%error, "TUN UDP packet build failed");
                                continue;
                            }
                        }
                    }
                    Some(Incoming::IcmpLocal { reply }) => reply,
                    Some(Incoming::IcmpForward {
                        source,
                        target,
                        id,
                        seq,
                        data,
                        interface,
                    }) => {
                        dispatcher.icmp_forward(
                            &icmp_tx,
                            source,
                            target,
                            id,
                            seq,
                            data.to_vec(),
                            interface,
                        );
                        continue;
                    }
                    None => continue,
                };
                if let Err(error) = write_fragmented(&device, packet, mtu).await {
                    debug!(%error, "TUN packet write failed");
                }
            }
            Event::Accept(stream, peer) => {
                let Some(slot) = dispatcher.reserve_tcp() else {
                    continue;
                };
                let Some(pair) = tcp_map.accept(peer) else {
                    continue;
                };
                let dscp = tcp_map.dscp(peer);
                let dispatcher = dispatcher.clone();
                let guard = TcpSlotGuard {
                    peer,
                    closed_tx: closed_tx.clone(),
                };
                tcp.spawn(async move {
                    let _guard = guard;
                    let result = dispatcher
                        .tcp_direct(slot, stream, pair.source, pair.target, dscp)
                        .await;
                    result.is_err()
                });
            }
            Event::Datagram(peer, data) => {
                if let Some(pair) = udp_map.original(peer) {
                    let dscp = udp_map.dscp(peer);
                    dispatcher.udp_with_key(
                        &mut udp,
                        UdpKey {
                            endpoints: pair,
                            rewritten_peer: false,
                        },
                        pair.source,
                        pair.target,
                        dscp,
                        data,
                    );
                }
            }
        }
    }
}

struct TcpSlotGuard {
    peer: SocketAddr,
    closed_tx: mpsc::UnboundedSender<SocketAddr>,
}

impl Drop for TcpSlotGuard {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(self.peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn panicked_tcp_task_still_closes_nat_slot() {
        let mut table = Table::default();
        let endpoints = Endpoints {
            source: "172.19.0.1:41000".parse().unwrap(),
            target: "198.18.0.1:443".parse().unwrap(),
        };
        let local = "172.19.0.1:50000".parse().unwrap();
        let mapped = translate(&mut table, local, None, endpoints, true).unwrap();
        let peer = mapped.source;
        assert!(table.accept(peer).is_some());

        let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            let _guard = TcpSlotGuard { peer, closed_tx };
            panic!("simulated tcp task panic");
        });
        assert!(handle.await.is_err());
        let closed_peer = closed_rx.recv().await.unwrap();
        assert_eq!(closed_peer, peer);
        table.close(closed_peer);
        // After closing, an immediate idle expiry removes the slot cleanly.
        table.expire(Instant::now() + Duration::from_secs(120));
        assert!(table.accept(peer).is_none());
    }

    #[test]
    fn synthetic_peer_ip_selects_on_link_peer_for_subnets() {
        let case = |cidr: &str| synthetic_peer_ip(cidr.parse().unwrap());
        assert_eq!(case("172.19.0.1/30"), Some("172.19.0.2".parse().unwrap()));
        assert_eq!(case("172.19.0.2/30"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.0/31"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.1/31"), Some("172.19.0.0".parse().unwrap()));
        assert_eq!(case("172.19.0.10/24"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.1/24"), Some("172.19.0.2".parse().unwrap()));
        assert_eq!(case("172.19.0.1/32"), None);

        assert_eq!(
            case("fdfe:dcba:9876::1/126"),
            Some("fdfe:dcba:9876::2".parse().unwrap())
        );
        assert_eq!(
            case("fdfe:dcba:9876::2/126"),
            Some("fdfe:dcba:9876::1".parse().unwrap())
        );
        assert_eq!(
            case("fdfe:dcba:9876::0/127"),
            Some("fdfe:dcba:9876::1".parse().unwrap())
        );
        assert_eq!(
            case("fdfe:dcba:9876::1/127"),
            Some("fdfe:dcba:9876::0".parse().unwrap())
        );
        assert_eq!(
            case("fdfe:dcba:9876::10/64"),
            Some("fdfe:dcba:9876::1".parse().unwrap())
        );
        assert_eq!(
            case("fdfe:dcba:9876::1/64"),
            Some("fdfe:dcba:9876::2".parse().unwrap())
        );
        assert_eq!(case("fdfe:dcba:9876::1/128"), None);
    }

    #[test]
    fn translate_with_fixed_peer_ip_round_trips_including_peer_dns() {
        let mut table = Table::default();
        let local: SocketAddr = "172.19.0.1:50000".parse().unwrap();
        let peer_ip: IpAddr = "172.19.0.2".parse().unwrap();

        let dns_flow = Endpoints {
            source: "172.19.0.1:41000".parse().unwrap(),
            target: "172.19.0.2:53".parse().unwrap(),
        };
        let https_flow = Endpoints {
            source: "172.19.0.1:41001".parse().unwrap(),
            target: "1.1.1.1:443".parse().unwrap(),
        };

        let out_dns = translate(&mut table, local, Some(peer_ip), dns_flow, true).unwrap();
        let out_https = translate(&mut table, local, Some(peer_ip), https_flow, true).unwrap();
        assert_eq!(out_dns.source.ip(), peer_ip);
        assert_eq!(out_dns.target, local);
        assert_eq!(out_https.source.ip(), peer_ip);
        assert_eq!(out_https.target, local);
        assert_ne!(out_dns.source.port(), out_https.source.port());

        let reply_dns = translate(
            &mut table,
            local,
            Some(peer_ip),
            Endpoints {
                source: local,
                target: out_dns.source,
            },
            false,
        )
        .unwrap();
        assert_eq!(reply_dns.source, dns_flow.target);
        assert_eq!(reply_dns.target, dns_flow.source);

        let reply_https = translate(
            &mut table,
            local,
            Some(peer_ip),
            Endpoints {
                source: local,
                target: out_https.source,
            },
            false,
        )
        .unwrap();
        assert_eq!(reply_https.source, https_flow.target);
        assert_eq!(reply_https.target, https_flow.source);
    }
}
