//! Translate TUN traffic to device-bound Linux sockets, then restore the
//! original endpoints before passing a stream or datagram into the core.
use std::{
    future::pending,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use netstack_smoltcp::IpFilters;
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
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
}

enum Event {
    Packet(usize),
    Accept(TcpStream, SocketAddr),
    Datagram(SocketAddr, Vec<u8>),
}

impl Relay {
    async fn bind(config: &Config, ip: IpAddr) -> Result<Self> {
        let addr = SocketAddr::new(ip, 0);
        let device = Some(config.device.as_bytes());
        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind_device(device)?;
        socket.bind(addr)?;
        let tcp = socket.listen(1024)?;
        let tcp_addr = tcp.local_addr()?;
        let udp = if config.stack == Stack::System {
            let socket = UdpSocket::bind(addr).await?;
            socket.bind_device(device)?;
            Some(socket)
        } else {
            None
        };
        let udp_addr = udp.as_ref().map(|socket| socket.local_addr()).transpose()?;
        debug!(%tcp_addr, ?udp_addr, "TUN kernel relay bound");
        Ok(Self {
            tcp,
            tcp_addr,
            udp,
            udp_addr,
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
        let peer = table.peer(endpoints, create)?;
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
) -> Result<()> {
    let mut v4 = None;
    let mut v6 = None;
    for ip in config.addresses()? {
        let family = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if family.is_none() {
            *family = Some(
                Relay::bind(&config, ip)
                    .await
                    .with_context(|| format!("bind TUN relay on {ip}"))?,
            );
        }
    }
    let mtu = config.mtu;
    let mut tcp_map = Table::default();
    let mut udp_map = Table::default();
    let mut tcp = JoinSet::new();
    // Mixed returns a packet for the TUN. System sends through the UDP socket.
    let mut udp = calibox_transport::udp::Sessions::<Endpoints>::new(udp_session_limit(
        config.max_udp_sessions,
    ));
    if config.endpoint_independent_nat {
        udp.set_reply_peer(|key, peer| key.target = peer);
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
            Some(result) = tcp.join_next() => {
                let (peer, failed) = result?;
                tcp_map.close(peer);
                if failed { debug!("TUN TCP connection failed"); }
                continue;
            }
            (pair, reply) = udp.recv() => {
                if config.stack == Stack::Mixed || config.endpoint_independent_nat {
                    if let Ok(packet) = udp_packet(pair.target, pair.source, &reply) {
                        write_fragmented(&device, packet, mtu).await?;
                    }
                } else if let (Some(peer), Some(socket)) = (
                    udp_map.peer(pair, false), relay(pair.target).and_then(|r| r.udp.as_ref())
                ) && socket.send_to(&reply, peer).await.is_err() {
                    debug!("TUN UDP reply failed");
                }
                continue;
            }
            result = Relay::receive(v4.as_ref(), &mut buf4) => result?,
            result = Relay::receive(v6.as_ref(), &mut buf6) => result?,
        };
        match event {
            Event::Packet(n) => {
                ensure!(n > 0, "TUN device closed");
                let Some(bytes) = defragment(&buf[..n], &mut reassembler, Instant::now()) else {
                    continue;
                };
                let packet = match parse(&bytes, &filters, config.icmp) {
                    Some(Incoming::Tcp {
                        source,
                        target,
                        segment,
                    }) => {
                        let Some(socket) = relay(target) else {
                            continue;
                        };
                        let opening = segment.syn() && !segment.ack() && dispatcher.tcp_available();
                        let Some(pair) = translate(
                            &mut tcp_map,
                            socket.tcp_addr,
                            Endpoints { source, target },
                            opening,
                        ) else {
                            continue;
                        };
                        let mut header = segment.to_header();
                        header.source_port = pair.source.port();
                        header.destination_port = pair.target.port();
                        let mut packet = Vec::with_capacity(bytes.len());
                        packet_builder(pair.source, pair.target)?
                            .tcp_header(header)
                            .write(&mut packet, segment.payload())?;
                        packet
                    }
                    Some(Incoming::Udp {
                        source,
                        target,
                        data,
                    }) if config.stack == Stack::Mixed => {
                        dispatcher.udp(&mut udp, source, target, data.to_vec());
                        continue;
                    }
                    Some(Incoming::Udp {
                        source,
                        target,
                        data,
                    }) => {
                        let Some(local) = relay(target).and_then(|r| r.udp_addr) else {
                            continue;
                        };
                        let Some(pair) =
                            translate(&mut udp_map, local, Endpoints { source, target }, true)
                        else {
                            continue;
                        };
                        udp_packet(pair.source, pair.target, data)?
                    }
                    Some(Incoming::Icmp { reply }) => reply,
                    None => continue,
                };
                write_fragmented(&device, packet, mtu).await?;
            }
            Event::Accept(stream, peer) => {
                let Some(slot) = dispatcher.reserve_tcp() else {
                    continue;
                };
                let Some(pair) = tcp_map.accept(peer) else {
                    continue;
                };
                let dispatcher = dispatcher.clone();
                tcp.spawn(async move {
                    let result = dispatcher.tcp(slot, stream, pair.source, pair.target).await;
                    (peer, result.is_err())
                });
            }
            Event::Datagram(peer, data) => {
                if let Some(pair) = udp_map.original(peer) {
                    dispatcher.udp(&mut udp, pair.source, pair.target, data);
                }
            }
        }
    }
}
