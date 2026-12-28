//! Translate TUN traffic to kernel TCP/UDP sockets, then restore the original
//! endpoints before passing a stream or datagram into the core.
use std::{
    future::pending,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::interval,
};
use tracing::debug;

use super::{
    Config, Dispatcher, Endpoints, Incoming, MAX_PACKET_BATCH, PacketDevice, Stack, defragment,
    frag::Reassembler,
    may_be_fragmented,
    nat::{SYN_TIMEOUT, Table},
    packet_builder, parse,
    passing::{self, Passing},
    udp_packet, udp_session_limit, write_fragmented, write_slice,
};

#[derive(Clone, Copy)]
pub(crate) enum SystemMode {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Linux { inherited_fd: bool },
    #[cfg(target_os = "windows")]
    Windows { if_index: Option<u32> },
}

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

/// Derives the synthetic peer IP for a TUN CIDR, including `/32` and `/128` host prefixes
/// where the caller installs an explicit on-link host route into the TUN interface.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn peer_ip_for_net(net: IpNet) -> Result<IpAddr> {
    if let Some(ip) = synthetic_peer_ip(net) {
        return Ok(ip);
    }
    let usable_v4 = |a: Ipv4Addr| {
        !a.is_unspecified() && !a.is_loopback() && !a.is_multicast() && !a.is_broadcast()
    };
    let usable_v6 = |a: Ipv6Addr| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast();
    match net {
        IpNet::V4(v4) => {
            let raw = u32::from(v4.addr());
            let ip = raw
                .checked_add(1)
                .map(Ipv4Addr::from)
                .filter(|&a| usable_v4(a))
                .or_else(|| {
                    raw.checked_sub(1)
                        .map(Ipv4Addr::from)
                        .filter(|&a| usable_v4(a))
                })
                .ok_or_else(|| anyhow::anyhow!("cannot derive synthetic peer IP for {net}"))?;
            Ok(IpAddr::V4(ip))
        }
        IpNet::V6(v6) => {
            let raw = u128::from(v6.addr());
            let ip = raw
                .checked_add(1)
                .map(Ipv6Addr::from)
                .filter(|&a| usable_v6(a))
                .or_else(|| {
                    raw.checked_sub(1)
                        .map(Ipv6Addr::from)
                        .filter(|&a| usable_v6(a))
                })
                .ok_or_else(|| anyhow::anyhow!("cannot derive synthetic peer IP for {net}"))?;
            Ok(IpAddr::V6(ip))
        }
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
    Passing(passing::Event),
}

#[cfg(target_os = "windows")]
fn set_exclusive_addruse(raw: std::os::windows::io::RawSocket) -> std::io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt};
    let val: i32 = 1;
    // SAFETY: `raw` is a valid unbound Winsock handle and `val` is a 4-byte integer.
    let rc = unsafe {
        setsockopt(
            raw as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            std::ptr::from_ref(&val).cast(),
            size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
async fn bind_with_dad_retry<F>(mut op: F) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
{
    use windows_sys::Win32::Networking::WinSock::WSAEADDRNOTAVAIL;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(err)
                if err.raw_os_error() == Some(WSAEADDRNOTAVAIL) && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

impl Relay {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn bind(config: &Config, net: IpNet, mode: SystemMode) -> Result<Self> {
        let SystemMode::Linux { inherited_fd } = mode;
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

    #[cfg(target_os = "windows")]
    async fn bind(config: &Config, net: IpNet, _mode: SystemMode) -> Result<Self> {
        use std::os::windows::io::AsRawSocket;

        let ip = net.addr();
        let addr = SocketAddr::new(ip, 0);
        let peer_ip = Some(peer_ip_for_net(net)?);

        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        set_exclusive_addruse(socket.as_raw_socket())?;
        calibox_transport::net::apply_tcp_socket_buffers(&socket);
        bind_with_dad_retry(|| socket.bind(addr)).await?;
        let backlog = calibox_transport::net::socket_tuning().tcp_listen_backlog;
        let tcp = socket.listen(backlog)?;
        let tcp_addr = tcp.local_addr()?;

        let udp = if config.stack == Stack::System {
            let domain = if ip.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            let raw_udp =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            if ip.is_ipv6() {
                let _ = raw_udp.set_only_v6(true);
            }
            set_exclusive_addruse(raw_udp.as_raw_socket())?;
            let sock_addr: socket2::SockAddr = addr.into();
            bind_with_dad_retry(|| raw_udp.bind(&sock_addr)).await?;
            calibox_transport::net::tune_udp_socket(&raw_udp, 4 * 1024 * 1024);
            raw_udp.set_nonblocking(true)?;
            Some(UdpSocket::from_std(raw_udp.into())?)
        } else {
            None
        };
        let udp_addr = udp.as_ref().map(|socket| socket.local_addr()).transpose()?;
        debug!(%tcp_addr, ?udp_addr, ?peer_ip, "Windows TUN kernel relay bound");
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

fn abort_tcp_stream(stream: TcpStream) {
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

#[inline]
fn rfc1624_update(old_csum: u16, old_words: &[u16], new_words: &[u16]) -> u16 {
    let mut acc: u32 = if old_csum == 0xffff {
        0xffff
    } else {
        u32::from(!old_csum)
    };
    for (&old_w, &new_w) in old_words.iter().zip(new_words) {
        acc += u32::from(!old_w) + u32::from(new_w);
    }
    acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    !(acc as u16)
}

/// Rewrites source/destination addresses and TCP ports in-place using RFC 1624 incremental
/// checksum updates (preserving ECN, DF, Identification, TCP options, and checksum validity
/// without copying or scanning the payload). Returns `None` if extension headers or options
/// require rebuilding the packet.
fn rewrite_tcp_in_place(pkt: &mut [u8], new_src: SocketAddr, new_dst: SocketAddr) -> Option<usize> {
    let ver = *pkt.first()? >> 4;
    match (ver, new_src, new_dst) {
        (4, SocketAddr::V4(src4), SocketAddr::V4(dst4)) => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
                return None;
            }
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if total_len < ihl + 20 || total_len > pkt.len() {
                return None;
            }
            let data_off = usize::from(pkt[ihl + 12] >> 4) * 4;
            if data_off < 20 || ihl + data_off > total_len {
                return None;
            }
            let old_ip = [
                u16::from_be_bytes([pkt[12], pkt[13]]),
                u16::from_be_bytes([pkt[14], pkt[15]]),
                u16::from_be_bytes([pkt[16], pkt[17]]),
                u16::from_be_bytes([pkt[18], pkt[19]]),
            ];
            let s_oct = src4.ip().octets();
            let d_oct = dst4.ip().octets();
            let new_ip = [
                u16::from_be_bytes([s_oct[0], s_oct[1]]),
                u16::from_be_bytes([s_oct[2], s_oct[3]]),
                u16::from_be_bytes([d_oct[0], d_oct[1]]),
                u16::from_be_bytes([d_oct[2], d_oct[3]]),
            ];
            let old_sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let old_dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let new_sport = src4.port();
            let new_dport = dst4.port();

            let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
            let new_ip_csum = rfc1624_update(old_ip_csum, &old_ip, &new_ip);
            pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

            let old_tcp_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
            let old_tcp_words = [
                old_ip[0], old_ip[1], old_ip[2], old_ip[3], old_sport, old_dport,
            ];
            let new_tcp_words = [
                new_ip[0], new_ip[1], new_ip[2], new_ip[3], new_sport, new_dport,
            ];
            let new_tcp_csum = rfc1624_update(old_tcp_csum, &old_tcp_words, &new_tcp_words);
            pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp_csum.to_be_bytes());

            pkt[12..16].copy_from_slice(&s_oct);
            pkt[16..20].copy_from_slice(&d_oct);
            pkt[ihl..ihl + 2].copy_from_slice(&new_sport.to_be_bytes());
            pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dport.to_be_bytes());
            Some(total_len)
        }
        (6, SocketAddr::V6(src6), SocketAddr::V6(dst6)) => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let total_len = 40 + payload_len;
            if payload_len < 20 || total_len > pkt.len() {
                return None;
            }
            let data_off = usize::from(pkt[40 + 12] >> 4) * 4;
            if data_off < 20 || 40 + data_off > total_len {
                return None;
            }
            let s_oct = src6.ip().octets();
            let d_oct = dst6.ip().octets();
            let mut old_words = [0u16; 18];
            let mut new_words = [0u16; 18];
            for i in 0..8 {
                old_words[i] = u16::from_be_bytes([pkt[8 + i * 2], pkt[9 + i * 2]]);
                old_words[8 + i] = u16::from_be_bytes([pkt[24 + i * 2], pkt[25 + i * 2]]);
                new_words[i] = u16::from_be_bytes([s_oct[i * 2], s_oct[i * 2 + 1]]);
                new_words[8 + i] = u16::from_be_bytes([d_oct[i * 2], d_oct[i * 2 + 1]]);
            }
            old_words[16] = u16::from_be_bytes([pkt[40], pkt[41]]);
            old_words[17] = u16::from_be_bytes([pkt[42], pkt[43]]);
            new_words[16] = src6.port();
            new_words[17] = dst6.port();

            let old_tcp_csum = u16::from_be_bytes([pkt[56], pkt[57]]);
            let new_tcp_csum = rfc1624_update(old_tcp_csum, &old_words, &new_words);
            pkt[56..58].copy_from_slice(&new_tcp_csum.to_be_bytes());

            pkt[8..24].copy_from_slice(&s_oct);
            pkt[24..40].copy_from_slice(&d_oct);
            pkt[40..42].copy_from_slice(&src6.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&dst6.port().to_be_bytes());
            Some(total_len)
        }
        _ => None,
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

enum RewrittenPacket {
    None,
    InPlace(usize),
    Owned(Vec<u8>),
}

#[allow(clippy::too_many_arguments)]
fn rewrite_unfragmented(
    pkt: &mut [u8],
    config: &Config,
    v4: Option<&Relay>,
    v6: Option<&Relay>,
    passing: &mut Passing,
    tcp_map: &mut Table,
    udp_map: &mut Table,
    dispatcher: &Arc<Dispatcher>,
    udp: &mut calibox_transport::udp::Sessions<UdpKey>,
    icmp_tx: &mpsc::Sender<Vec<u8>>,
) -> RewrittenPacket {
    if passing.take(pkt) {
        return RewrittenPacket::None;
    }
    let relay = |ip: SocketAddr| {
        if ip.is_ipv4() { v4 } else { v6 }
    };
    let mut tcp_fallback: Option<Vec<u8>> = None;
    let tcp_rewrite = match parse(pkt, config.forward_icmp) {
        Some(Incoming::Tcp {
            source,
            target,
            dscp,
            segment,
            ..
        }) => {
            let Some(socket) = relay(target) else {
                return RewrittenPacket::None;
            };
            let endpoints = Endpoints { source, target };
            let opening = segment.syn() && !segment.ack();
            if opening {
                if !dispatcher.tcp_available() {
                    return RewrittenPacket::None;
                }
                if config.max_tcp_sessions > 0
                    && !tcp_map.has_opening(endpoints)
                    && tcp_map.active_len() >= config.max_tcp_sessions
                {
                    tcp_map.expire_with(Instant::now(), SYN_TIMEOUT);
                    if tcp_map.active_len() >= config.max_tcp_sessions {
                        dispatcher.report_overflow();
                        return RewrittenPacket::None;
                    }
                }
            }
            let Some(pair) =
                translate(tcp_map, socket.tcp_addr, socket.peer_ip, endpoints, opening)
            else {
                return RewrittenPacket::None;
            };
            if opening {
                tcp_map.set_dscp(pair.source, dscp);
            }
            if pkt.first().is_some_and(|b| (b >> 4) == 6) && pkt.get(6) != Some(&6) {
                let mut header = segment.to_header();
                header.source_port = pair.source.port();
                header.destination_port = pair.target.port();
                let mut rebuilt = Vec::with_capacity(pkt.len());
                if let Ok(builder) = packet_builder(pair.source, pair.target)
                    && builder
                        .tcp_header(header)
                        .write(&mut rebuilt, segment.payload())
                        .is_ok()
                {
                    tcp_fallback = Some(rebuilt);
                }
            }
            (pair.source, pair.target)
        }
        Some(Incoming::Udp {
            source,
            target,
            dscp,
            data,
        }) if config.stack == Stack::Mixed => {
            dispatcher.udp_with_key(
                udp,
                UdpKey {
                    endpoints: Endpoints { source, target },
                    rewritten_peer: false,
                },
                source,
                target,
                Some(dscp),
                data.to_vec(),
            );
            return RewrittenPacket::None;
        }
        Some(Incoming::Udp {
            source,
            target,
            dscp,
            data,
        }) => {
            let Some(relay_entry) = relay(target) else {
                return RewrittenPacket::None;
            };
            let Some(local) = relay_entry.udp_addr else {
                return RewrittenPacket::None;
            };
            let Some(pair) = translate(
                udp_map,
                local,
                relay_entry.peer_ip,
                Endpoints { source, target },
                true,
            ) else {
                return RewrittenPacket::None;
            };
            udp_map.set_dscp(pair.source, dscp);
            return match udp_packet(pair.source, pair.target, data) {
                Ok(out) => RewrittenPacket::Owned(out),
                Err(error) => {
                    debug!(%error, "TUN UDP packet build failed");
                    RewrittenPacket::None
                }
            };
        }
        Some(Incoming::IcmpLocal { reply }) => return RewrittenPacket::Owned(reply),
        Some(Incoming::IcmpForward {
            source,
            target,
            dscp,
            id,
            seq,
            data,
        }) => {
            dispatcher.icmp_forward(icmp_tx, source, target, dscp, id, seq, data.to_vec());
            return RewrittenPacket::None;
        }
        None => return RewrittenPacket::None,
    };
    if let Some(rebuilt) = tcp_fallback {
        return RewrittenPacket::Owned(rebuilt);
    }
    let (new_src, new_dst) = tcp_rewrite;
    match rewrite_tcp_in_place(pkt, new_src, new_dst) {
        Some(out_len) => RewrittenPacket::InPlace(out_len),
        None => RewrittenPacket::None,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_inbound_packet(
    raw: &mut [u8],
    config: &Config,
    v4: Option<&Relay>,
    v6: Option<&Relay>,
    reassembler: &mut Reassembler,
    passing: &mut Passing,
    tcp_map: &mut Table,
    udp_map: &mut Table,
    dispatcher: &Arc<Dispatcher>,
    udp: &mut calibox_transport::udp::Sessions<UdpKey>,
    icmp_tx: &mpsc::Sender<Vec<u8>>,
) -> RewrittenPacket {
    if !may_be_fragmented(raw) {
        return rewrite_unfragmented(
            raw, config, v4, v6, passing, tcp_map, udp_map, dispatcher, udp, icmp_tx,
        );
    }
    let mut owned = match defragment(raw, reassembler) {
        Some(std::borrow::Cow::Borrowed(_)) => {
            return rewrite_unfragmented(
                raw, config, v4, v6, passing, tcp_map, udp_map, dispatcher, udp, icmp_tx,
            );
        }
        Some(std::borrow::Cow::Owned(buf)) => buf,
        None => return RewrittenPacket::None,
    };
    match rewrite_unfragmented(
        &mut owned, config, v4, v6, passing, tcp_map, udp_map, dispatcher, udp, icmp_tx,
    ) {
        RewrittenPacket::InPlace(out_len) => {
            owned.truncate(out_len);
            RewrittenPacket::Owned(owned)
        }
        other => other,
    }
}

pub(super) async fn run(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    mode: SystemMode,
) -> Result<()> {
    let mut v4 = None;
    let mut v6 = None;
    for net in config.validated_nets()? {
        let ip = net.addr();
        let family = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if family.is_none() {
            *family = Some(
                Relay::bind(&config, net, mode)
                    .await
                    .with_context(|| format!("bind TUN relay on {ip}"))?,
            );
        }
    }

    #[cfg(target_os = "windows")]
    let _wfp_guard = {
        let SystemMode::Windows { if_index } = mode;
        let if_index =
            if_index.context("Windows system and mixed stacks require a Wintun interface")?;
        let mut endpoints = Vec::with_capacity(2);
        for r in [v4.as_ref(), v6.as_ref()].into_iter().flatten() {
            endpoints.push(crate::windows_wfp::RelayEndpoint {
                tcp_local: r.tcp_addr,
                udp_port: r.udp_addr.map(|a| a.port()),
                peer_ip: r.peer_ip.context("missing Windows TUN synthetic peer IP")?,
            });
        }
        crate::windows_wfp::install_relay_guard(if_index, &endpoints)
            .context("install dynamic WFP TUN relay guard")?
    };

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
    let mut passing = Passing::new(dispatcher.clone());
    let mut tick = interval(Duration::from_secs(10));
    let buf_len = usize::from(mtu).max(1500) + 64;
    let mut buf = vec![0; buf_len];
    let mut buf4 = vec![0; 65535];
    let mut buf6 = vec![0; 65535];
    loop {
        let event = tokio::select! {
            _ = tick.tick() => {
                let now = Instant::now();
                tcp_map.expire_with(now, SYN_TIMEOUT);
                udp_map.expire(now);
                reassembler.expire(now);
                continue;
            }
            result = device.read_packet_vec(&mut buf) => Event::Packet(result.context("read TUN packet")?),
            event = passing.next() => Event::Passing(event),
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
                let target_relay = if pair.target.is_ipv4() { v4.as_ref() } else { v6.as_ref() };
                if config.stack == Stack::Mixed || key.rewritten_peer {
                    if let Ok(packet) = udp_packet(pair.target, pair.source, &reply)
                        && let Err(error) = write_fragmented(&device, packet, mtu).await
                    {
                        debug!(%error, "TUN UDP reply write failed");
                    }
                } else if let (Some(peer), Some(socket)) = (
                    udp_map.peer(pair, None, false), target_relay.and_then(|r| r.udp.as_ref())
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
            Event::Packet(mut n) => {
                let mut processed = 0usize;
                loop {
                    ensure!(n > 0, "TUN device closed");
                    match process_inbound_packet(
                        &mut buf[..n],
                        &config,
                        v4.as_ref(),
                        v6.as_ref(),
                        &mut reassembler,
                        &mut passing,
                        &mut tcp_map,
                        &mut udp_map,
                        &dispatcher,
                        &mut udp,
                        &icmp_tx,
                    ) {
                        RewrittenPacket::InPlace(out_len) => {
                            if let Err(error) = write_slice(&device, &buf[..out_len], mtu).await {
                                debug!(%error, "TUN packet write failed");
                            }
                        }
                        RewrittenPacket::Owned(packet) => {
                            if let Err(error) = write_fragmented(&device, packet, mtu).await {
                                debug!(%error, "TUN packet write failed");
                            }
                        }
                        RewrittenPacket::None => {}
                    }
                    processed += 1;
                    if processed >= MAX_PACKET_BATCH {
                        break;
                    }
                    match device
                        .try_read_packet_vec(&mut buf)
                        .context("read TUN packet")?
                    {
                        Some(next_n) => n = next_n,
                        None => break,
                    }
                }
            }
            Event::Passing(passing::Event::Write(packet)) => {
                if let Err(error) = write_fragmented(&device, packet, mtu).await {
                    debug!(%error, "TUN packet write failed");
                }
            }
            Event::Passing(passing::Event::Stack(mut packet)) => {
                let rewritten = process_inbound_packet(
                    &mut packet,
                    &config,
                    v4.as_ref(),
                    v6.as_ref(),
                    &mut reassembler,
                    &mut passing,
                    &mut tcp_map,
                    &mut udp_map,
                    &dispatcher,
                    &mut udp,
                    &icmp_tx,
                );
                let packet = match rewritten {
                    RewrittenPacket::InPlace(len) => {
                        packet.truncate(len);
                        packet
                    }
                    RewrittenPacket::Owned(packet) => packet,
                    RewrittenPacket::None => continue,
                };
                if let Err(error) = write_fragmented(&device, packet, mtu).await {
                    debug!(%error, "TUN packet write failed");
                }
            }
            Event::Accept(stream, peer) => {
                let Some(pair) = tcp_map.accept(peer) else {
                    abort_tcp_stream(stream);
                    continue;
                };
                let Some(slot) = dispatcher.reserve_tcp() else {
                    tcp_map.close(peer);
                    abort_tcp_stream(stream);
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
    use etherparse::{IpSlice, PacketBuilder, TcpOptionElement, TcpSlice};

    use super::*;
    use crate::{checksum::select_checksum_fn, stack::tcp::verify_tcp_checksums};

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
        assert_eq!(table.active_len(), 0);
        // After closing, an immediate idle expiry removes the slot cleanly.
        table.expire(Instant::now() + Duration::from_secs(120));
        assert!(table.accept(peer).is_none());
    }

    #[test]
    fn synthetic_peer_ip_and_peer_ip_for_net_cover_subnets_and_host_prefixes() {
        let case = |cidr: &str| synthetic_peer_ip(cidr.parse().unwrap());
        assert_eq!(case("172.19.0.1/30"), Some("172.19.0.2".parse().unwrap()));
        assert_eq!(case("172.19.0.2/30"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.0/31"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.1/31"), Some("172.19.0.0".parse().unwrap()));
        assert_eq!(case("172.19.0.10/24"), Some("172.19.0.1".parse().unwrap()));
        assert_eq!(case("172.19.0.1/24"), Some("172.19.0.2".parse().unwrap()));
        assert_eq!(case("172.19.0.1/32"), None);
        assert_eq!(
            peer_ip_for_net("172.19.0.1/32".parse().unwrap()).unwrap(),
            "172.19.0.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            peer_ip_for_net("255.255.255.254/32".parse().unwrap()).unwrap(),
            "255.255.255.253".parse::<IpAddr>().unwrap()
        );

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
        assert_eq!(
            peer_ip_for_net("fdfe:dcba:9876::1/128".parse().unwrap()).unwrap(),
            "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap()
        );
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

    #[test]
    fn rewrite_tcp_in_place_preserves_checksums_options_and_rejects_corruption() {
        let csum_fn = select_checksum_fn(true);
        let payload: Vec<u8> = (0..1380).map(|i| ((i * 17 + 5) % 251) as u8).collect();

        // 1. IPv4 with TCP options, ECN bits, DF bit, and non-trivial payload.
        let mut pkt4 = Vec::new();
        PacketBuilder::ipv4([172, 19, 0, 1], [198, 51, 100, 42], 64)
            .tcp(54321, 443, 0x1020_3040, 65535)
            .syn()
            .options(&[
                TcpOptionElement::MaximumSegmentSize(1460),
                TcpOptionElement::Noop,
                TcpOptionElement::WindowScale(8),
            ])
            .unwrap()
            .write(&mut pkt4, &payload)
            .unwrap();
        // Set ECN = ECT(0) (0x02) + DSCP = 46 (0xb8) -> TOS = 0xba, and recompute IPv4 csum.
        pkt4[1] = 0xba;
        pkt4[6] = 0x40; // DF
        pkt4[10..12].copy_from_slice(&[0, 0]);
        let ip_csum = crate::checksum::finalize_checksum(csum_fn(&pkt4[..20]));
        pkt4[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let new_src4: SocketAddr = "172.19.0.2:1025".parse().unwrap();
        let new_dst4: SocketAddr = "172.19.0.1:50123".parse().unwrap();
        let len4 = rewrite_tcp_in_place(&mut pkt4, new_src4, new_dst4).unwrap();
        assert_eq!(len4, pkt4.len());
        assert_eq!(pkt4[1], 0xba, "DSCP and ECN preserved");
        assert_eq!(pkt4[6], 0x40, "DF flag preserved");
        let ip4 = IpSlice::from_slice(&pkt4).unwrap();
        assert_eq!(ip4.source_addr(), new_src4.ip());
        assert_eq!(ip4.destination_addr(), new_dst4.ip());
        assert!(verify_tcp_checksums(&ip4, ip4.payload().payload, csum_fn));
        let tcp4 = TcpSlice::from_slice(ip4.payload().payload).unwrap();
        assert_eq!(tcp4.source_port(), 1025);
        assert_eq!(tcp4.destination_port(), 50123);
        assert_eq!(tcp4.payload(), payload.as_slice());

        // Non-canonical -0 (0xFFFF) TCP checksum: craft a valid packet whose canonical TCP
        // checksum is deterministically 0x0000, replace it with 0xFFFF, and verify rewrite.
        let mut pkt_zero = Vec::new();
        PacketBuilder::ipv4([172, 19, 0, 1], [198, 51, 100, 42], 64)
            .tcp(54321, 443, 1, 65535)
            .ack(2)
            .write(&mut pkt_zero, &[0x12, 0x34, 0x00, 0x00])
            .unwrap();
        let c = u16::from_be_bytes([pkt_zero[36], pkt_zero[37]]);
        if c != 0 {
            let tail = pkt_zero.len() - 2;
            pkt_zero[tail..].copy_from_slice(&c.to_be_bytes());
            pkt_zero[36..38].copy_from_slice(&[0, 0]);
        }
        assert_eq!(&pkt_zero[36..38], &[0, 0]);
        let ip_z0 = IpSlice::from_slice(&pkt_zero).unwrap();
        assert!(verify_tcp_checksums(
            &ip_z0,
            ip_z0.payload().payload,
            csum_fn
        ));
        pkt_zero[36..38].copy_from_slice(&0xffffu16.to_be_bytes());
        let ip_z1 = IpSlice::from_slice(&pkt_zero).unwrap();
        assert!(verify_tcp_checksums(
            &ip_z1,
            ip_z1.payload().payload,
            csum_fn
        ));
        let back_src4: SocketAddr = "198.51.100.42:443".parse().unwrap();
        let back_dst4: SocketAddr = "172.19.0.1:54321".parse().unwrap();
        rewrite_tcp_in_place(&mut pkt_zero, new_src4, new_dst4).unwrap();
        let ip4_back = IpSlice::from_slice(&pkt_zero).unwrap();
        assert!(verify_tcp_checksums(
            &ip4_back,
            ip4_back.payload().payload,
            csum_fn
        ));
        let _ = (back_src4, back_dst4);

        // Corrupted incoming TCP checksum remains invalid after in-place rewrite.
        pkt4[36] ^= 0x01;
        rewrite_tcp_in_place(&mut pkt4, new_src4, new_dst4).unwrap();
        let ip4_bad = IpSlice::from_slice(&pkt4).unwrap();
        assert!(!verify_tcp_checksums(
            &ip4_bad,
            ip4_bad.payload().payload,
            csum_fn
        ));

        // 2. IPv6 round-trip.
        let mut pkt6 = Vec::new();
        let orig_src6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let orig_dst6: Ipv6Addr = "2001:db8::99".parse().unwrap();
        PacketBuilder::ipv6(orig_src6.octets(), orig_dst6.octets(), 64)
            .tcp(49152, 8443, 0x5566_7788, 32768)
            .ack(0x1122_3344)
            .psh()
            .write(&mut pkt6, &payload)
            .unwrap();
        let new_src6: SocketAddr = "[fdfe:dcba:9876::2]:2048".parse().unwrap();
        let new_dst6: SocketAddr = "[fdfe:dcba:9876::1]:61000".parse().unwrap();
        let len6 = rewrite_tcp_in_place(&mut pkt6, new_src6, new_dst6).unwrap();
        assert_eq!(len6, pkt6.len());
        let ip6 = IpSlice::from_slice(&pkt6).unwrap();
        assert_eq!(ip6.source_addr(), new_src6.ip());
        assert_eq!(ip6.destination_addr(), new_dst6.ip());
        assert!(verify_tcp_checksums(&ip6, ip6.payload().payload, csum_fn));
        let tcp6 = TcpSlice::from_slice(ip6.payload().payload).unwrap();
        assert_eq!(tcp6.source_port(), 2048);
        assert_eq!(tcp6.destination_port(), 61000);
        assert_eq!(tcp6.payload(), payload.as_slice());
    }

    struct UnusedHandler;

    #[async_trait::async_trait]
    impl calibox_transport::Handler for UnusedHandler {
        async fn connect(
            &self,
            _flow: calibox_transport::Flow,
        ) -> Result<calibox_transport::Stream> {
            anyhow::bail!("unused")
        }
    }

    #[tokio::test]
    async fn max_tcp_sessions_counts_active_only_and_preserves_syn_retransmit_and_time_wait() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let relay = Relay {
            tcp,
            tcp_addr,
            udp: None,
            udp_addr: None,
            peer_ip: Some("172.19.0.2".parse().unwrap()),
        };
        let config = Config {
            stack: Stack::Mixed,
            max_tcp_sessions: 1,
            ..Config::default()
        };
        let dispatcher = Arc::new(Dispatcher::new("tun".into(), Arc::new(UnusedHandler), 1));
        let mut reassembler = Reassembler::default();
        let mut tcp_map = Table::default();
        let mut udp_map = Table::default();
        let mut udp = calibox_transport::udp::Sessions::<UdpKey>::new(16);
        let (icmp_tx, _icmp_rx) = mpsc::channel(4);

        let make_syn = |sport: u16| {
            let mut pkt = Vec::new();
            PacketBuilder::ipv4([172, 19, 0, 1], [198, 51, 100, 10], 64)
                .tcp(sport, 443, 1000, 65535)
                .syn()
                .write(&mut pkt, &[])
                .unwrap();
            pkt
        };

        // First SYN claims the single active session slot.
        let mut syn1 = make_syn(41001);
        let peer1_port = match process_inbound_packet(
            &mut syn1,
            &config,
            Some(&relay),
            None,
            &mut reassembler,
            &mut Passing::new(dispatcher.clone()),
            &mut tcp_map,
            &mut udp_map,
            &dispatcher,
            &mut udp,
            &icmp_tx,
        ) {
            RewrittenPacket::InPlace(n) => {
                let ip = IpSlice::from_slice(&syn1[..n]).unwrap();
                TcpSlice::from_slice(ip.payload().payload)
                    .unwrap()
                    .source_port()
            }
            _ => panic!("expected SYN #1 to be rewritten in place"),
        };
        let peer1 = SocketAddr::new("172.19.0.2".parse().unwrap(), peer1_port);
        assert_eq!(tcp_map.active_len(), 1);

        // Second distinct SYN is dropped while max_tcp_sessions=1 is occupied.
        let mut syn2 = make_syn(41002);
        assert!(matches!(
            process_inbound_packet(
                &mut syn2,
                &config,
                Some(&relay),
                None,
                &mut reassembler,
                &mut Passing::new(dispatcher.clone()),
                &mut tcp_map,
                &mut udp_map,
                &dispatcher,
                &mut udp,
                &icmp_tx,
            ),
            RewrittenPacket::None
        ));

        // Retransmitting SYN #1 while still Opening is allowed and maps to the same peer port.
        let mut syn1_retry = make_syn(41001);
        match process_inbound_packet(
            &mut syn1_retry,
            &config,
            Some(&relay),
            None,
            &mut reassembler,
            &mut Passing::new(dispatcher.clone()),
            &mut tcp_map,
            &mut udp_map,
            &dispatcher,
            &mut udp,
            &icmp_tx,
        ) {
            RewrittenPacket::InPlace(n) => {
                let ip = IpSlice::from_slice(&syn1_retry[..n]).unwrap();
                let tcp_s = TcpSlice::from_slice(ip.payload().payload).unwrap();
                assert_eq!(tcp_s.source_port(), peer1_port);
            }
            _ => panic!("expected SYN #1 retransmit to succeed"),
        }

        // Accepting and closing flow #1 immediately frees the active slot for SYN #2,
        // while keeping reverse translation alive for flow #1's late FIN/TIME_WAIT packets.
        assert!(tcp_map.accept(peer1).is_some());
        tcp_map.close(peer1);
        assert_eq!(tcp_map.active_len(), 0);

        let mut syn2_after = make_syn(41002);
        assert!(matches!(
            process_inbound_packet(
                &mut syn2_after,
                &config,
                Some(&relay),
                None,
                &mut reassembler,
                &mut Passing::new(dispatcher.clone()),
                &mut tcp_map,
                &mut udp_map,
                &dispatcher,
                &mut udp,
                &icmp_tx,
            ),
            RewrittenPacket::InPlace(_)
        ));

        let mut late_fin = Vec::new();
        let IpAddr::V4(local_v4) = tcp_addr.ip() else {
            unreachable!()
        };
        PacketBuilder::ipv4(local_v4.octets(), [172, 19, 0, 2], 64)
            .tcp(tcp_addr.port(), peer1_port, 5000, 65535)
            .fin()
            .ack(1002)
            .write(&mut late_fin, &[])
            .unwrap();
        match process_inbound_packet(
            &mut late_fin,
            &config,
            Some(&relay),
            None,
            &mut reassembler,
            &mut Passing::new(dispatcher.clone()),
            &mut tcp_map,
            &mut udp_map,
            &dispatcher,
            &mut udp,
            &icmp_tx,
        ) {
            RewrittenPacket::InPlace(n) => {
                let ip = IpSlice::from_slice(&late_fin[..n]).unwrap();
                assert_eq!(ip.source_addr(), "198.51.100.10".parse::<IpAddr>().unwrap());
                assert_eq!(
                    ip.destination_addr(),
                    "172.19.0.1".parse::<IpAddr>().unwrap()
                );
                let tcp_s = TcpSlice::from_slice(ip.payload().payload).unwrap();
                assert_eq!(tcp_s.source_port(), 443);
                assert_eq!(tcp_s.destination_port(), 41001);
            }
            _ => panic!("expected late FIN on closed flow #1 to translate cleanly"),
        }
    }
}
