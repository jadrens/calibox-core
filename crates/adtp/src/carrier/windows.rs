//! `ftcp-mode: driver` on Windows.
//!
//! Windows lets no program send TCP segments of its own, so a driver has to. WinDivert sends
//! finished segments, and takes those of the peer off the network before Windows can answer them
//! with an RST. Without it, segments travel as marked UDP datagrams, and `ftcp-win.sys` converts
//! them, as the eBPF programs do on Linux.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use calibox_transport::net::{BindOptions, udp_socket_with_bind};
use calibox_windows::ftcp_driver::Claim;
use calibox_windows::windivert::{Address, MAX_BATCH, Receiver, Sender};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::config::{CarrierOptions, DriverType};
use crate::error::{AdtpError, Result};

use super::CarrierFuture;
use super::ftcp::canonical;
use super::ftcp::device::{Device, Inbound, Outbound, in_batches};
use super::ftcp::envelope::Envelopes;
use super::ftcp::segment::{append_packet, checksum_ok, parse_ip, parse_tcp};
use super::udp::UdpCarrier;

/// Room for a full batch of ordinary packets, and for the largest one.
const DIVERT_BUF: usize = MAX_BATCH * 1600;
/// Batches that wait for `calibox`. More of them wait in the driver.
const DIVERT_BATCHES: usize = 64;
/// Attempts to find a port that is free for TCP and UDP.
const PORT_ATTEMPTS: usize = 16;

type Batches = mpsc::Receiver<Vec<Inbound>>;

/// How segments get from here to the network and back.
enum Way {
    /// `ftcp-win.sys` converts the datagrams of this socket.
    Driver { envelopes: Envelopes, _claim: Claim },
    /// WinDivert sends segments, and a thread receives them.
    Divert {
        sender: Arc<Sender>,
        receiver: Arc<Receiver>,
        batches: tokio::sync::Mutex<Batches>,
    },
}

impl Drop for Way {
    fn drop(&mut self) {
        if let Self::Divert { receiver, .. } = self {
            receiver.shutdown();
        }
    }
}

pub(crate) struct WindowsDevice {
    way: Way,
    /// Keeps the TCP port reserved. Never listens or connects.
    _port: Socket,
    local_addr: SocketAddr,
    mtu_v4: u16,
    mtu_v6: u16,
    /// The only destination a client may use: the filter covers no other.
    server: Option<SocketAddr>,
    bind: BindOptions,
    bad_checksums: Arc<AtomicU64>,
}

impl WindowsDevice {
    pub(crate) fn open(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        for (name, set) in [
            ("driver-type: ebpf", opts.driver_type == DriverType::Ebpf),
            ("driver-iface", opts.driver_iface.is_some()),
            ("ebpf-object", !opts.ebpf_object.is_built_in()),
            ("allow-udp-fallback", opts.allow_udp_fallback),
        ] {
            if set {
                return Err(AdtpError::InvalidConfig(format!(
                    "{name} is only supported on Linux"
                )));
            }
        }
        Self::open_any(bind_addr, is_server, peer_hint, &opts.bind).map_err(AdtpError::Io)
    }

    fn open_any(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        bind: &BindOptions,
    ) -> io::Result<Self> {
        let server = peer_hint.filter(|_| !is_server).map(canonical);
        let mut bind = bind.clone();
        match bind_addr.ip().to_canonical() {
            ip if ip.is_unspecified() => {}
            IpAddr::V4(ip) => bind.ipv4 = Some(ip),
            IpAddr::V6(ip) => bind.ipv6 = Some(ip),
        }
        // A client needs its server's family only.
        let listen = match server {
            Some(s) if s.is_ipv4() => {
                (bind.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED), bind_addr.port()).into()
            }
            _ => bind_addr,
        };

        let bad_checksums = Arc::new(AtomicU64::new(0));
        let (port, local_addr, way) = match Self::open_divert(listen, server, &bad_checksums) {
            Err(error) if error.kind() != io::ErrorKind::AddrInUse => {
                match Self::open_driver(listen, server, &bind) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(error),
                    Err(e) => return Err(io::Error::new(e.kind(), format!("{error}; {e}"))),
                    opened => opened?,
                }
            }
            opened => opened?,
        };

        // Without a route yet (a client started offline) the caller's assumption stands.
        let mtu = |v6: bool| {
            server
                .filter(|s| s.is_ipv6() == v6)
                .and_then(|s| probe_route(s, &bind).ok())
                .and_then(|(_, mtu)| mtu)
                .unwrap_or(u16::MAX)
        };
        tracing::info!(
            driver = match way {
                Way::Driver { .. } => "ftcp-win.sys",
                Way::Divert { .. } => "WinDivert",
            },
            %local_addr,
            "opened Windows Fake-TCP device"
        );
        Ok(Self {
            way,
            _port: port,
            local_addr,
            mtu_v4: mtu(false),
            mtu_v6: mtu(true),
            server,
            bind,
            bad_checksums,
        })
    }

    fn open_divert(
        listen: SocketAddr,
        server: Option<SocketAddr>,
        bad_checksums: &Arc<AtomicU64>,
    ) -> io::Result<(Socket, SocketAddr, Way)> {
        let sender = Sender::shared()?;
        let (port, local_addr) = reserve_port(listen)?;
        let receiver = Arc::new(Receiver::open(&filter(local_addr, server))?);
        let (tx, rx) = mpsc::channel(DIVERT_BATCHES);
        let (source, bad) = (receiver.clone(), bad_checksums.clone());
        std::thread::Builder::new()
            .name("adtp-ftcp-recv".into())
            .spawn(move || receive(&source, &tx, &bad))?;
        Ok((
            port,
            local_addr,
            Way::Divert {
                sender,
                receiver,
                batches: tokio::sync::Mutex::new(rx),
            },
        ))
    }

    /// The error is `NotFound` if there is no `ftcp-win.sys`.
    fn open_driver(
        listen: SocketAddr,
        server: Option<SocketAddr>,
        bind: &BindOptions,
    ) -> io::Result<(Socket, SocketAddr, Way)> {
        let v4 = server.map_or(listen.is_ipv4() || listen.ip().is_unspecified(), |s| {
            s.is_ipv4()
        });
        let v6 = listen.is_ipv6();
        let mut attempts = if listen.port() == 0 { PORT_ATTEMPTS } else { 1 };
        loop {
            let (port, local_addr) = reserve_port(listen)?;
            let number = local_addr.port();
            let opened = Claim::port(number, v4, v6).and_then(|claim| {
                let address = SocketAddr::new(listen.ip(), number);
                let socket = UdpCarrier::open_socket(address, bind)?;
                calibox_windows::never_fragment(&socket, v6);
                Ok(Way::Driver {
                    envelopes: Envelopes::new(UdpSocket::from_std(socket.into())?)?,
                    _claim: claim,
                })
            });
            attempts -= 1;
            match opened {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts != 0 => {}
                opened => return opened.map(|way| (port, local_addr, way)),
            }
        }
    }
}

impl Device for WindowsDevice {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn mtu(&self, v6: bool) -> u16 {
        if v6 { self.mtu_v6 } else { self.mtu_v4 }
    }

    fn source_to(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "a Fake-TCP client serves one server only",
            ));
        }
        probe_route(dst, &self.bind).map(|(ip, _)| ip)
    }

    fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        match &self.way {
            Way::Driver { envelopes, .. } => envelopes.try_send(segments),
            Way::Divert { sender, .. } => {
                let mut packets = Vec::new();
                in_batches(segments, MAX_BATCH, |batch| {
                    packets.clear();
                    for segment in batch {
                        append_packet(&mut packets, segment);
                    }
                    sender.send(&packets, batch.len()).map(|()| batch.len())
                })
            }
        }
    }

    fn writable(&self, _dst: SocketAddr) -> CarrierFuture<'_, ()> {
        Box::pin(async move {
            match &self.way {
                Way::Driver { envelopes, .. } => envelopes.writable().await,
                // Its sending calls wait by themselves.
                Way::Divert { .. } => Ok(()),
            }
        })
    }

    fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            match &self.way {
                Way::Driver { envelopes, .. } => envelopes.recv(queue).await,
                Way::Divert { batches, .. } => match batches.lock().await.recv().await {
                    Some(batch) => {
                        queue.extend(batch);
                        Ok(())
                    }
                    None => Err(io::Error::other("WinDivert stopped receiving")),
                },
            }
        })
    }
}

impl Drop for WindowsDevice {
    fn drop(&mut self) {
        let bad = self.bad_checksums.load(Ordering::Relaxed);
        if bad != 0 {
            tracing::debug!(bad, "Fake-TCP segments with a bad checksum were dropped");
        }
    }
}

/// Reserves a TCP port, so that no connection of this computer gets the same one.
fn reserve_port(addr: SocketAddr) -> io::Result<(Socket, SocketAddr)> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Fake-TCP: reserving TCP port {addr} failed: {e}"),
        )
    })?;
    let local = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("reserved socket has no IP address"))?;
    Ok((socket, local))
}

/// Ask the routing table which source address and MTU lead to `dst`. Sends nothing.
fn probe_route(dst: SocketAddr, bind: &BindOptions) -> io::Result<(IpAddr, Option<u16>)> {
    let socket = udp_socket_with_bind(dst.is_ipv4(), bind)?;
    socket.connect(dst)?;
    let ip = socket.local_addr()?.ip().to_canonical();
    let mtu = calibox_windows::path_mtu(&socket, dst.is_ipv6())
        .map(|mtu| mtu.clamp(1280, u32::from(u16::MAX)) as u16);
    Ok((ip, mtu))
}

/// Segments for this carrier. Packets between two programs of one computer count as outbound.
fn filter(local: SocketAddr, server: Option<SocketAddr>) -> String {
    let mut filter = format!(
        "(inbound or loopback) and tcp and tcp.DstPort == {}",
        local.port()
    );
    let mut and = |field: &str, value: String| filter += &format!(" and {field} == {value}");
    if let Some(server) = server {
        match server.ip() {
            IpAddr::V4(ip) => and("ip.SrcAddr", ip.to_string()),
            IpAddr::V6(ip) => and("ipv6.SrcAddr", ip.to_string()),
        }
        and("tcp.SrcPort", server.port().to_string());
    } else {
        match local.ip().to_canonical() {
            IpAddr::V4(ip) if ip.is_unspecified() => filter += " and ip",
            IpAddr::V4(ip) => and("ip.DstAddr", ip.to_string()),
            IpAddr::V6(ip) if ip.is_unspecified() => {}
            IpAddr::V6(ip) => and("ipv6.DstAddr", ip.to_string()),
        }
    }
    filter
}

/// The thread of a [`Way::Divert`], until its device is dropped.
fn receive(source: &Receiver, batches: &mpsc::Sender<Vec<Inbound>>, bad: &AtomicU64) {
    let mut buf = vec![0; DIVERT_BUF];
    let mut addresses = [Address::default(); MAX_BATCH];
    loop {
        let (bytes, count) = match source.recv(&mut buf, &mut addresses) {
            Ok(Some(got)) => got,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!("WinDivert receive failed: {e}");
                return;
            }
        };
        let packets = Bytes::copy_from_slice(&buf[..bytes]);
        let batch = split(&packets, &addresses[..count], bad);
        if !batch.is_empty() && batches.blocking_send(batch).is_err() {
            return;
        }
    }
}

/// Splits the packets of one batch, which lie one behind the other.
fn split(packets: &Bytes, addresses: &[Address], bad: &AtomicU64) -> Vec<Inbound> {
    let mut batch = Vec::with_capacity(addresses.len());
    let mut rest = &packets[..];
    for address in addresses {
        let len = match rest {
            [first, _, a, b, ..] if first >> 4 == 4 => usize::from(u16::from_be_bytes([*a, *b])),
            [_, _, _, _, a, b, ..] => 40 + usize::from(u16::from_be_bytes([*a, *b])),
            _ => break,
        };
        let Some((ip, others)) = rest.split_at_checked(len) else {
            break;
        };
        rest = others;
        let Some((src, dst, segment)) = parse_ip(ip) else {
            continue;
        };
        let Some(tcp) = parse_tcp(segment) else {
            continue;
        };
        if !address.tcp_checksum_verified() && !checksum_ok(src, dst, segment) {
            bad.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        batch.push(Inbound {
            src: SocketAddr::new(src, tcp.src_port),
            dst_ip: dst,
            payload: packets.slice_ref(&segment[tcp.header_len..]),
            tcp: Some(tcp),
        });
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::super::PacketCarrier;
    use super::super::ftcp::carrier::FtcpCarrier;
    use super::super::ftcp::fastopen::Tfo;
    use super::super::ftcp::segment::{ACK, Header, PSH, next_frame};
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filters_cover_exactly_the_own_segments() {
        let base = "(inbound or loopback) and tcp and tcp.DstPort == 4433";
        for (local, server, rest) in [
            (
                "0.0.0.0:4433",
                Some("192.0.2.1:443"),
                " and ip.SrcAddr == 192.0.2.1 and tcp.SrcPort == 443",
            ),
            (
                "[::]:4433",
                Some("[2001:db8::1]:443"),
                " and ipv6.SrcAddr == 2001:db8::1 and tcp.SrcPort == 443",
            ),
            ("0.0.0.0:4433", None, " and ip"),
            ("[::]:4433", None, ""),
            ("192.0.2.9:4433", None, " and ip.DstAddr == 192.0.2.9"),
        ] {
            assert_eq!(
                filter(addr(local), server.map(addr)),
                format!("{base}{rest}")
            );
        }
    }

    #[test]
    fn batches_are_split_and_checked() {
        let segment = |src: &str, dst: &str, inner: &[u8]| {
            let h = Header {
                src: addr(src),
                dst: addr(dst),
                seq: 7,
                ack: 9,
                flags: PSH | ACK,
                ip_id: 1,
                flow_label: 1,
                mss: 0,
                tfo: Tfo::None,
                sack: Default::default(),
            };
            let mut packet = Vec::new();
            append_packet(&mut packet, &Outbound::packet(h, inner));
            packet
        };
        let mut wire = segment("192.0.2.1:443", "192.0.2.9:4433", b"one");
        wire.extend(segment("[2001:db8::1]:443", "[2001:db8::9]:4433", b"three"));
        let mut broken = segment("192.0.2.1:443", "192.0.2.9:4433", b"bad");
        *broken.last_mut().unwrap() ^= 1;
        wire.extend(broken);
        wire.extend(segment("192.0.2.1:443", "192.0.2.9:4433", b"last"));

        let bad = AtomicU64::new(0);
        let batch = split(&Bytes::from(wire), &[Address::default(); 4], &bad);
        let inner: Vec<_> = batch
            .iter()
            .map(|s| next_frame(&s.payload).unwrap().0)
            .collect();
        assert_eq!(inner, [&b"one"[..], b"three", b"last"]);
        assert_eq!(batch[1].src, addr("[2001:db8::1]:443"));
        assert_eq!(bad.into_inner(), 1);
    }

    /// Needs an administrator, and a driver next to the test program.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "loads a driver"]
    async fn a_driver_carries_packets_between_two_ends() {
        for listen in ["127.0.0.1:0", "[::1]:0"] {
            let opts = CarrierOptions::default();
            let open = |at, server: Option<SocketAddr>| {
                let device = WindowsDevice::open(at, server.is_none(), server, &opts).unwrap();
                FtcpCarrier::new(Arc::new(device), server.is_none(), &opts)
            };
            let server = open(addr(listen), None);
            let to = server.local_addr().unwrap();
            let any = SocketAddr::new(to.ip(), 0);
            let client = open(any, Some(to));

            let (mut buf, mut unused) = ([0; 2048], [0; 2048]);
            for round in 0..50u8 {
                let ask = vec![round; 1 + usize::from(round) * 20];
                client.send_inner(to, &ask).await.unwrap();
                let wait = std::time::Duration::from_secs(5);
                // The client's receive loop also completes its handshake.
                let received = async {
                    tokio::select! {
                        got = server.recv_inner(&mut buf) => got.unwrap(),
                        _ = client.recv_inner(&mut unused) => unreachable!("nothing was sent to the client"),
                    }
                };
                let (n, from) = tokio::time::timeout(wait, received).await.unwrap();
                assert_eq!(&buf[..n], ask);
                server
                    .try_send_segments_count(from, &[&ask[..], &ask[..]].concat(), ask.len() as u16)
                    .unwrap();
                for _ in 0..2 {
                    let answer = client.recv_inner(&mut buf);
                    let (n, src) = tokio::time::timeout(wait, answer).await.unwrap().unwrap();
                    assert_eq!((&buf[..n], src), (&ask[..], to));
                }
            }
        }
    }
}
