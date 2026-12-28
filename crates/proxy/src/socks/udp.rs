use anyhow::{Context, Result, bail, ensure};
use calibox_transport::{
    AddressFormat, ConnectOptions, Flow, Host, Stream, Target, net::is_transient_udp_error,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::{io::AsyncReadExt, net::TcpStream};

use super::{UDP_ASSOCIATE, command, read_target, reply};
use crate::{Outbound, Session};

const MAX_DATAGRAM: usize = 65535;
const MAX_PENDING: usize = 64;

pub(crate) async fn unpack(mut packet: &[u8]) -> Result<(Target, &[u8])> {
    ensure!(
        packet.starts_with(&[0, 0, 0]),
        "invalid or fragmented SOCKS5 UDP datagram"
    );
    packet = &packet[3..];
    let target = read_target(&mut packet).await?;
    ensure!(target.port != 0, "invalid SOCKS5 UDP port");
    Ok((target, packet))
}

fn source_allowed(source: SocketAddr, client_ip: IpAddr, expected_port: u16) -> bool {
    source.ip().to_canonical() == client_ip
        && (expected_port == 0 || source.port() == expected_port)
}

/// Whether the internet cannot reach the address.
fn is_internal(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            // The last one is for carriers (RFC 6598).
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || a == 100 && b & 0xc0 == 64
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

/// Whether there is a NAT between both sides, so that one end cannot use the address `inside`,
/// which the other one has behind it.
fn is_behind_nat(inside: IpAddr, outside: IpAddr) -> bool {
    is_internal(inside) && !is_internal(outside)
}

pub(super) async fn serve(mut control: TcpStream, session: Session, mut port: u16) -> Result<()> {
    let bind = SocketAddr::new(control.local_addr()?.ip().to_canonical(), 0);
    let socket =
        match calibox_transport::net::bind_udp_with_interface(bind, session.interface.as_deref()) {
            Ok(socket) => socket,
            Err(error) => {
                reply(&mut control, 1, None).await?;
                return Err(error.into());
            }
        };
    let bound = socket.local_addr()?;
    let mut bound = SocketAddr::new(bound.ip().to_canonical(), bound.port());
    let client_ip = session.peer.ip().to_canonical();
    if is_behind_nat(bound.ip(), client_ip) {
        // The client then uses the address that it has for this server.
        bound.set_ip(match bound {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        });
    }
    reply(&mut control, 0, Some(bound)).await?;
    let mut buffer = vec![0; MAX_DATAGRAM];
    let mut sessions = calibox_transport::udp::Sessions::<(SocketAddr, Vec<u8>)>::new(MAX_PENDING);
    sessions.set_reply_peer(|(_, header), peer| {
        header.truncate(3);
        let peer = Target::new(peer.ip().to_canonical(), peer.port());
        AddressFormat::SOCKS
            .put(header, &peer)
            .expect("valid UDP peer");
    });
    loop {
        let (len, source) = tokio::select! {
            // The TCP control connection owns this association and its tasks.
            _ = control.read_u8() => return Ok(()),
            ((peer, mut header), data) = sessions.recv() => {
                header.extend(data);
                if let Err(error) = socket.send_to(&header, peer).await {
                    tracing::debug!(%error, "UDP reply failed");
                }
                continue;
            }
            result = socket.recv_from(&mut buffer) => match result {
                Ok(packet) => packet,
                Err(error) if is_transient_udp_error(&error) => {
                    tracing::debug!(%error, "ignoring transient SOCKS5 UDP recv error");
                    continue;
                }
                Err(error) => return Err(error.into()),
            },
        };
        if !source_allowed(source, client_ip, port) {
            continue;
        }
        let Ok((target, data)) = unpack(&buffer[..len]).await else {
            continue;
        };
        if port == 0 {
            port = source.port();
        }
        let mut flow = session.flow(target);
        flow.origin.client.source = source;
        let header = buffer[..len - data.len()].to_vec();
        sessions.send((source, header), &session.handler, flow, data.to_vec());
    }
}

struct Associate {
    control: Stream,
    socket: calibox_transport::udp::Association,
    header: Vec<u8>,
    target: Option<SocketAddr>,
    reply_peer: Option<SocketAddr>,
}

pub async fn associate(
    outbound: &Outbound,
    flow: Flow,
) -> Result<calibox_transport::udp::Association> {
    let config = &outbound.config;
    let options = ConnectOptions::default();
    let (server, port) = (&config.server, config.port);
    // A nested CONNECT stream's physical peer is not the SOCKS5 server.
    let (mut control, peer): (Stream, Host) = match &outbound.upstream.dialer {
        Some(dialer) => {
            let peer = match Host::from(server.as_str()) {
                Host::Ip(ip) => ip.to_canonical().into(),
                name => name,
            };
            (dialer.tcp(server, port).await?, peer)
        }
        None => {
            let socket = outbound.upstream.connect_tcp(server, port, &options);
            let socket = socket.await.context("connecting to upstream proxy")?;
            let peer = socket.peer_addr()?.ip().to_canonical().into();
            (Box::new(socket), peer)
        }
    };
    let unspecified: IpAddr = if peer.ip().is_some_and(|ip| ip.is_ipv6()) {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let relay = command(
        &mut control,
        config.auth.as_ref(),
        UDP_ASSOCIATE,
        &Target::new(unspecified, 0),
    )
    .await?;
    ensure!(relay.port != 0, "invalid SOCKS5 relay port");
    let host = match relay.host {
        Host::Ip(ip) if ip.to_canonical().is_unspecified() => peer,
        // Many servers do not know that they are behind a NAT.
        Host::Ip(ip) if peer.ip().is_some_and(|peer| is_behind_nat(ip, peer)) => peer,
        Host::Ip(ip) => ip.to_canonical().into(),
        name => name,
    };
    let socket = outbound
        .upstream
        .udp(&host.text(), relay.port, &options)
        .await?;
    let mut header = vec![0, 0, 0];
    AddressFormat::SOCKS.put(&mut header, &flow.target)?;
    let target = flow
        .target
        .addr()
        .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()));
    Ok(Box::new(Associate {
        control,
        socket,
        header,
        target,
        reply_peer: None,
    }))
}

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for Associate {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        let mut packet = self.header.clone();
        packet.extend(payload);
        self.socket.send(packet).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let mut packet = tokio::select! {
                _ = self.control.read_u8() => bail!("SOCKS5 UDP association closed"),
                result = self.socket.recv() => result?,
            };
            if let Ok((sender, data)) = unpack(&packet).await {
                self.reply_peer = match (self.target, sender.addr()) {
                    (Some(target), Some(peer)) => {
                        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
                        (peer != target && calibox_transport::udp::same_reply_family(target, peer))
                            .then_some(peer)
                    }
                    _ => None,
                };
                let header_len = packet.len() - data.len();
                packet.drain(..header_len);
                return Ok(packet);
            }
        }
    }
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.reply_peer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_nat_between_both_sides() {
        for (inside, outside, nat) in [
            ("172.20.0.5", "203.0.113.9", true),
            ("100.64.0.1", "203.0.113.9", true),
            ("::ffff:10.0.0.1", "203.0.113.9", true),
            ("fd00::1", "2001:db8::1", true),
            // Both are in the same network, or there is a VPN.
            ("172.20.0.5", "192.168.1.2", false),
            ("127.0.0.1", "127.0.0.1", false),
            ("100.64.0.1", "100.64.0.2", false),
            ("198.51.100.1", "203.0.113.9", false),
            ("198.51.100.1", "10.0.0.1", false),
            ("100.128.0.1", "203.0.113.9", false),
        ] {
            let found = is_behind_nat(inside.parse().unwrap(), outside.parse().unwrap());
            assert_eq!(found, nat, "{inside} {outside}");
        }
    }

    #[test]
    fn unspecified_port_allows_multiple_client_ports_from_same_ip() {
        let client_ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(source_allowed(
            "127.0.0.1:40001".parse().unwrap(),
            client_ip,
            0
        ));
        assert!(source_allowed(
            "127.0.0.1:40002".parse().unwrap(),
            client_ip,
            0
        ));
        assert!(source_allowed(
            "[::ffff:127.0.0.1]:40003".parse().unwrap(),
            client_ip,
            0
        ));
        assert!(!source_allowed(
            "127.0.0.2:40001".parse().unwrap(),
            client_ip,
            0
        ));

        // Explicit non-zero port remains enforced.
        assert!(source_allowed(
            "127.0.0.1:50000".parse().unwrap(),
            client_ip,
            50000
        ));
        assert!(!source_allowed(
            "127.0.0.1:50001".parse().unwrap(),
            client_ip,
            50000
        ));
    }
}
