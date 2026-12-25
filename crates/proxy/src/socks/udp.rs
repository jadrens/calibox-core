use anyhow::{Result, bail, ensure};
use calibox_transport::{AddressFormat, Flow, Host, Target};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
};

use super::{UDP_ASSOCIATE, command, read_target, reply};
use crate::{Outbound, Session};

const MAX_DATAGRAM: usize = 65535;
const MAX_PENDING: usize = 64;

fn is_transient_udp_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::OutOfMemory
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
    ) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(error.raw_os_error(), Some(90 | 105)) {
        // EMSGSIZE | ENOBUFS
        return true;
    }
    #[cfg(target_os = "macos")]
    if matches!(error.raw_os_error(), Some(40 | 55)) {
        // EMSGSIZE | ENOBUFS
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10040 | 10055)) {
        // WSAEMSGSIZE | WSAENOBUFS
        return true;
    }
    false
}

async fn unpack(mut packet: &[u8]) -> Result<(Target, &[u8])> {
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
    let bound = SocketAddr::new(bound.ip().to_canonical(), bound.port());
    reply(&mut control, 0, Some(bound)).await?;
    let client_ip = session.peer.ip().to_canonical();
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
    control: calibox_transport::Stream,
    socket: calibox_transport::udp::Association,
    header: Vec<u8>,
}

pub async fn associate(
    outbound: &Outbound,
    flow: Flow,
) -> Result<calibox_transport::udp::Association> {
    let config = &outbound.config;
    // A nested CONNECT stream's physical peer is not the SOCKS5 server.
    let (mut control, peer): (calibox_transport::Stream, String) = match &outbound.dialer {
        Some(dialer) => (
            dialer.tcp(&config.server, config.port).await?,
            config
                .server
                .parse::<IpAddr>()
                .map(|ip| ip.to_canonical().to_string())
                .unwrap_or_else(|_| config.server.clone()),
        ),
        None => {
            let socket = outbound.dial_direct().await?;
            let peer = socket.peer_addr()?.ip().to_canonical();
            (Box::new(socket), peer.to_string())
        }
    };
    let unspecified = if peer.parse::<std::net::Ipv6Addr>().is_ok() {
        "::"
    } else {
        "0.0.0.0"
    };
    let relay = command(
        &mut control,
        config.auth.as_ref(),
        UDP_ASSOCIATE,
        &Target::new(unspecified, 0),
    )
    .await?;
    let port = relay.port;
    ensure!(port != 0, "invalid SOCKS5 relay port");
    let host = match relay.host {
        Host::Ip(ip) => {
            let ip = ip.to_canonical();
            if ip.is_unspecified() {
                peer
            } else {
                ip.to_string()
            }
        }
        Host::Domain(name) => name,
    };
    let socket: calibox_transport::udp::Association = if let Some(dialer) = &outbound.dialer {
        dialer.udp(&host, port).await?
    } else {
        let addresses = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip.to_canonical(), port)],
            Err(_) => {
                calibox_transport::net::resolve_host(&host, port, outbound.resolver.as_deref())
                    .await?
            }
        };
        let addresses = outbound.bind.filter_addresses(&addresses)?;
        let mut last_error = None;
        let mut connected = None;
        for addr in addresses {
            let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
            let socket =
                match calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), &outbound.bind)
                    .and_then(UdpSocket::from_std)
                {
                    Ok(socket) => socket,
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                };
            if let Err(error) = socket.connect(addr).await {
                last_error = Some(error);
                continue;
            }
            connected = Some(socket);
            break;
        }
        let socket = match connected {
            Some(socket) => socket,
            None => match last_error {
                Some(error) => return Err(error.into()),
                None => bail!("no SOCKS5 UDP relay address for {host}"),
            },
        };
        Box::new(calibox_transport::udp::Connected(socket))
    };
    let mut header = vec![0, 0, 0];
    AddressFormat::SOCKS.put(&mut header, &flow.target)?;
    Ok(Box::new(Associate {
        control,
        socket,
        header,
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
            if let Ok((_, data)) = unpack(&packet).await {
                let header_len = packet.len() - data.len();
                packet.drain(..header_len);
                return Ok(packet);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
