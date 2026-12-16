use anyhow::{Result, bail, ensure};
use calibox_transport::Flow;
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
};

use super::{UDP_ASSOCIATE, address, command, put_address, reply};
use crate::{Outbound, Session};

const MAX_DATAGRAM: usize = 65535;
const MAX_PENDING: usize = 64;

async fn unpack(mut packet: &[u8]) -> Result<(String, u16, &[u8])> {
    ensure!(
        packet.starts_with(&[0, 0, 0]),
        "invalid or fragmented SOCKS5 UDP datagram"
    );
    packet = &packet[3..];
    let (host, port) = address(&mut packet).await?;
    ensure!(port != 0, "invalid SOCKS5 UDP port");
    Ok((host, port, packet))
}

pub(super) async fn serve(mut control: TcpStream, session: Session, mut port: u16) -> Result<()> {
    let bind = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = match calibox_transport::net::bind_udp(bind).await {
        Ok(socket) => socket,
        Err(error) => {
            reply(&mut control, 1, None).await?;
            return Err(error.into());
        }
    };
    reply(&mut control, 0, Some(socket.local_addr()?)).await?;
    let mut buffer = vec![0; MAX_DATAGRAM];
    let mut sessions = calibox_transport::udp::Sessions::<(SocketAddr, Vec<u8>)>::new(MAX_PENDING);
    sessions.set_reply_peer(|(_, header), peer| {
        header.truncate(3);
        put_address(header, &peer.ip().to_string(), peer.port()).expect("valid UDP peer");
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
            result = socket.recv_from(&mut buffer) => result?,
        };
        if source.ip() != session.peer.ip() || (port != 0 && source.port() != port) {
            continue;
        }
        let Ok((host, target_port, data)) = unpack(&buffer[..len]).await else {
            continue;
        };
        port = source.port();
        let flow = Flow {
            source,
            ..session.flow(host, target_port)
        };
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
            config.server.clone(),
        ),
        None => {
            let socket = outbound.dial_direct().await?;
            let peer = socket.peer_addr()?.ip();
            (Box::new(socket), peer.to_string())
        }
    };
    let unspecified = if peer.parse::<std::net::Ipv6Addr>().is_ok() {
        "::"
    } else {
        "0.0.0.0"
    };
    let (relay, port) = command(
        &mut control,
        config.auth.as_ref(),
        UDP_ASSOCIATE,
        unspecified,
        0,
    )
    .await?;
    ensure!(port != 0, "invalid SOCKS5 relay port");
    let host = if relay.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        peer
    } else {
        relay
    };
    let socket: calibox_transport::udp::Association = if let Some(dialer) = &outbound.dialer {
        dialer.udp(&host, port).await?
    } else {
        let socket = UdpSocket::from_std(calibox_transport::net::udp_socket((unspecified, 0))?)?;
        socket.connect((host.as_str(), port)).await?;
        Box::new(calibox_transport::udp::Connected(socket))
    };
    let mut header = vec![0, 0, 0];
    put_address(&mut header, &flow.host, flow.port)?;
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
            if let Ok((_, _, data)) = unpack(&packet).await {
                let header_len = packet.len() - data.len();
                packet.drain(..header_len);
                return Ok(packet);
            }
        }
    }
}
