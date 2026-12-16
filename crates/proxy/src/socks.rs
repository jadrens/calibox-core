//! SOCKS5 negotiation and TCP commands (RFC 1928, RFC 1929).
mod udp;

use crate::{Auth, HANDSHAKE, Session};
use anyhow::{Result, bail, ensure};
use calibox_transport::{Flow, Stream};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};

pub use udp::associate;

const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

async fn field(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let len = input.read_u8().await?;
    ensure!(len > 0, "empty SOCKS5 field");
    let mut data = vec![0; len as usize];
    input.read_exact(&mut data).await?;
    Ok(data)
}

async fn address(input: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    let host = match input.read_u8().await? {
        1 => Ipv4Addr::from(input.read_u32().await?).to_string(),
        3 => String::from_utf8(field(input).await?)?,
        4 => Ipv6Addr::from(input.read_u128().await?).to_string(),
        _ => bail!("invalid SOCKS5 address type"),
    };
    Ok((host, input.read_u16().await?))
}

fn put_address(buf: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
        Err(_) => {
            ensure!(
                (1..=255).contains(&host.len()),
                "invalid SOCKS5 hostname length"
            );
            buf.extend([3, host.len() as u8]);
            buf.extend(host.as_bytes());
        }
    }
    buf.extend(port.to_be_bytes());
    Ok(())
}

async fn authenticate(socket: &mut TcpStream, session: &mut Session) -> Result<()> {
    ensure!(socket.read_u8().await? == 5, "expected SOCKS5 greeting");
    let methods = field(socket).await?;
    let method = if session.auth.is_empty() { 0 } else { 2 };
    if !methods.contains(&method) {
        socket.write_all(&[5, 0xff]).await?;
        bail!("no acceptable SOCKS5 auth method");
    }
    socket.write_all(&[5, method]).await?;
    if !session.auth.is_empty() {
        ensure!(socket.read_u8().await? == 1, "invalid SOCKS5 auth version");
        let username = field(socket).await?;
        let password = field(socket).await?;
        session.user = session.auth.iter().position(|auth| {
            username == auth.username.as_bytes() && password == auth.password.as_bytes()
        });
        let valid = session.user.is_some();
        socket.write_all(&[1, u8::from(!valid)]).await?;
        ensure!(valid, "SOCKS5 authentication failed");
    }
    Ok(())
}

async fn reply(socket: &mut TcpStream, code: u8, bound: Option<SocketAddr>) -> Result<()> {
    let mut bytes = vec![5, code, 0];
    if let Some(addr) = bound {
        put_address(&mut bytes, &addr.ip().to_string(), addr.port())?;
    } else {
        bytes.extend([1, 0, 0, 0, 0, 0, 0]);
    }
    socket.write_all(&bytes).await?;
    Ok(())
}

async fn request(socket: &mut TcpStream, session: &mut Session) -> Result<(u8, String, u16)> {
    authenticate(socket, session).await?;
    let mut header = [0; 3];
    socket.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 request");
    match address(socket).await {
        Ok((host, port)) => Ok((header[1], host, port)),
        Err(error) => {
            reply(socket, 8, None).await?;
            Err(error)
        }
    }
}

pub async fn serve(mut socket: TcpStream, mut session: Session) -> Result<()> {
    let (command, host, port) = timeout(HANDSHAKE, request(&mut socket, &mut session)).await??;
    match command {
        CONNECT if port != 0 => {
            let (mut stream, close) = match session.connect(host, port).await {
                Ok(stream) => stream,
                Err(error) => {
                    reply(&mut socket, 1, None).await?;
                    return Err(error);
                }
            };
            reply(&mut socket, 0, None).await?;
            close
                .run_until_cancelled(copy_bidirectional(&mut socket, &mut stream))
                .await
                .transpose()?;
            Ok(())
        }
        UDP_ASSOCIATE => udp::serve(socket, session, port).await,
        CONNECT => reply(&mut socket, 1, None).await,
        _ => reply(&mut socket, 7, None).await,
    }
}

async fn command(
    socket: &mut TcpStream,
    auth: Option<&Auth>,
    cmd: u8,
    host: &str,
    port: u16,
) -> Result<(String, u16)> {
    let method = if auth.is_some() { 2 } else { 0 };
    socket.write_all(&[5, 1, method]).await?;
    let mut response = [0; 2];
    socket.read_exact(&mut response).await?;
    ensure!(response == [5, method], "SOCKS5 method rejected");
    if let Some(auth) = auth {
        let mut bytes = vec![1, auth.username.len() as u8];
        bytes.extend(auth.username.as_bytes());
        bytes.push(auth.password.len() as u8);
        bytes.extend(auth.password.as_bytes());
        socket.write_all(&bytes).await?;
        socket.read_exact(&mut response).await?;
        ensure!(response == [1, 0], "SOCKS5 authentication rejected");
    }
    let mut bytes = vec![5, cmd, 0];
    put_address(&mut bytes, host, port)?;
    socket.write_all(&bytes).await?;
    let mut header = [0; 3];
    socket.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 reply");
    ensure!(header[1] == 0, "SOCKS5 command failed (REP={})", header[1]);
    address(socket).await
}

pub async fn connect(mut socket: TcpStream, auth: Option<&Auth>, flow: Flow) -> Result<Stream> {
    command(&mut socket, auth, CONNECT, &flow.host, flow.port).await?;
    Ok(Box::new(socket))
}
