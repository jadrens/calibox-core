//! SOCKS5 negotiation and TCP commands (RFC 1928, RFC 1929).
mod udp;

use crate::{Auth, HANDSHAKE, Session};
use anyhow::{Result, bail, ensure};
use calibox_transport::{AddressFormat, Flow, Stream, Target};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub use udp::associate;
pub(crate) use udp::unpack as unpack_udp;

const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

async fn field(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let len = input.read_u8().await?;
    ensure!(len > 0, "empty SOCKS5 field");
    let mut data = vec![0; len as usize];
    input.read_exact(&mut data).await?;
    Ok(data)
}

pub(crate) async fn read_target(input: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let target = AddressFormat::SOCKS.read(input).await?;
    ensure!(!target.host.is_empty(), "empty SOCKS5 host name");
    Ok(target)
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
        AddressFormat::SOCKS.put(&mut bytes, &addr.into())?;
    } else {
        bytes.extend([1, 0, 0, 0, 0, 0, 0]);
    }
    socket.write_all(&bytes).await?;
    Ok(())
}

async fn request(socket: &mut TcpStream, session: &mut Session) -> Result<(u8, Target)> {
    authenticate(socket, session).await?;
    let mut header = [0; 3];
    socket.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 request");
    match read_target(socket).await {
        Ok(target) => Ok((header[1], target)),
        Err(error) => {
            reply(socket, 8, None).await?;
            Err(error)
        }
    }
}

pub async fn serve(mut socket: TcpStream, mut session: Session) -> Result<()> {
    let (command, target) = timeout(HANDSHAKE, request(&mut socket, &mut session)).await??;
    match command {
        CONNECT if target.port != 0 => {
            const OK: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            const ERR: [u8; 10] = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
            session
                .relay_tcp(
                    socket,
                    target,
                    calibox_transport::TcpReply { ok: &OK, err: &ERR },
                )
                .await
        }
        UDP_ASSOCIATE => udp::serve(socket, session, target.port).await,
        CONNECT => reply(&mut socket, 1, None).await,
        _ => reply(&mut socket, 7, None).await,
    }
}

async fn command(
    socket: &mut Stream,
    auth: Option<&Auth>,
    cmd: u8,
    target: &Target,
) -> Result<Target> {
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
    AddressFormat::SOCKS.put(&mut bytes, target)?;
    socket.write_all(&bytes).await?;
    let mut header = [0; 3];
    socket.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 reply");
    ensure!(header[1] == 0, "SOCKS5 command failed (REP={})", header[1]);
    read_target(socket).await
}

pub async fn connect(mut socket: Stream, auth: Option<&Auth>, flow: Flow) -> Result<Stream> {
    command(&mut socket, auth, CONNECT, &flow.target).await?;
    Ok(socket)
}
