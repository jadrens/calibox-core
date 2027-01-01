//! SOCKS5 negotiation and TCP commands (RFC 1928, RFC 1929).
mod udp;

use crate::{Auth, HANDSHAKE, Session};
use anyhow::{Result, bail, ensure};
use calibox_transport::{AddressFormat, Flow, Stream, Target};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub use udp::associate;
pub(crate) use udp::unpack as unpack_udp;

const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

struct HandshakeBuf {
    buf: Vec<u8>,
    head: usize,
}

impl HandshakeBuf {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(1024),
            head: 0,
        }
    }

    fn with_initial(buf: Vec<u8>) -> Self {
        Self { buf, head: 0 }
    }

    async fn ensure<R: AsyncRead + Unpin>(&mut self, reader: &mut R, need: usize) -> Result<&[u8]> {
        ensure!(need <= 544, "SOCKS5 header too large");
        while self.buf.len() - self.head < need {
            if self.head > 0 {
                self.buf.copy_within(self.head.., 0);
                let new_len = self.buf.len() - self.head;
                self.buf.truncate(new_len);
                self.head = 0;
            }
            let old_len = self.buf.len();
            self.buf.resize((old_len + 512).max(1024), 0);
            let n = reader.read(&mut self.buf[old_len..]).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            self.buf.truncate(old_len + n);
        }
        Ok(&self.buf[self.head..self.head + need])
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.head += n;
    }

    #[inline]
    fn remainder(&self) -> &[u8] {
        &self.buf[self.head..]
    }
}

pub(crate) async fn read_target(input: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let target = AddressFormat::SOCKS.read(input).await?;
    ensure!(!target.host.is_empty(), "empty SOCKS5 host name");
    Ok(target)
}

async fn authenticate<R: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut R,
    hb: &mut HandshakeBuf,
    session: &mut Session,
) -> Result<()> {
    let head = hb.ensure(socket, 2).await?;
    ensure!(head[0] == 5, "expected SOCKS5 greeting");
    let nmethods = usize::from(head[1]);
    let frame = hb.ensure(socket, 2 + nmethods).await?;
    let method = if session.auth.is_empty() { 0 } else { 2 };
    let accepted = frame[2..2 + nmethods].contains(&method);
    hb.consume(2 + nmethods);
    if !accepted {
        socket.write_all(&[5, 0xff]).await?;
        socket.flush().await?;
        bail!("no acceptable SOCKS5 auth method");
    }
    socket.write_all(&[5, method]).await?;
    socket.flush().await?;
    if !session.auth.is_empty() {
        let ver = hb.ensure(socket, 1).await?[0];
        if ver != 1 {
            socket.write_all(&[1, 1]).await?;
            socket.flush().await?;
            bail!("invalid SOCKS5 auth version");
        }
        let auth_head = hb.ensure(socket, 2).await?;
        let ulen = usize::from(auth_head[1]);
        let with_plen = hb.ensure(socket, 2 + ulen + 1).await?;
        let plen = usize::from(with_plen[2 + ulen]);
        let full = hb.ensure(socket, 3 + ulen + plen).await?;
        let username = &full[2..2 + ulen];
        let password = &full[3 + ulen..3 + ulen + plen];
        session.user = (ulen > 0 && plen > 0)
            .then(|| {
                session.auth.iter().position(|auth| {
                    username == auth.username.as_bytes() && password == auth.password.as_bytes()
                })
            })
            .flatten();
        hb.consume(3 + ulen + plen);
        let valid = session.user.is_some();
        socket.write_all(&[1, u8::from(!valid)]).await?;
        socket.flush().await?;
        ensure!(valid, "SOCKS5 authentication failed");
    }
    Ok(())
}

const fn reply_frame(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn connect_err_reply(error: &anyhow::Error) -> &'static [u8] {
    const GENERAL: [u8; 10] = reply_frame(1);
    const NOT_ALLOWED: [u8; 10] = reply_frame(2);
    const NET_UNREACH: [u8; 10] = reply_frame(3);
    const HOST_UNREACH: [u8; 10] = reply_frame(4);
    const REFUSED: [u8; 10] = reply_frame(5);

    for cause in error.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            match io_err.kind() {
                std::io::ErrorKind::PermissionDenied => return &NOT_ALLOWED,
                std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::NetworkDown => {
                    return &NET_UNREACH;
                }
                std::io::ErrorKind::HostUnreachable => return &HOST_UNREACH,
                std::io::ErrorKind::ConnectionRefused => return &REFUSED,
                _ => {}
            }
        }
        if cause.to_string() == "route rejected" {
            return &NOT_ALLOWED;
        }
    }
    &GENERAL
}

async fn reply<W: AsyncWrite + Unpin>(
    socket: &mut W,
    code: u8,
    bound: Option<SocketAddr>,
) -> Result<()> {
    if let Some(addr) = bound {
        let mut bytes = Vec::with_capacity(22);
        bytes.extend_from_slice(&[5, code, 0]);
        AddressFormat::SOCKS.put(&mut bytes, &addr.into())?;
        socket.write_all(&bytes).await?;
    } else {
        socket.write_all(&reply_frame(code)).await?;
    }
    socket.flush().await?;
    Ok(())
}

async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    hb: &mut HandshakeBuf,
    session: &mut Session,
) -> Result<(u8, Target)> {
    authenticate(socket, hb, session).await?;
    let header = hb.ensure(socket, 4).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(socket, 1, None).await?;
        bail!("invalid SOCKS5 request");
    }
    let (cmd, atyp) = (header[1], header[3]);
    let total = match atyp {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            let h5 = hb.ensure(socket, 5).await?;
            4 + 1 + usize::from(h5[4]) + 2
        }
        other => {
            let code = if matches!(cmd, CONNECT | UDP_ASSOCIATE) {
                8
            } else {
                7
            };
            reply(socket, code, None).await?;
            bail!("invalid address type {other}");
        }
    };
    let raw = hb.ensure(socket, total).await?;
    let target = match AddressFormat::SOCKS.split(&raw[3..total]) {
        Ok(Some((target, rest))) if !target.host.is_empty() => {
            debug_assert!(rest.is_empty());
            target
        }
        Ok(_) => {
            reply(socket, 1, None).await?;
            bail!("empty SOCKS5 host name");
        }
        Err(error) => {
            reply(socket, 1, None).await?;
            return Err(error);
        }
    };
    hb.consume(total);
    Ok((cmd, target))
}

pub async fn serve(mut socket: TcpStream, mut session: Session) -> Result<()> {
    let mut hb = HandshakeBuf::new();
    let (command, target) =
        timeout(HANDSHAKE, request(&mut socket, &mut hb, &mut session)).await??;
    match command {
        CONNECT if target.port != 0 => {
            const OK: [u8; 10] = reply_frame(0);
            const ERR: [u8; 10] = reply_frame(1);
            session
                .relay_tcp_with_prefix(
                    socket,
                    target,
                    hb.remainder(),
                    calibox_transport::TcpReply {
                        ok: &OK,
                        err: &ERR,
                        map_err: Some(connect_err_reply),
                    },
                )
                .await
        }
        UDP_ASSOCIATE => udp::serve(socket, session, target.port).await,
        CONNECT => reply(&mut socket, 1, None).await,
        _ => reply(&mut socket, 7, None).await,
    }
}

async fn command_buffered<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    hb: &mut HandshakeBuf,
    auth: Option<&Auth>,
    cmd: u8,
    target: &Target,
) -> Result<Target> {
    let method = if auth.is_some() { 2 } else { 0 };
    socket.write_all(&[5, 1, method]).await?;
    socket.flush().await?;
    let response = hb.ensure(socket, 2).await?;
    ensure!(response == [5, method], "SOCKS5 method rejected");
    hb.consume(2);
    if let Some(auth) = auth {
        let ulen = auth.username.len();
        let plen = auth.password.len();
        ensure!(
            (1..=255).contains(&ulen) && (1..=255).contains(&plen),
            "invalid SOCKS5 credentials length"
        );
        let mut frame = [0u8; 515];
        frame[0] = 1;
        frame[1] = ulen as u8;
        frame[2..2 + ulen].copy_from_slice(auth.username.as_bytes());
        frame[2 + ulen] = plen as u8;
        frame[3 + ulen..3 + ulen + plen].copy_from_slice(auth.password.as_bytes());
        let write_res = async {
            socket.write_all(&frame[..3 + ulen + plen]).await?;
            socket.flush().await
        }
        .await;
        frame[..3 + ulen + plen].fill(0);
        write_res?;
        let auth_resp = hb.ensure(socket, 2).await?;
        ensure!(auth_resp == [1, 0], "SOCKS5 authentication rejected");
        hb.consume(2);
    }
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(&[5, cmd, 0]);
    AddressFormat::SOCKS.put(&mut bytes, target)?;
    socket.write_all(&bytes).await?;
    socket.flush().await?;
    let header = hb.ensure(socket, 3).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 reply");
    ensure!(header[1] == 0, "SOCKS5 command failed (REP={})", header[1]);
    let head4 = hb.ensure(socket, 4).await?;
    let total = match head4[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            let h5 = hb.ensure(socket, 5).await?;
            4 + 1 + usize::from(h5[4]) + 2
        }
        other => bail!("invalid address type {other}"),
    };
    let raw = hb.ensure(socket, total).await?;
    let (bound, rest) = AddressFormat::SOCKS
        .split(&raw[3..total])?
        .ok_or_else(|| anyhow::anyhow!("truncated SOCKS5 target"))?;
    debug_assert!(rest.is_empty());
    ensure!(!bound.host.is_empty(), "empty SOCKS5 host name");
    hb.consume(total);
    Ok(bound)
}

pub(super) async fn command(
    socket: &mut Stream,
    auth: Option<&Auth>,
    cmd: u8,
    target: &Target,
) -> Result<Target> {
    let mut hb = HandshakeBuf::new();
    command_buffered(socket, &mut hb, auth, cmd, target).await
}

pub async fn connect(socket: Stream, auth: Option<&Auth>, flow: Flow) -> Result<Stream> {
    match calibox_transport::relay::take_raw_tcp(socket) {
        Ok((mut tcp, initial)) => {
            let mut hb = HandshakeBuf::with_initial(initial);
            command_buffered(&mut tcp, &mut hb, auth, CONNECT, &flow.target).await?;
            Ok(calibox_transport::relay::PrefixedStream::boxed(
                tcp,
                hb.remainder(),
            ))
        }
        Err(mut stream) => {
            let mut hb = HandshakeBuf::new();
            command_buffered(&mut stream, &mut hb, auth, CONNECT, &flow.target).await?;
            Ok(calibox_transport::relay::PrefixedStream::wrap_stream(
                stream,
                hb.remainder(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, ready},
    };
    use tokio::io::ReadBuf;

    struct DummyHandler;

    #[async_trait::async_trait]
    impl calibox_transport::Handler for DummyHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            bail!("unused")
        }
    }

    struct ReadCountingDuplex {
        inner: tokio::io::DuplexStream,
        reads: Arc<AtomicUsize>,
    }

    impl AsyncRead for ReadCountingDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
            if res.is_ok() && buf.filled().len() > before {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(res)
        }
    }

    impl tokio::io::AsyncWrite for ReadCountingDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn buffered_socks5_handshake_uses_two_reads_and_preserves_pipelined_tail() {
        let (mut client, server_raw) = tokio::io::duplex(4096);
        let reads = Arc::new(AtomicUsize::new(0));
        let mut server = ReadCountingDuplex {
            inner: server_raw,
            reads: reads.clone(),
        };
        let mut session = Session {
            name: "in".into(),
            interface: None,
            peer: "127.0.0.1:12345".parse().unwrap(),
            auth: Vec::<Auth>::new().into(),
            user: None,
            label: None,
            handler: Arc::new(DummyHandler),
        };

        let client_task = tokio::spawn(async move {
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut method_reply = [0u8; 2];
            client.read_exact(&mut method_reply).await.unwrap();
            assert_eq!(method_reply, [5, 0]);
            // CONNECT 127.0.0.1:8080 + pipelined 4-byte payload in one write.
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, b'P', b'I', b'N', b'G'])
                .await
                .unwrap();
        });

        let mut hb = HandshakeBuf::new();
        let (cmd, target) = request(&mut server, &mut hb, &mut session).await.unwrap();
        client_task.await.unwrap();

        assert_eq!(cmd, CONNECT);
        assert_eq!(target, Target::new("127.0.0.1", 8080));
        assert_eq!(reads.load(Ordering::Relaxed), 2);
        assert_eq!(hb.remainder(), b"PING");
    }

    #[test]
    fn maps_connect_errors_to_rfc1928_rep_codes() {
        let check = |err: anyhow::Error, expected: u8| {
            let reply = connect_err_reply(&err);
            assert_eq!(reply, &[5, expected, 0, 1, 0, 0, 0, 0, 0, 0]);
        };
        check(
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into(),
            5,
        );
        check(
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
                .context("dial failed"),
            5,
        );
        check(
            std::io::Error::from(std::io::ErrorKind::NetworkUnreachable).into(),
            3,
        );
        check(
            std::io::Error::from(std::io::ErrorKind::NetworkDown).into(),
            3,
        );
        check(
            std::io::Error::from(std::io::ErrorKind::HostUnreachable).into(),
            4,
        );
        check(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied).into(),
            2,
        );
        check(anyhow::anyhow!("route rejected"), 2);
        check(anyhow::anyhow!("other upstream error"), 1);
    }
}
