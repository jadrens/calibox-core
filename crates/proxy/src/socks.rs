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
    buf: [u8; 544],
    head: usize,
    tail: usize,
}

impl HandshakeBuf {
    fn new() -> Self {
        Self {
            buf: [0u8; 544],
            head: 0,
            tail: 0,
        }
    }

    async fn ensure<R: AsyncRead + Unpin>(&mut self, reader: &mut R, need: usize) -> Result<&[u8]> {
        if self.tail - self.head < need {
            if self.head > 0 && self.head + need > self.buf.len() {
                self.buf.copy_within(self.head..self.tail, 0);
                self.tail -= self.head;
                self.head = 0;
            }
            ensure!(
                self.head + need <= self.buf.len(),
                "SOCKS5 header too large"
            );
            while self.tail - self.head < need {
                let n = reader.read(&mut self.buf[self.tail..]).await?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
                self.tail += n;
            }
        }
        Ok(&self.buf[self.head..self.head + need])
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.head += n;
    }

    #[inline]
    fn remainder(&self) -> &[u8] {
        &self.buf[self.head..self.tail]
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
    ensure!(nmethods > 0, "empty SOCKS5 field");
    let frame = hb.ensure(socket, 2 + nmethods).await?;
    let method = if session.auth.is_empty() { 0 } else { 2 };
    let accepted = frame[2..2 + nmethods].contains(&method);
    hb.consume(2 + nmethods);
    if !accepted {
        socket.write_all(&[5, 0xff]).await?;
        bail!("no acceptable SOCKS5 auth method");
    }
    socket.write_all(&[5, method]).await?;
    if !session.auth.is_empty() {
        let auth_head = hb.ensure(socket, 2).await?;
        ensure!(auth_head[0] == 1, "invalid SOCKS5 auth version");
        let ulen = usize::from(auth_head[1]);
        ensure!(ulen > 0, "empty SOCKS5 field");
        let with_plen = hb.ensure(socket, 2 + ulen + 1).await?;
        let plen = usize::from(with_plen[2 + ulen]);
        ensure!(plen > 0, "empty SOCKS5 field");
        let full = hb.ensure(socket, 3 + ulen + plen).await?;
        let username = &full[2..2 + ulen];
        let password = &full[3 + ulen..3 + ulen + plen];
        session.user = session.auth.iter().position(|auth| {
            username == auth.username.as_bytes() && password == auth.password.as_bytes()
        });
        hb.consume(3 + ulen + plen);
        let valid = session.user.is_some();
        socket.write_all(&[1, u8::from(!valid)]).await?;
        ensure!(valid, "SOCKS5 authentication failed");
    }
    Ok(())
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
        let bytes = [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
        socket.write_all(&bytes).await?;
    }
    Ok(())
}

async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    hb: &mut HandshakeBuf,
    session: &mut Session,
) -> Result<(u8, Target)> {
    authenticate(socket, hb, session).await?;
    let header = hb.ensure(socket, 4).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 request");
    let (cmd, atyp) = (header[1], header[3]);
    let parsed: Result<(usize, Target)> = async {
        let total = match atyp {
            1 => 4 + 4 + 2,
            4 => 4 + 16 + 2,
            3 => {
                let h5 = hb.ensure(socket, 5).await?;
                4 + 1 + usize::from(h5[4]) + 2
            }
            other => bail!("invalid address type {other}"),
        };
        let raw = hb.ensure(socket, total).await?;
        let (target, rest) = AddressFormat::SOCKS
            .split(&raw[3..total])?
            .ok_or_else(|| anyhow::anyhow!("truncated SOCKS5 target"))?;
        debug_assert!(rest.is_empty());
        ensure!(!target.host.is_empty(), "empty SOCKS5 host name");
        Ok((total, target))
    }
    .await;
    match parsed {
        Ok((total, target)) => {
            hb.consume(total);
            Ok((cmd, target))
        }
        Err(error) => {
            reply(socket, 8, None).await?;
            Err(error)
        }
    }
}

pub async fn serve(mut socket: TcpStream, mut session: Session) -> Result<()> {
    let mut hb = HandshakeBuf::new();
    let (command, target) =
        timeout(HANDSHAKE, request(&mut socket, &mut hb, &mut session)).await??;
    match command {
        CONNECT if target.port != 0 => {
            const OK: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            const ERR: [u8; 10] = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
            if hb.remainder().is_empty() {
                session
                    .relay_tcp(
                        socket,
                        target,
                        calibox_transport::TcpReply { ok: &OK, err: &ERR },
                    )
                    .await
            } else {
                let (mut upstream, close) = match session.connect(target).await {
                    Ok(s) => s,
                    Err(error) => {
                        let _ = socket.write_all(&ERR).await;
                        return Err(error);
                    }
                };
                socket.write_all(&OK).await?;
                upstream.write_all(hb.remainder()).await?;
                upstream.flush().await?;
                close
                    .run_until_cancelled(calibox_transport::relay::copy_bidirectional_with_sizes(
                        &mut socket,
                        &mut upstream,
                        65536,
                        65536,
                    ))
                    .await
                    .transpose()?;
                Ok(())
            }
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
}
