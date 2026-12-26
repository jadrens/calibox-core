use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use base64::Engine;
use calibox_dirtls::{Inbound, Outbound, Proxy, Server};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x25519_dalek::{PublicKey, StaticSecret};

struct DirectLoopback;

#[async_trait]
impl Handler for DirectLoopback {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr: SocketAddr = format!("{}:{}", flow.target.host, flow.target.port).parse()?;
        Ok(Box::new(TcpStream::connect(addr).await?))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        Ok(None)
    }
}

fn self_signed_tls(host: &str) -> Result<(TlsAcceptor, TlsConnector)> {
    let certified = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| anyhow::anyhow!("private key: {e}"))?;

    let server_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;
    let client_cfg = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();

    Ok((
        TlsAcceptor::from(Arc::new(server_cfg)),
        TlsConnector::from(Arc::new(client_cfg)),
    ))
}

async fn spawn_tcp_echo() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                if sock.read_to_end(&mut req).await.is_ok() {
                    let mut resp = b"TCP:".to_vec();
                    resp.extend_from_slice(&req);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    Ok((addr, handle))
}

async fn spawn_tls_server(
    acceptor: TlsAcceptor,
    reply_prefix: &'static [u8],
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Peek first byte: TLS record (0x16) vs plaintext fallback probe.
                let mut peek = [0u8; 1];
                if sock.peek(&mut peek).await.ok() == Some(1) && peek[0] == 0x16 {
                    if let Ok(mut tls) = acceptor.accept(sock).await {
                        let mut buf = vec![0u8; 16 * 1024];
                        if let Ok(n) = tls.read(&mut buf).await {
                            let mut resp = reply_prefix.to_vec();
                            resp.extend_from_slice(&buf[..n]);
                            let _ = tls.write_all(&resp).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                } else {
                    // The relay can deliver the request in pieces.
                    let mut resp = b"FALLBACK:".to_vec();
                    while !resp.ends_with(b"\r\n\r\n") {
                        match sock.read_buf(&mut resp).await {
                            Ok(n) if n > 0 => {}
                            _ => return,
                        }
                    }
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    Ok((addr, handle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_vision_tcp_inner_tls_fallback_and_udp443() -> Result<()> {
    let (cover_acceptor, _cover_connector) = self_signed_tls("cover.example")?;
    let (cover_addr, cover_task) = spawn_tls_server(cover_acceptor, b"COVER:").await?;
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo().await?;
    let (inner_acceptor, inner_connector) = self_signed_tls("inner.example")?;
    let (inner_tls_addr, inner_tls_task) = spawn_tls_server(inner_acceptor, b"TLS13:").await?;

    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |k: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();

    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "reality",
            "config": {
                "private-key": encode(private.to_bytes()),
                "server-names": ["cover.example", "alt.example"],
                "target": cover_addr.to_string(),
                "short-ids": ["01", "ab"],
                "flow": "xtls-rprx-vision"
            }
        }
    }))?;
    let server = Server::new(inbound)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let listen_addr = bound.local_addr()?;

    let serve_task = tokio::spawn(async move {
        let _ = server
            .serve(bound, "vless-rv-in".into(), Arc::new(DirectLoopback))
            .await;
    });

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "uuid": uuid,
        "transport": {
            "type": "reality",
            "config": {
                "public-key": encode(public),
                "server-name": "alt.example",
                "short-id": "ab",
                "flow": "xtls-rprx-vision"
            }
        }
    }))?;
    let outbound = Arc::new(Outbound::new(proxy)?);

    // 1. Plain TCP relay + half-close over REALITY with Vision (secondary cover SNI).
    let payload = vec![0x3Cu8; 32 * 1024];
    let mut stream = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow::new(
            Target::new(tcp_echo_addr.ip().to_string(), tcp_echo_addr.port()),
            Origin::new("test", "127.0.0.1:10001".parse()?).user(0),
        )),
    )
    .await??;
    stream.write_all(&payload).await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut got)).await??;
    let mut expected = b"TCP:".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(got, expected);

    // 2. Inner TLS 1.3 handshake + application data (Vision padding -> direct copy, no DirTLS splice).
    let inner_raw = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow::new(
            Target::new(inner_tls_addr.ip().to_string(), inner_tls_addr.port()),
            Origin::new("test", "127.0.0.1:10002".parse()?).user(0),
        )),
    )
    .await??;
    let mut inner_tls = timeout(
        Duration::from_secs(5),
        inner_connector.connect(ServerName::try_from("inner.example")?, inner_raw),
    )
    .await??;
    let msg = b"hello-inner-tls13-over-reality-with-vision";
    inner_tls.write_all(msg).await?;
    inner_tls.flush().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), inner_tls.read_to_end(&mut reply)).await??;
    let mut expected_tls = b"TLS13:".to_vec();
    expected_tls.extend_from_slice(msg);
    assert_eq!(reply, expected_tls);

    // 3. Plaintext non-REALITY client falls back to `target` without Identity.
    let mut probe = TcpStream::connect(listen_addr).await?;
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
    let mut fb_reply = Vec::new();
    timeout(Duration::from_secs(5), probe.read_to_end(&mut fb_reply)).await??;
    assert_eq!(fb_reply, b"FALLBACK:GET / HTTP/1.1\r\n\r\n");

    // 4. flow: xtls-rprx-vision blocks UDP/443.
    let udp443_res = outbound
        .associate(Flow::new(
            Target::new("127.0.0.1", 443),
            Origin::new("test", "127.0.0.1:10003".parse()?).user(0),
        ))
        .await;
    assert!(udp443_res.is_err());

    serve_task.abort();
    cover_task.abort();
    tcp_echo_task.abort();
    inner_tls_task.abort();
    Ok(())
}

type Bytes = Arc<Mutex<Vec<u8>>>;

/// Records what is written to a stream.
struct Tap<S>(S, Bytes);

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = std::task::ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        self.1.lock().unwrap().extend_from_slice(&buf[..written]);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Forwards connections to `to` and records what the clients send.
async fn spawn_wire(to: SocketAddr) -> Result<(SocketAddr, Bytes)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let wire = Bytes::default();
    let seen = wire.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut server = Tap(TcpStream::connect(to).await?, seen);
                tokio::io::copy_bidirectional(&mut client, &mut server).await
            });
        }
    });
    Ok((addr, wire))
}

/// Talks TLS 1.3 through REALITY. Tells whether the end of the inner ciphertext was on the wire
/// as it was, which means that it was copied directly.
async fn copied_directly(client_flow: &str, server_flow: &str) -> Result<bool> {
    let (cover_acceptor, _) = self_signed_tls("cover.example")?;
    let (cover_addr, _) = spawn_tls_server(cover_acceptor, b"COVER:").await?;
    let (inner_acceptor, connector) = self_signed_tls("inner.example")?;
    let inner = TcpListener::bind("127.0.0.1:0").await?;
    let inner_addr = inner.local_addr()?;
    tokio::spawn(async move {
        let mut tls = inner_acceptor.accept(inner.accept().await?.0).await?;
        let mut buf = [0u8; 4096];
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                return anyhow::Ok(());
            }
            tls.write_all(&buf[..n]).await?;
        }
    });

    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&private).to_bytes();
    let encode = |k: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k);
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let server = Server::new(serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid, "transconf-override": { "flow": server_flow } }],
        "transport": { "type": "reality", "config": {
            "private-key": encode(private.to_bytes()),
            "server-name": "cover.example",
            "target": cover_addr.to_string(),
            "short-id": "01"
        } }
    }))?)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let (wire_addr, wire) = spawn_wire(bound.local_addr()?).await?;
    tokio::spawn(server.serve(bound, "in".into(), Arc::new(DirectLoopback)));
    let outbound = Arc::new(Outbound::new(serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": wire_addr.port(),
        "uuid": uuid,
        "transport": { "type": "reality", "config": {
            "public-key": encode(public),
            "server-name": "cover.example",
            "short-id": "01",
            "flow": client_flow
        } }
    }))?)?);

    let stream = outbound
        .connect(Flow::new(
            Target::new("127.0.0.1", inner_addr.port()),
            Origin::new("test", "127.0.0.1:10001".parse()?).user(0),
        ))
        .await?;
    let sent = Bytes::default();
    let mut tls = connector
        .connect(
            ServerName::try_from("inner.example")?,
            Tap(stream, sent.clone()),
        )
        .await?;
    let message = [0x5A; 1024];
    for _ in 0..16 {
        tls.write_all(&message).await?;
        tls.flush().await?;
        let mut reply = [0; 1024];
        tls.read_exact(&mut reply).await?;
        assert_eq!(reply, message);
    }
    let sent = sent.lock().unwrap();
    let end = &sent[sent.len() - 256..];
    let wire = wire.lock().unwrap();
    Ok(wire.windows(end.len()).any(|part| part == end))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_copies_directly_only_with_vision() -> Result<()> {
    let limit = Duration::from_secs(10);
    let vision = "xtls-rprx-vision";
    assert!(timeout(limit, copied_directly(vision, vision)).await??);
    assert!(!timeout(limit, copied_directly("", "")).await??);
    for (client, server) in [(vision, ""), ("", vision)] {
        let result = timeout(limit, copied_directly(client, server)).await;
        assert!(!matches!(result, Ok(Ok(_))), "{client:?} {server:?}");
    }
    Ok(())
}
