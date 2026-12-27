//! Connections that end early: targets that close without a byte or that the
//! server cannot reach.
use crate::{
    Outbound, Server,
    config::{Id, sample},
    outbound::OutboundMode,
    relay::{DRAIN_LIMIT, DRAIN_TIMEOUT, close_gracefully},
    vision::Reader,
};
use anyhow::{Result, bail};
use calibox_reality::{RealityClientConfig, RealityClientConnection};
use calibox_transport::{Flow, Handler, Origin, Stream, Target, udp::Association};
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant, sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(8);

fn to(port: u16) -> Flow {
    Flow::new(
        Target::new("origin.example", port),
        Origin::new("test", "127.0.0.1:9".parse().unwrap()),
    )
}

/// A resolver failure that arrives after the client's first data.
#[derive(Default)]
struct Unreachable(AtomicUsize);
impl Unreachable {
    async fn fail<T>(&self) -> Result<T> {
        self.0.fetch_add(1, Ordering::SeqCst);
        sleep(Duration::from_millis(200)).await;
        bail!("no such host")
    }
}
#[async_trait::async_trait]
impl Handler for Unreachable {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        self.fail().await
    }
    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        self.fail().await
    }
}

struct To(SocketAddr);
#[async_trait::async_trait]
impl Handler for To {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        Ok(Box::new(TcpStream::connect(self.0).await?))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
        Some(calibox_transport::splice::Direct {
            socket: (&mut **stream as &mut dyn std::any::Any).downcast_mut()?,
            meter: &crate::io::NOOP_METER,
        })
    }
}

/// How the proxy server ended one connection.
#[derive(Default)]
struct Seen {
    client: Vec<u8>,
    server: Vec<u8>,
    /// The error of a write to the server.
    refused: Option<std::io::Error>,
    end: Option<std::io::Result<()>>,
}
type Tap = Arc<Mutex<Vec<Seen>>>;

/// Forwards to `server` and records both directions of every connection.
async fn tap(server: SocketAddr) -> Result<(SocketAddr, Tap)> {
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let address = front.local_addr()?;
    let tap = Tap::default();
    let seen = tap.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = front.accept().await {
            let index = {
                let mut seen = seen.lock().unwrap();
                seen.push(Seen::default());
                seen.len() - 1
            };
            let Ok(server) = TcpStream::connect(server).await else {
                return;
            };
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let up = seen.clone();
            tokio::spawn(async move {
                let mut data = [0; 4096];
                while let Ok(n @ 1..) = client_read.read(&mut data).await {
                    up.lock().unwrap()[index]
                        .client
                        .extend_from_slice(&data[..n]);
                    if let Err(error) = server_write.write_all(&data[..n]).await {
                        up.lock().unwrap()[index].refused = Some(error);
                        break;
                    }
                }
            });
            let down = seen.clone();
            tokio::spawn(async move {
                let mut data = [0; 4096];
                let end = loop {
                    match server_read.read(&mut data).await {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            down.lock().unwrap()[index]
                                .server
                                .extend_from_slice(&data[..n]);
                            if client_write.write_all(&data[..n]).await.is_err() {
                                break Ok(());
                            }
                        }
                        Err(error) => break Err(error),
                    }
                };
                // A reset can follow the FIN, once the server gets more data.
                let _ = client_write.shutdown().await;
                sleep(Duration::from_millis(300)).await;
                let end = end.and(match server_read.as_ref().take_error() {
                    Ok(Some(error)) | Err(error) => Err(error),
                    Ok(None) => Ok(()),
                });
                let seen = &mut down.lock().unwrap()[index];
                seen.end = Some(match seen.refused.take() {
                    Some(error) => Err(error),
                    None => end,
                });
            });
        }
    });
    Ok((address, tap))
}

/// Waits until every connection has ended, and fails if one was reset.
async fn assert_orderly(tap: &Tap, connections: usize) -> Result<()> {
    timeout(WAIT, async {
        while tap.lock().unwrap().iter().any(|seen| seen.end.is_none()) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let seen = tap.lock().unwrap();
    for (i, seen) in seen.iter().enumerate() {
        let sizes = records(&seen.server);
        assert!(
            matches!(seen.end, Some(Ok(()))),
            "connection {i}: {:?} after records {sizes:?}",
            seen.end
        );
    }
    assert_eq!(seen.len(), connections, "connections to the server");
    Ok(())
}

/// Wire lengths of the TLS records in `data`.
fn records(mut data: &[u8]) -> Vec<usize> {
    let mut sizes = Vec::new();
    while data.len() >= 5 {
        let size = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        sizes.push(size);
        data = &data[size.min(data.len())..];
    }
    sizes
}

fn client_hello() -> Result<Vec<u8>> {
    let mut hello = Vec::new();
    let config = RealityClientConfig {
        public_key: [9; 32],
        short_id: [0; 8],
        server_name: "origin.example".into(),
        cipher_suites: vec![],
        mldsa65_verify: None,
        client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
    };
    RealityClientConnection::with_ech_payload(config, true, Default::default(), Some(144))?
        .write_tls(&mut hello)?;
    Ok(hello)
}

/// Outbound -> tap -> inbound. The REALITY target counts its connections.
async fn reality(
    handler: Arc<dyn Handler>,
) -> Result<(Outbound, SocketAddr, Tap, Arc<AtomicUsize>)> {
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let target_address = target.local_addr()?.to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    tokio::spawn(async move {
        while target.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let server_address = inbound.local_addr()?;
    let (address, tap) = tap(server_address).await?;
    let (outbound, server) = sample(address.port(), &target_address, None)?;
    tokio::spawn(server.serve(inbound, "in".into(), handler));
    Ok((outbound, server_address, tap, hits))
}

async fn read_to_end(app: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    timeout(WAIT, app.read_to_end(&mut data)).await??;
    Ok(data)
}

#[tokio::test]
async fn vision_reader_accepts_an_empty_stream_only() -> Result<()> {
    let id: Id = rand::random();
    async fn read(id: Id, response: bool, wire: &[u8]) -> Result<Option<bytes::BytesMut>> {
        let (mut peer, io) = duplex(1024);
        peer.write_all(wire).await?;
        drop(peer);
        Reader::new(io, id, response).read().await
    }
    assert!(read(id, true, &[0, 0]).await?.is_none());
    assert!(read(id, false, &[]).await?.is_none());
    // The VLESS response itself is not optional.
    assert!(read(id, true, &[]).await.is_err());
    assert!(read(id, true, &[0]).await.is_err());
    for n in 1..16 {
        assert!(read(id, false, &id[..n]).await.is_err(), "{n} bytes");
        let wire = [&[0, 0], &id[..n]].concat();
        assert!(read(id, true, &wire).await.is_err(), "{n} bytes");
    }
    let mut wrong = id;
    wrong[15] ^= 1;
    assert!(read(id, false, &wrong).await.is_err());
    Ok(())
}

/// The target waits for the client's FIN, which arrives without any data.
#[tokio::test]
async fn half_close_without_data_keeps_the_answer() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            let mut data = Vec::new();
            socket.read_to_end(&mut data).await?;
            assert!(data.is_empty());
            socket.write_all(b"late").await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let (outbound, _, tap, _) = reality(Arc::new(To(address))).await?;
    let mut app = outbound.connect(to(80)).await?;
    app.shutdown().await?;
    assert_eq!(read_to_end(&mut app).await?, b"late");
    drop(app);
    assert_orderly(&tap, 1).await
}

/// Runs one flow through the kernel-socket relay and returns its result.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn relay_socket(outbound: Outbound, port: u16, data: &[u8]) -> Result<Vec<u8>> {
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let mut app = TcpStream::connect(local.local_addr()?).await?;
    let (client, _) = local.accept().await?;
    app.write_all(data).await?;
    let relay = tokio::spawn(async move {
        outbound
            .relay_direct_tcp(client, to(port), &[], Default::default(), None)
            .await
    });
    if data.is_empty() {
        app.shutdown().await?;
    }
    let got = read_to_end(&mut app).await;
    drop(app);
    timeout(WAIT, relay).await???;
    got
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn target_closing_without_data_is_a_clean_end() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            let _ = socket.read_to_end(&mut Vec::new()).await;
        }
    });
    let (outbound, _, tap, _) = reality(Arc::new(To(address))).await?;
    assert!(relay_socket(outbound, 80, b"").await?.is_empty());
    assert_orderly(&tap, 1).await
}

#[tokio::test]
async fn failed_target_does_not_reset_reality() -> Result<()> {
    let handler = Arc::new(Unreachable::default());
    let (outbound, _, tap, _) = reality(handler.clone()).await?;
    let mut app = outbound.connect(to(80)).await?;
    // Sent while the server waits for the target, so it stays in the socket.
    sleep(Duration::from_millis(100)).await;
    app.write_all(&[7; 2048]).await?;
    assert!(read_to_end(&mut app).await?.is_empty());
    drop(app);
    assert_orderly(&tap, 1).await?;
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    // The VLESS response, then close_notify.
    assert!(records(&tap.lock().unwrap()[0].server).ends_with(&[24, 24]));
    Ok(())
}

#[tokio::test]
async fn failed_target_does_not_reset_standard_vless() -> Result<()> {
    let uuid = uuid::Uuid::from_bytes(rand::random());
    for command in [1, 2] {
        let server = Server::new(serde_json::from_value(json!({
            "users": [{ "uuid": uuid.to_string() }],
            "transport": { "type": "tcp" }
        }))?)?;
        let inbound = server.bind("127.0.0.1:0".parse()?).await?;
        let (address, tap) = tap(inbound.local_addr()?).await?;
        tokio::spawn(server.serve(inbound, "in".into(), Arc::new(Unreachable::default())));
        let mut client = TcpStream::connect(address).await?;
        let mut request = vec![0];
        request.extend(crate::config::user_id(&uuid.to_string())?);
        request.extend([0, command, 0, 53, 1, 127, 0, 0, 1]);
        client.write_all(&request).await?;
        client.write_all(&[7; 2048]).await?;
        assert_eq!(read_to_end(&mut client).await?, [0, 0]);
        drop(client);
        assert_orderly(&tap, 1).await?;
    }
    Ok(())
}

#[tokio::test]
async fn failed_target_ends_a_splice_attempt_in_place() -> Result<()> {
    let handler = Arc::new(Unreachable::default());
    let (outbound, server, tap, target) = reality(handler.clone()).await?;
    for round in 1..=2 {
        let mut app = outbound.connect(to(443)).await?;
        app.write_all(&client_hello()?).await?;
        assert!(read_to_end(&mut app).await?.is_empty());
        drop(app);
        // One connection each: no redial, and no backoff for the next flow.
        assert_orderly(&tap, round).await?;
        assert_eq!(handler.0.load(Ordering::SeqCst), round);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let got = relay_socket(outbound, 443, &client_hello()?).await?;
        assert!(got.is_empty());
        assert_orderly(&tap, 3).await?;
        assert_eq!(handler.0.load(Ordering::SeqCst), 3);
    }
    assert_eq!(target.load(Ordering::SeqCst), 0);

    // A replayed ClientHello still only reaches the REALITY target.
    let hello = {
        let seen = &tap.lock().unwrap()[0].client;
        seen[..records(seen)[0]].to_vec()
    };
    let opened = handler.0.load(Ordering::SeqCst);
    let mut probe = TcpStream::connect(server).await?;
    probe.write_all(&hello).await?;
    assert!(read_to_end(&mut probe).await?.is_empty());
    assert_eq!(target.load(Ordering::SeqCst), 1);
    assert_eq!(handler.0.load(Ordering::SeqCst), opened);
    Ok(())
}

/// Reaches `origin`, or fails without one, only after `delay`.
struct Slow {
    delay: Duration,
    origin: Option<SocketAddr>,
    abandoned: AtomicUsize,
}
#[async_trait::async_trait]
impl Handler for Slow {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        struct Pending<'a>(&'a AtomicUsize);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let pending = Pending(&self.abandoned);
        sleep(self.delay).await;
        std::mem::forget(pending);
        match self.origin {
            Some(origin) => Ok(Box::new(TcpStream::connect(origin).await?)),
            None => bail!("no route to host"),
        }
    }
}

/// An origin that reads a ClientHello, sends `answer` and closes.
async fn origin(answer: &'static [u8], reset: bool) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.read(&mut [0; 16384]).await;
            let _ = socket.write_all(answer).await;
            if reset {
                let _ = socket.set_zero_linger();
            }
        }
    });
    Ok(address)
}

const ALERT: &[u8] = &[21, 3, 3, 0, 2, 2, 40];

/// The client gives up on a splice attempt after 10 s, the server on a target
/// after 15 s. The client must hear from the server before it redials.
#[tokio::test]
async fn slow_target_does_not_make_the_client_redial() -> Result<()> {
    async fn run(origin: Option<SocketAddr>) -> Result<Vec<u8>> {
        let handler = Arc::new(Slow {
            delay: Duration::from_secs(11),
            origin,
            abandoned: Default::default(),
        });
        let (outbound, _, tap, target) = reality(handler.clone()).await?;
        let mut app = outbound.connect(to(443)).await?;
        app.write_all(&client_hello()?).await?;
        let mut data = Vec::new();
        timeout(Duration::from_secs(20), app.read_to_end(&mut data)).await??;
        drop(app);
        assert_orderly(&tap, 1).await?;
        assert_eq!(handler.abandoned.load(Ordering::SeqCst), 0);
        assert_eq!(target.load(Ordering::SeqCst), 0);
        Ok(data)
    }
    let origin = origin(ALERT, false).await?;
    let (reached, failed) = tokio::join!(run(Some(origin)), run(None));
    assert_eq!(reached?, ALERT);
    assert!(failed?.is_empty());
    Ok(())
}

/// A client that left gets no answer, and its target is not dialed any longer.
#[tokio::test]
async fn client_that_leaves_ends_the_splice_attempt() -> Result<()> {
    let handler = Arc::new(Slow {
        delay: WAIT * 2,
        origin: None,
        abandoned: Default::default(),
    });
    let (outbound, server, _, target) = reality(handler.clone()).await?;
    let OutboundMode::Reality(r) = &outbound.mode else {
        bail!("not REALITY")
    };
    let hello = client_hello()?;
    let identity = r.identity.as_ref().unwrap();
    let masked = identity.mask(&hello, "origin.example", 443, &r.client.public, r.ech)?;
    let crate::splice::Masked::Splice(sealed) = masked else {
        bail!("not spliced")
    };
    let mut client = TcpStream::connect(server).await?;
    client.write_all(&sealed.record).await?;
    sleep(Duration::from_millis(300)).await;
    client.shutdown().await?;
    let mut data = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut data)).await??;
    assert!(data.is_empty());
    assert_eq!(handler.abandoned.load(Ordering::SeqCst), 1);
    assert_eq!(target.load(Ordering::SeqCst), 0);
    Ok(())
}

/// What the origin answers reaches the application on the first connection.
#[tokio::test]
async fn origin_without_a_server_hello_does_not_make_the_client_redial() -> Result<()> {
    const PARTIAL: &[u8] = &[22, 3, 3, 0, 80, 2, 0];
    for (answer, reset) in [(ALERT, false), (PARTIAL, false), (b"", false), (b"", true)] {
        let handler = Arc::new(To(origin(answer, reset).await?));
        let (outbound, _, tap, target) = reality(handler).await?;
        for round in 1..=2 {
            let mut app = outbound.connect(to(443)).await?;
            app.write_all(&client_hello()?).await?;
            assert_eq!(read_to_end(&mut app).await?, answer);
            drop(app);
            assert_orderly(&tap, round).await?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let got = relay_socket(outbound, 443, &client_hello()?).await?;
            assert_eq!(got, answer);
            assert_orderly(&tap, 3).await?;
        }
        assert_eq!(target.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

/// Neither a silent peer nor a flooding one can hold a refused connection.
#[tokio::test]
async fn draining_a_refused_connection_is_bounded() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut silent = TcpStream::connect(listener.local_addr()?).await?;
    let (socket, _) = listener.accept().await?;
    let start = Instant::now();
    timeout(DRAIN_TIMEOUT * 2, close_gracefully(socket)).await?;
    assert!(start.elapsed() >= DRAIN_TIMEOUT);
    assert!(read_to_end(&mut silent).await?.is_empty());

    let (mut peer, stream) = duplex(4096);
    let flood = tokio::spawn(async move {
        let mut sent = 0;
        while peer.write_all(&[7; 1024]).await.is_ok() {
            sent += 1024;
        }
        sent
    });
    let start = Instant::now();
    close_gracefully(stream).await;
    assert!(start.elapsed() < DRAIN_TIMEOUT);
    let sent = timeout(WAIT, flood).await??;
    assert!((DRAIN_LIMIT..DRAIN_LIMIT + 16384).contains(&sent), "{sent}");
    Ok(())
}
