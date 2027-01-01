//! Loopback tests of 0-RTT replay, Chrome Parrot windows, the reverse proxy
//! masquerade, Salamander, port hopping and certificate options.
use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use calibox_hy2::{Inbound, Outbound, Proxy, serve};
use calibox_transport::{Flow, Handler, Origin, Stream};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
    time::{sleep, timeout},
};

/// What the server side saw, to tell a replay from a duplicate.
#[derive(Default)]
struct Seen {
    connects: AtomicUsize,
    received: AtomicUsize,
    flooded: AtomicU64,
}

struct Target(Arc<Seen>);

#[async_trait]
impl Handler for Target {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(
            flow.origin.client.user == Some(0) && flow.target.port == 443,
            "blocked by test handler"
        );
        self.0.connects.fetch_add(1, Ordering::SeqCst);
        let (client, server) = tokio::io::duplex(4096);
        let seen = self.0.clone();
        let flood = flow.target.host == "flood.invalid";
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(server);
            if flood {
                let block = [0u8; 4096];
                while write.write_all(&block).await.is_ok() {
                    seen.flooded.fetch_add(block.len() as u64, Ordering::SeqCst);
                }
                return;
            }
            let mut buf = [0u8; 4096];
            while let Ok(len) = read.read(&mut buf).await {
                if len == 0 {
                    break;
                }
                seen.received.fetch_add(len, Ordering::SeqCst);
                if write.write_all(&buf[..len]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn exchange(&self, _: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        Ok(payload)
    }
}

struct Fixture {
    dir: TempDir,
    port: u16,
    password: String,
    cert_der: Vec<u8>,
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        fs::write(dir.path().join("cert.pem"), certificate.cert.pem())?;
        fs::write(
            dir.path().join("key.pem"),
            certificate.signing_key.serialize_pem(),
        )?;
        Ok(Self {
            password: dir.path().file_name().unwrap().to_string_lossy().into(),
            cert_der: certificate.cert.der().to_vec(),
            port: free_port(),
            dir,
        })
    }

    fn cert(&self) -> std::path::PathBuf {
        self.dir.path().join("cert.pem")
    }

    fn inbound(&self, extra: Value) -> Result<Inbound> {
        let mut config = json!({
            "tls": {"certs": [{"cert-file": self.cert(), "key-file": self.dir.path().join("key.pem")}]},
            "users": [{"auth": self.password}],
        });
        merge(&mut config, extra);
        Ok(serde_json::from_value(config)?)
    }

    fn proxy(&self, extra: Value) -> Result<Proxy> {
        let mut config = json!({
            "server": "127.0.0.1",
            "port": self.port,
            "password": self.password,
            "tls": {"server-name": "localhost", "ca-file": self.cert()},
        });
        merge(&mut config, extra);
        Ok(serde_json::from_value(config)?)
    }

    fn serve(&self, inbound: Inbound) -> (Arc<Seen>, JoinHandle<Result<()>>) {
        self.serve_on(self.port, inbound)
    }

    fn serve_on(&self, port: u16, inbound: Inbound) -> (Arc<Seen>, JoinHandle<Result<()>>) {
        let seen = Arc::new(Seen::default());
        let task = tokio::spawn(serve(
            SocketAddr::from(([127, 0, 0, 1], port)),
            "test-in".into(),
            inbound,
            Arc::new(Target(seen.clone())),
        ));
        (seen, task)
    }
}

fn merge(config: &mut Value, extra: Value) {
    match (config, extra) {
        (Value::Object(config), Value::Object(extra)) => {
            for (key, value) in extra {
                merge(config.entry(key).or_insert(Value::Null), value);
            }
        }
        (config, extra) => *config = extra,
    }
}

fn flow(host: &str) -> Flow {
    Flow::new(
        calibox_transport::Target::new(host, 443),
        Origin::new("client", SocketAddr::from(([192, 0, 2, 42], 5555))),
    )
}

async fn echo(outbound: &Outbound, payload: &[u8]) -> Result<()> {
    let mut stream = outbound.connect(flow("echo.invalid")).await?;
    stream.write_all(payload).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await??;
    ensure!(reply == payload, "echo mismatch");
    Ok(())
}

/// Forwards one client's datagrams to `upstream` and back, `delay` each way,
/// so that a handshake takes a known time.
async fn delayed_link(upstream: u16, delay: Duration) -> Result<u16> {
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    back.connect(("127.0.0.1", upstream)).await?;
    let port = front.local_addr()?.port();
    let client = Arc::new(Mutex::new(None));
    tokio::spawn({
        let (front, back, client) = (front.clone(), back.clone(), client.clone());
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = front.recv_from(&mut buf).await {
                *client.lock().unwrap() = Some(from);
                let (back, data) = (back.clone(), buf[..len].to_vec());
                tokio::spawn(async move {
                    sleep(delay).await;
                    let _ = back.send(&data).await;
                });
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            // A restarting server refuses datagrams for a moment.
            let Ok(len) = back.recv(&mut buf).await else {
                continue;
            };
            let Some(to) = *client.lock().unwrap() else {
                continue;
            };
            let (front, data) = (front.clone(), buf[..len].to_vec());
            tokio::spawn(async move {
                sleep(delay).await;
                let _ = front.send_to(&data, to).await;
            });
        }
    });
    Ok(port)
}

const ONE_WAY: Duration = Duration::from_millis(150);

/// A server behind a slow link and a client that already holds a ticket and
/// has lost its first connection to the 4 second idle timeout.
async fn resumable(
    client: Value,
) -> Result<(Fixture, Outbound, Arc<Seen>, JoinHandle<Result<()>>)> {
    let fixture = Fixture::new()?;
    let quic = json!({
        "max-idle-timeout": 4,
        "disable-path-mtu-discovery": true,
    });
    let (seen, server) = fixture
        .serve(fixture.inbound(json!({"quic": quic.clone(), "ext": {"send-earlydata": true}}))?);
    let link = delayed_link(fixture.port, ONE_WAY).await?;
    let mut config = json!({"port": link, "quic": quic, "ext": {"send-earlydata": true}});
    merge(&mut config, client);
    let outbound = Outbound::new(fixture.proxy(config)?)?;
    Ok((fixture, outbound, seen, server))
}

#[tokio::test]
async fn zero_rtt_accepted_carries_request_and_payload_in_first_flight() -> Result<()> {
    let (_fixture, outbound, seen, _server) = resumable(json!({})).await?;
    let start = Instant::now();
    echo(&outbound, b"first").await?;
    // Handshake, authentication, then the request: three round trips.
    assert!(start.elapsed() >= ONE_WAY * 6, "{:?}", start.elapsed());
    sleep(Duration::from_millis(4600)).await;

    let start = Instant::now();
    let mut stream = outbound.connect(flow("echo.invalid")).await?;
    assert!(start.elapsed() < ONE_WAY, "connect waited for the server");
    stream.write_all(b"early payload").await?;
    let mut reply = [0u8; 13];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
    let elapsed = start.elapsed();
    assert_eq!(&reply, b"early payload");
    // One round trip. A rejected or unused 0-RTT needs at least two.
    assert!(
        elapsed >= ONE_WAY * 2 && elapsed < ONE_WAY * 4,
        "{elapsed:?}"
    );
    // Later streams of the confirmed connection and UDP still work.
    echo(&outbound, &vec![7; 200_000]).await?;
    assert_eq!(
        outbound.exchange(flow("192.0.2.1"), vec![9; 3000]).await?,
        vec![9; 3000]
    );
    assert_eq!(seen.connects.load(Ordering::SeqCst), 3);
    assert_eq!(seen.received.load(Ordering::SeqCst), 5 + 13 + 200_000);
    // An unreachable target only shows once the response is read.
    let mut refused = flow("echo.invalid");
    refused.target.port = 80;
    assert!(outbound.connect(refused).await.is_err());
    Ok(())
}

#[tokio::test]
async fn zero_rtt_rejected_replays_early_data_exactly_once() -> Result<()> {
    let (fixture, outbound, old, server) = resumable(json!({})).await?;
    echo(&outbound, b"first").await?;
    sleep(Duration::from_millis(300)).await;
    // A new server process: same certificate, no memory of the ticket.
    server.abort();
    let _ = server.await;
    // The old endpoint keeps the port until its connection has drained.
    while UdpSocket::bind(("127.0.0.1", fixture.port)).is_err() {
        sleep(Duration::from_millis(50)).await;
    }
    let (seen, _server) = fixture.serve(fixture.inbound(json!({"ext": {"send-earlydata": true}}))?);
    sleep(Duration::from_millis(4600)).await;

    let start = Instant::now();
    let mut small = outbound.connect(flow("echo.invalid")).await?;
    let mut large = outbound.connect(flow("echo.invalid")).await?;
    assert!(start.elapsed() < ONE_WAY, "connect waited for the server");
    let payload: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
    small.write_all(&payload).await?;
    small.shutdown().await?;
    large.write_all(&vec![1; 70_000]).await?;
    assert!(start.elapsed() < ONE_WAY, "writes waited for the server");

    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), small.read_to_end(&mut reply)).await??;
    let elapsed = start.elapsed();
    assert!(reply == payload, "replayed stream differs");
    // Handshake, then authentication and the replayed request together.
    assert!(elapsed >= ONE_WAY * 4, "{elapsed:?}");
    // Over the replay limit: an error, and nothing reaches the target.
    let error = large.read(&mut [0u8; 16]).await.unwrap_err();
    assert!(error.to_string().contains("64 KiB"), "{error}");
    assert!(large.write_all(b"more").await.is_err());
    sleep(Duration::from_millis(500)).await;
    assert_eq!(seen.connects.load(Ordering::SeqCst), 1);
    assert_eq!(seen.received.load(Ordering::SeqCst), payload.len());
    assert_eq!(old.connects.load(Ordering::SeqCst), 1);
    // The connection itself is fine.
    echo(&outbound, b"after").await?;
    assert_eq!(
        outbound.exchange(flow("192.0.2.1"), vec![5]).await?,
        vec![5]
    );
    assert_eq!(seen.connects.load(Ordering::SeqCst), 2);
    Ok(())
}

/// After a refusal, new streams get the numbers of the refused ones. Nobody may forget them when
/// a refused stream notices late.
#[tokio::test]
async fn zero_rtt_rejected_streams_do_not_disturb_new_ones() -> Result<()> {
    let (fixture, outbound, _old, server) = resumable(json!({})).await?;
    echo(&outbound, b"first").await?;
    sleep(Duration::from_millis(300)).await;
    server.abort();
    let _ = server.await;
    while UdpSocket::bind(("127.0.0.1", fixture.port)).is_err() {
        sleep(Duration::from_millis(50)).await;
    }
    let (seen, _server) = fixture.serve(fixture.inbound(json!({"ext": {"send-earlydata": true}}))?);
    sleep(Duration::from_millis(4600)).await;

    let mut early = Vec::new();
    for i in 0..4 {
        let mut stream = outbound.connect(flow("echo.invalid")).await?;
        stream.write_all(&[i; 9]).await?;
        early.push(stream);
    }
    sleep(ONE_WAY * 6).await;
    assert_eq!(seen.connects.load(Ordering::SeqCst), 0);

    let mut waiting = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for _ in 0..6 {
        let stream = outbound.connect(flow("echo.invalid")).await?;
        let (mut reader, writer) = tokio::io::split(stream);
        waiting.spawn(async move { reader.read_exact(&mut [0; 5]).await.map(|_| ()) });
        writers.push(writer);
    }
    sleep(Duration::from_millis(50)).await;
    for (i, mut stream) in early.into_iter().enumerate() {
        let mut reply = [0; 9];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
        assert_eq!(reply, [i as u8; 9]);
    }
    for writer in &mut writers {
        writer.write_all(b"after").await?;
    }
    while let Some(read) = timeout(Duration::from_secs(5), waiting.join_next()).await? {
        read??;
    }
    assert_eq!(seen.connects.load(Ordering::SeqCst), 10);
    Ok(())
}

#[tokio::test]
async fn zero_rtt_with_wrong_password_delivers_nothing() -> Result<()> {
    let (_fixture, outbound, seen, _server) = resumable(json!({"password": "wrong"})).await?;
    // The TLS handshake succeeds and leaves a ticket, authentication fails.
    assert!(outbound.connect(flow("echo.invalid")).await.is_err());
    sleep(Duration::from_millis(4600)).await;
    let mut stream = outbound.connect(flow("echo.invalid")).await?;
    stream.write_all(b"must not arrive").await?;
    assert!(
        timeout(Duration::from_secs(5), stream.read(&mut [0u8; 16]))
            .await?
            .is_err()
    );
    assert!(outbound.exchange(flow("192.0.2.1"), vec![1]).await.is_err());
    assert_eq!(seen.connects.load(Ordering::SeqCst), 0);
    assert_eq!(seen.received.load(Ordering::SeqCst), 0);
    Ok(())
}

/// How much the target could push to a client that read 64 KiB and stopped.
async fn flood(client_quic: Value, server_quic: Value) -> Result<u64> {
    let fixture = Fixture::new()?;
    let (seen, _server) = fixture.serve(fixture.inbound(json!({"quic": server_quic}))?);
    // The first Initial still has Chrome's shape when Chrome Parrot is on.
    let outbound = Outbound::new(fixture.proxy(json!({"quic": client_quic}))?)?;
    let mut stream = outbound.connect(flow("flood.invalid")).await?;
    stream.read_exact(&mut vec![0; 65536]).await?;
    let mut last = 0;
    for _ in 0..100 {
        sleep(Duration::from_millis(300)).await;
        let now = seen.flooded.load(Ordering::SeqCst);
        if now == last {
            return Ok(now);
        }
        last = now;
    }
    anyhow::bail!("the flood never stalled")
}

const MIB: u64 = 1 << 20;

#[tokio::test]
async fn chrome_parrot_keeps_configured_windows() -> Result<()> {
    let big = json!({"congestion": "bbr"});
    // Chrome Parrot alone: the 6 MiB stream window it advertises.
    let stalled = flood(json!({}), big.clone()).await?;
    assert!((6 * MIB..7 * MIB).contains(&stalled), "{stalled}");
    // With configured windows: larger and smaller than Chrome's.
    let custom = json!({
        "init-stream-receive-window": 8 * MIB, "max-stream-receive-window": 16 * MIB,
        "init-connection-receive-window": 20 * MIB, "max-connection-receive-window": 40 * MIB,
        "max-incoming-streams": 256,
    });
    let stalled = flood(custom.clone(), big.clone()).await?;
    assert!((16 * MIB..17 * MIB).contains(&stalled), "{stalled}");
    // Smaller ones cannot take back what the handshake granted.
    let small =
        json!({"max-stream-receive-window": 2 * MIB, "max-connection-receive-window": 4 * MIB});
    let stalled = flood(small, big.clone()).await?;
    assert!((6 * MIB..7 * MIB).contains(&stalled), "{stalled}");
    // Without Chrome Parrot the initial size is advertised, the maximum applied.
    let mut plain = custom;
    plain["disable-chrome-parrot"] = json!(true);
    let stalled = flood(plain, big).await?;
    assert!((16 * MIB..17 * MIB).contains(&stalled), "{stalled}");
    Ok(())
}

#[tokio::test]
async fn chrome_initial_is_unchanged_by_configured_windows() -> Result<()> {
    let fixture = Fixture::new()?;
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", fixture.port)).await?;
    let outbound = Outbound::new(fixture.proxy(json!({"quic": {
        "max-stream-receive-window": 16 * MIB, "max-connection-receive-window": 40 * MIB,
        "max-incoming-streams": 256, "max-idle-timeout": 60,
    }}))?)?;
    let mut data = [0u8; 2048];
    let len = tokio::select! {
        len = timeout(Duration::from_secs(3), socket.recv(&mut data)) => len??,
        _ = outbound.connect(flow("echo.invalid")) => anyhow::bail!("missing Initial"),
    };
    assert_eq!(&data[1..5], &1u32.to_be_bytes());
    assert_eq!((len, data[5], data[6 + data[5] as usize]), (1250, 8, 0));
    Ok(())
}

#[test]
fn rejects_invalid_windows_and_options() -> Result<()> {
    let fixture = Fixture::new()?;
    for quic in [
        json!({"init-stream-receive-window": 16 * MIB, "max-stream-receive-window": 8 * MIB}),
        json!({"max-connection-receive-window": 1000}),
    ] {
        assert!(Outbound::new(fixture.proxy(json!({"quic": quic.clone()}))?).is_err());
        assert!(fixture.inbound(json!({"quic": quic}))?.check().is_err());
    }
    for extra in [
        json!({"tls": {"disable-cert-verify": true}}),
        json!({"tls": {"pin-sha256": "abcd"}}),
        json!({"tls": {"pin-sha256": "zz".repeat(32)}}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abc"}}}),
        json!({"ext": {"hop-interval": 30}}),
        json!({"ext": {"hop-ports": "20000-20010", "hop-interval": 4}}),
        json!({"ext": {"hop-ports": "20010-20000"}}),
    ] {
        assert!(
            Outbound::new(fixture.proxy(extra.clone())?).is_err(),
            "{extra}"
        );
    }
    for extra in [
        json!({"users": []}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abc"}}}),
        json!({"ext": {"hop-ports": "20000-20256"}}),
        json!({"ext": {"hop-ports": "0"}}),
        json!({"ext": {"hop-interval": 30}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy", "url": "ftp://127.0.0.1"}}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy", "url": "http://127.0.0.1:1/?a=b"}}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy", "url": "http://127.0.0.1:1", "disable-cert-verify": true}}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy", "url": "relative/path"}}}),
    ] {
        assert!(fixture.inbound(extra.clone())?.check().is_err(), "{extra}");
    }
    for extra in [
        json!({"cert": "c.pem"}),
        json!({"key": "k.pem"}),
        json!({"password": "single"}),
        json!({"obfs": {"type": "salamander", "password": "abcd"}}),
        json!({"masquerade": {"type": "404"}}),
        json!({"security": {"type": "none", "config": {"password": "abcd"}}}),
        json!({"security": {"type": "obfs"}}),
        json!({"security": {"type": "obfs", "config": {"type": "plain"}}}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd", "salt": 1}}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy"}}}),
        json!({"security": {"type": "masque", "config": {"type": "proxy", "url": "http://127.0.0.1:1", "content": ""}}}),
        json!({"tls": {"disable-cert-verify": true}}),
    ] {
        assert!(fixture.inbound(extra.clone()).is_err(), "{extra}");
    }
    for bad_proxy in [
        json!({"sni": "localhost"}),
        json!({"obfs": {"type": "salamander", "password": "abcd"}}),
        json!({"masquerade": {"type": "404"}}),
        json!({"security": {"type": "masque"}}),
        json!({"security": {"type": "masque", "config": {"type": "404"}}}),
        json!({"security": {"type": "none", "config": {"password": "abcd"}}}),
        json!({"security": {"type": "obfs"}}),
    ] {
        assert!(fixture.proxy(bad_proxy.clone()).is_err(), "{bad_proxy}");
    }
    assert!(
        fixture
            .inbound(json!({"security": {"type": "none"}}))?
            .check()
            .is_ok()
    );
    assert!(
        fixture
            .inbound(json!({"security": {"type": "masque"}}))?
            .check()
            .is_ok()
    );
    assert!(Outbound::new(fixture.proxy(json!({"security": {"type": "none"}}))?).is_ok());
    assert!(
        fixture
            .proxy(json!({"tls": {"skip-cert-verify": true}}))
            .is_err()
    );
    assert!(fixture.proxy(json!({"insecure": true})).is_err());
    assert!(
        fixture
            .proxy(json!({"tls": {"disable-cert-verify": "true"}}))
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn certificate_is_verified_unless_told_otherwise() -> Result<()> {
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new()?;
    let _server = fixture.serve(fixture.inbound(json!({}))?);
    let pin: String = Sha256::digest(&fixture.cert_der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let colons = pin
        .as_bytes()
        .chunks(2)
        .map(|p| String::from_utf8_lossy(p).to_uppercase());
    let colons = colons.collect::<Vec<_>>().join(":");
    let wrong = "00".repeat(32);
    let inline = fs::read_to_string(fixture.cert())?;
    let skip = json!(true);
    let cases = [
        // Verification is the default, and an explicit false is the same.
        (json!({"tls": {"ca-file": null}}), false),
        (json!({"tls": {"ca-file": null, "ca": [inline]}}), true),
        (
            json!({"tls": {"ca-file": null, "disable-cert-verify": false}}),
            false,
        ),
        (
            json!({"tls": {"server-name": "wrong.invalid", "disable-cert-verify": false}}),
            false,
        ),
        (
            json!({"tls": {"ca-file": null, "disable-cert-verify": skip}}),
            true,
        ),
        (
            json!({"tls": {"ca-file": null, "server-name": "wrong.invalid", "disable-cert-verify": skip}}),
            true,
        ),
        // A pin narrows either mode.
        (json!({"tls": {"pin-sha256": pin}}), true),
        (json!({"tls": {"pin-sha256": colons}}), true),
        (json!({"tls": {"pin-sha256": wrong}}), false),
        (json!({"tls": {"ca-file": null, "pin-sha256": pin}}), false),
        (
            json!({"tls": {"ca-file": null, "disable-cert-verify": skip, "pin-sha256": pin}}),
            true,
        ),
        (
            json!({"tls": {"ca-file": null, "disable-cert-verify": skip, "pin-sha256": wrong}}),
            false,
        ),
    ];
    for (extra, accepted) in cases {
        let outbound = Outbound::new(fixture.proxy(extra.clone())?)?;
        let result = echo(&outbound, b"hello").await;
        assert_eq!(result.is_ok(), accepted, "{extra}: {result:?}");
    }
    Ok(())
}

async fn first_packet(fixture: &Fixture, mut extra: Value) -> Result<Vec<u8>> {
    // A port of its own: an earlier client may still be retransmitting.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    extra["port"] = json!(socket.local_addr()?.port());
    let outbound = Outbound::new(fixture.proxy(extra)?)?;
    let mut data = [0u8; 2048];
    let len = tokio::select! {
        len = timeout(Duration::from_secs(3), socket.recv(&mut data)) => len??,
        _ = outbound.connect(flow("echo.invalid")) => anyhow::bail!("missing packet"),
    };
    Ok(data[..len].to_vec())
}

#[tokio::test]
async fn packets_look_like_those_of_another_protocol() -> Result<()> {
    let fixture = Fixture::new()?;
    let shared = &"a".repeat(8);
    for (header, start) in [
        ("srtp", &[0x80, 96][..]),
        ("wechat", &[0xa1, 0x08]),
        ("dtls", &[23, 254, 253, 0, 1]),
        ("utp", &[0x5a, 0x31, 1, 0]),
        ("wireguard", &[4, 0, 0, 0]),
    ] {
        for config in [
            json!({"type": "header", "header": header}),
            json!({"type": "salamander", "password": shared, "header": header}),
        ] {
            let security = json!({"security": {"type": "obfs", "config": config}});
            let packet = first_packet(&fixture, security.clone()).await?;
            assert_eq!(&packet[..start.len()], start, "{security}");
            let (_, _server) = fixture.serve(fixture.inbound(security.clone())?);
            let outbound = Outbound::new(fixture.proxy(security)?)?;
            echo(&outbound, &vec![3; 1 << 20]).await?;
            assert_eq!(
                outbound.exchange(flow("192.0.2.1"), vec![7; 3000]).await?,
                vec![7; 3000]
            );
        }
    }
    for bad in [
        json!({"type": "header"}),
        json!({"type": "header", "header": "zoom"}),
        json!({"type": "header", "header": "srtp", "password": shared}),
    ] {
        let security = json!({"security": {"type": "obfs", "config": bad}});
        assert!(fixture.proxy(security.clone()).is_err(), "{security}");
    }
    let small = json!({"security": {"type": "obfs", "config": {
        "type": "salamander", "password": shared, "header": "wechat", "max-packet-size": 1220
    }}});
    assert!(Outbound::new(fixture.proxy(small)?).is_err());
    Ok(())
}

#[tokio::test]
async fn salamander_hides_quic_and_requires_the_same_password() -> Result<()> {
    let obfs = |password: &str| json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": password}}});
    let fixture = Fixture::new()?;
    // On the wire: 8 bytes of salt, and no QUIC version where one would be.
    let plain = json!({"quic": {"disable-chrome-parrot": true}});
    assert_eq!(first_packet(&fixture, plain.clone()).await?.len(), 1200);
    let mut hidden = obfs("salamander test");
    merge(&mut hidden, plain);
    let mut versions = 0;
    for _ in 0..4 {
        let packet = first_packet(&fixture, hidden.clone()).await?;
        assert_eq!(packet.len(), 1208);
        versions += usize::from(packet[1..5] == 1u32.to_be_bytes());
    }
    assert_eq!(versions, 0);

    let (seen, _server) = fixture.serve(fixture.inbound(obfs("salamander test"))?);
    let outbound = Outbound::new(fixture.proxy(obfs("salamander test"))?)?;
    echo(&outbound, &vec![3; 2 << 20]).await?;
    let mut udp = outbound.associate(flow("192.0.2.1")).await?.unwrap();
    for n in 0..16 {
        udp.send(vec![n; 4096]).await?;
        assert_eq!(
            timeout(Duration::from_secs(3), udp.recv()).await??,
            vec![n; 4096]
        );
    }
    for extra in [json!({}), obfs("another password")] {
        let outbound = Outbound::new(fixture.proxy(extra)?)?;
        assert!(outbound.connect(flow("echo.invalid")).await.is_err());
    }
    assert_eq!(seen.connects.load(Ordering::SeqCst), 1);
    // And a server without it does not answer an obfuscated client.
    let other = Fixture::new()?;
    let _plain_server = other.serve(other.inbound(json!({}))?);
    let outbound = Outbound::new(other.proxy(obfs("salamander test"))?)?;
    assert!(outbound.connect(flow("echo.invalid")).await.is_err());
    Ok(())
}

fn port_list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[tokio::test]
async fn client_hops_between_the_configured_ports_only() -> Result<()> {
    let fixture = Fixture::new()?;
    let canonical = tokio::net::UdpSocket::bind(("127.0.0.1", fixture.port)).await?;
    let mut sockets = Vec::new();
    for _ in 0..6 {
        sockets.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    }
    let ports: Vec<u16> = sockets
        .iter()
        .map(|s| s.local_addr().unwrap().port())
        .collect();
    let outbound = Outbound::new(
        fixture.proxy(json!({"ext": {"hop-ports": port_list(&ports), "hop-interval": 5}}))?,
    )?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for socket in sockets.into_iter().chain([canonical]) {
        let tx = tx.clone();
        tokio::spawn(async move {
            let port = socket.local_addr().unwrap().port();
            let mut buf = [0u8; 2048];
            while let Ok((_, from)) = socket.recv_from(&mut buf).await {
                let _ = tx.send((Instant::now(), port, from));
            }
        });
    }
    // Nobody answers, so the client retransmits its Initial until it gives up.
    let start = Instant::now();
    assert!(outbound.connect(flow("echo.invalid")).await.is_err());
    sleep(Duration::from_millis(200)).await;
    let mut seen = Vec::new();
    while let Ok(packet) = rx.try_recv() {
        seen.push(packet);
    }
    assert!(seen.len() >= 3, "{seen:?}");
    let (first, source) = (seen[0].1, seen[0].2);
    let mut hopped = false;
    for (at, port, from) in seen {
        assert!(ports.contains(&port), "sent to {port}");
        let late = at.duration_since(start) > Duration::from_secs(5);
        assert_eq!(
            from != source,
            late,
            "local socket {from} vs {source} at {:?}",
            at.duration_since(start)
        );
        assert_eq!(
            port != first,
            late,
            "port {port} at {:?}",
            at.duration_since(start)
        );
        hopped |= late;
    }
    assert!(hopped);
    Ok(())
}

#[tokio::test]
async fn hopping_loopback_with_salamander() -> Result<()> {
    let fixture = Fixture::new()?;
    let ports: Vec<u16> = (0..5).map(|_| free_port()).collect();
    let obfs =
        json!({"type": "obfs", "config": {"type": "salamander", "password": "hop and hide"}});
    let (seen, _server) = fixture.serve(
        fixture
            .inbound(json!({"security": obfs.clone(), "ext": {"hop-ports": port_list(&ports)}}))?,
    );
    // The listen port is not in the set: only the hop ports carry traffic.
    let outbound = Outbound::new(fixture.proxy(
        json!({"security": obfs, "ext": {"hop-ports": port_list(&ports), "hop-interval": 5}}),
    )?)?;
    let mut stream = outbound.connect(flow("echo.invalid")).await?;
    let mut udp = outbound.associate(flow("192.0.2.1")).await?.unwrap();
    let start = Instant::now();
    let mut round = 0u8;
    // One connection across two hops.
    while start.elapsed() < Duration::from_secs(11) {
        round = round.wrapping_add(1);
        stream.write_all(&[round; 20_000]).await?;
        let mut reply = vec![0; 20_000];
        timeout(Duration::from_secs(3), stream.read_exact(&mut reply)).await??;
        assert_eq!(reply, [round; 20_000]);
        udp.send(vec![round; 3000]).await?;
        assert_eq!(
            timeout(Duration::from_secs(3), udp.recv()).await??,
            vec![round; 3000]
        );
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen.connects.load(Ordering::SeqCst), 1);
    // A client aimed at the listen port still works, hop ports or not.
    let direct = Outbound::new(fixture.proxy(json!({"security": {
        "type": "obfs",
        "config": {"type": "salamander", "password": "hop and hide"},
    }}))?)?;
    echo(&direct, b"direct").await?;
    Ok(())
}

mod origin {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;

    async fn reply(request: Request<Incoming>) -> Result<Response<Full<Bytes>>> {
        let header = |name: &str| {
            let value = request.headers().get(name).and_then(|v| v.to_str().ok());
            value.unwrap_or("-").to_owned()
        };
        let mut response = Response::builder()
            .status(if request.uri().path() == "/teapot" {
                418
            } else {
                200
            })
            .header("x-seen-host", header("host"))
            .header("x-seen-target", request.uri().to_string())
            .header("x-seen-method", request.method().as_str())
            .header("x-seen-for", header("x-forwarded-for"))
            .header("x-seen-proto", header("x-forwarded-proto"))
            .header("x-seen-forwarded-host", header("x-forwarded-host"))
            .header("x-seen-agent", header("user-agent"))
            .header("keep-alive", "timeout=5");
        if request.uri().path() == "/big" {
            let body = vec![b'x'; 3 << 20];
            return Ok(response.body(Full::new(body.into()))?);
        }
        if request.uri().path() == "/slow" {
            sleep(Duration::from_secs(2)).await;
        }
        let body = request.into_body().collect().await?.to_bytes();
        response = response.header("x-seen-length", body.len());
        Ok(response.body(Full::new(body))?)
    }

    async fn conn(io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), service_fn(reply))
            .await;
    }

    pub async fn tcp() -> Result<u16> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                tokio::spawn(conn(io));
            }
        });
        Ok(port)
    }

    #[cfg(unix)]
    pub fn unix(path: &std::path::Path) -> Result<()> {
        let listener = tokio::net::UnixListener::bind(path)?;
        tokio::spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                tokio::spawn(conn(io));
            }
        });
        Ok(())
    }
}

/// A plain HTTP/3 client, as a prober or a browser would be.
struct Browser {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
}

impl Browser {
    async fn connect_raw(fixture: &Fixture) -> Result<(quinn::Endpoint, quinn::Connection)> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(fixture.cert())?)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
        ));
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        let server = SocketAddr::from(([127, 0, 0, 1], fixture.port));
        let conn = endpoint.connect_with(config, server, "localhost")?.await?;
        Ok((endpoint, conn))
    }

    async fn open(fixture: &Fixture) -> Result<Self> {
        let (endpoint, conn) = Self::connect_raw(fixture).await?;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        tokio::spawn(async move { driver.wait_idle().await });
        Ok(Self {
            sender,
            _endpoint: endpoint,
        })
    }

    async fn fetch(
        &self,
        request: http::request::Builder,
        body: &[u8],
    ) -> Result<(http::Response<()>, Vec<u8>)> {
        let mut stream = self.sender.clone().send_request(request.body(())?).await?;
        for chunk in body.chunks(16384) {
            stream.send_data(Bytes::copy_from_slice(chunk)).await?;
        }
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let mut data = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok((response, data))
    }
}

fn get(path: &str) -> http::request::Builder {
    http::Request::get(format!("https://localhost{path}"))
}

fn seen<'a>(response: &'a http::Response<()>, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

#[tokio::test]
async fn masquerade_proxies_unauthenticated_requests() -> Result<()> {
    let origin = origin::tcp().await?;
    let fixture = Fixture::new()?;
    let masquerade = json!({"type": "masque", "config": {"type": "proxy", "url": format!("http://127.0.0.1:{origin}")}});
    let (target, _server) = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;

    let request = get("/a/b?x=1&y=2")
        .header("user-agent", "probe/1.0")
        .header("x-forwarded-for", "203.0.113.9")
        .header("forwarded", "for=203.0.113.9");
    let (response, body) = browser.fetch(request, b"").await?;
    assert_eq!(response.status(), 200);
    assert!(body.is_empty());
    assert_eq!(seen(&response, "x-seen-target"), "/a/b?x=1&y=2");
    assert_eq!(seen(&response, "x-seen-method"), "GET");
    // The client's Host is kept, its forwarding headers are not.
    assert_eq!(seen(&response, "x-seen-host"), "localhost");
    assert_eq!(seen(&response, "x-seen-for"), "-");
    assert_eq!(seen(&response, "x-seen-agent"), "probe/1.0");
    assert_eq!(seen(&response, "x-seen-length"), "0");
    assert!(response.headers().get("keep-alive").is_none());

    // Bodies in both directions, the status of the origin, and a wrong
    // password is just another request.
    let upload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let post =
        http::Request::post("https://localhost/teapot").header("content-length", upload.len());
    let (response, body) = browser.fetch(post, &upload).await?;
    assert_eq!(response.status(), 418);
    assert!(body == upload);
    let unsized_post = http::Request::post("https://localhost/echo");
    let (response, body) = browser.fetch(unsized_post, &upload).await?;
    assert_eq!((response.status().as_u16(), body == upload), (200, true));
    let auth = http::Request::post("https://hysteria/auth").header("hysteria-auth", "wrong");
    let (response, _) = browser.fetch(auth, b"").await?;
    assert_eq!(response.status(), 200);
    assert_eq!(seen(&response, "x-seen-target"), "/auth");
    assert_eq!(seen(&response, "x-seen-host"), "hysteria");

    // Requests of one connection do not wait for each other.
    let start = Instant::now();
    let (slow, big) = tokio::join!(browser.fetch(get("/slow"), b""), async {
        let result = browser.fetch(get("/big"), b"").await;
        (result, start.elapsed())
    });
    assert_eq!(slow?.0.status(), 200);
    assert_eq!(big.0?.1.len(), 3 << 20);
    assert!(big.1 < Duration::from_millis(1500), "{:?}", big.1);

    // The same port still authenticates real clients, others see the site.
    let outbound = Outbound::new(fixture.proxy(json!({}))?)?;
    echo(&outbound, b"hello").await?;
    let wrong = Outbound::new(fixture.proxy(json!({"password": "wrong"}))?)?;
    let error = wrong
        .connect(flow("echo.invalid"))
        .await
        .err()
        .context("authenticated")?;
    assert!(format!("{error:#}").contains("200"), "{error:#}");
    assert_eq!(target.connects.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn masquerade_proxy_options_and_failures() -> Result<()> {
    let origin = origin::tcp().await?;
    let fixture = Fixture::new()?;
    let masquerade = json!({
        "type": "masque",
        "config": {
            "type": "proxy", "url": format!("http://127.0.0.1:{origin}/base/"),
            "rewrite-host": true, "x-forwarded": true,
        },
    });
    let _server = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;
    let (response, _) = browser
        .fetch(get("/page").header("x-forwarded-for", "203.0.113.9"), b"")
        .await?;
    assert_eq!(seen(&response, "x-seen-target"), "/base/page");
    assert_eq!(
        seen(&response, "x-seen-host"),
        format!("127.0.0.1:{origin}")
    );
    assert_eq!(seen(&response, "x-seen-for"), "127.0.0.1");
    assert_eq!(seen(&response, "x-seen-proto"), "https");
    assert_eq!(seen(&response, "x-seen-forwarded-host"), "localhost");

    // An origin that is down answers 502 and the connection goes on.
    let down = Fixture::new()?;
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?
        .port();
    let masquerade = json!({"type": "masque", "config": {"type": "proxy", "url": format!("http://127.0.0.1:{closed}")}});
    let _down = down.serve(down.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&down).await?;
    for _ in 0..2 {
        let (response, body) = browser.fetch(get("/"), b"").await?;
        assert_eq!((response.status().as_u16(), body.len()), (502, 0));
    }
    echo(&Outbound::new(down.proxy(json!({}))?)?, b"hello").await?;

    #[cfg(unix)]
    {
        let local = Fixture::new()?;
        let path = local.dir.path().join("origin.sock");
        origin::unix(&path)?;
        let masquerade = json!({"type": "masque", "config": {"type": "proxy", "url": format!("unix:{}", path.display())}});
        let _local = local.serve(local.inbound(json!({"security": masquerade}))?);
        let browser = Browser::open(&local).await?;
        let (response, body) = browser
            .fetch(http::Request::post("https://localhost/u"), b"ping")
            .await?;
        assert_eq!((response.status().as_u16(), &body[..]), (200, &b"ping"[..]));
        assert_eq!(seen(&response, "x-seen-host"), "localhost");
    }
    Ok(())
}

#[tokio::test]
async fn fixed_masquerade_serves_several_requests() -> Result<()> {
    let fixture = Fixture::new()?;
    let masquerade = json!({
        "type": "masque",
        "config": {
            "type": "string", "content": "nothing here", "status-code": 403,
            "headers": {"server": "nginx"},
        },
    });
    let _server = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;
    for path in ["/", "/again"] {
        let (response, body) = browser.fetch(get(path), b"").await?;
        assert_eq!(response.status(), 403);
        assert_eq!(seen(&response, "server"), "nginx");
        assert_eq!(body, b"nothing here");
    }
    echo(&Outbound::new(fixture.proxy(json!({}))?)?, b"hello")
        .await
        .context("auth after probe")
}

#[tokio::test]
async fn fixed_masquerade_is_empty_without_content() -> Result<()> {
    let fixture = Fixture::new()?;
    let masquerade = json!({"type": "masque", "config": {"type": "string"}});
    let _server = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;
    let (response, body) = browser.fetch(get("/"), b"").await?;
    assert_eq!(response.status(), 200);
    assert!(body.is_empty());
    Ok(())
}

#[tokio::test]
async fn udp_fullcone_shares_endpoint_and_preserves_third_party_reply_peer() -> Result<()> {
    use calibox_transport::udp::{Association, Datagram};
    use std::collections::HashMap;
    use tokio::sync::mpsc;

    type PeerMap = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>>>>;

    struct SharedSocket {
        socket: Arc<tokio::net::UdpSocket>,
        peers: PeerMap,
    }

    struct FullconeEndpoint {
        shared: Arc<SharedSocket>,
    }

    struct FullconeAssoc {
        socket: Arc<tokio::net::UdpSocket>,
        target: SocketAddr,
        rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        peer: Option<SocketAddr>,
    }

    #[async_trait]
    impl Datagram for FullconeAssoc {
        async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
            self.socket.send_to(&packet, self.target).await?;
            Ok(())
        }
        async fn recv(&mut self) -> Result<Vec<u8>> {
            let (sender, payload) = self.rx.recv().await.context("fullcone socket closed")?;
            self.peer = Some(sender);
            Ok(payload)
        }
        fn reply_peer(&self) -> Option<SocketAddr> {
            self.peer
        }
    }

    #[async_trait]
    impl Handler for FullconeEndpoint {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            anyhow::bail!("tcp unused")
        }
        async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
            let target: SocketAddr =
                format!("{}:{}", flow.target.host, flow.target.port).parse()?;
            let (tx, rx) = mpsc::channel(16);
            self.shared.peers.lock().unwrap().insert(target, tx);
            Ok(Some(Box::new(FullconeAssoc {
                socket: self.shared.socket.clone(),
                target,
                rx,
                peer: None,
            })))
        }
    }

    #[derive(Default)]
    struct FullconeHandler {
        endpoints: Mutex<HashMap<[u8; 8], Arc<SharedSocket>>>,
    }

    #[async_trait]
    impl Handler for FullconeHandler {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            anyhow::bail!("tcp unused")
        }
        fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
            let mut map = self.endpoints.lock().unwrap();
            let shared = map
                .entry(id)
                .or_insert_with(|| {
                    let std_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
                    std_sock.set_nonblocking(true).unwrap();
                    let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock).unwrap());
                    let peers: PeerMap = Arc::default();
                    let recv_sock = socket.clone();
                    let recv_peers = peers.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok((len, sender)) = recv_sock.recv_from(&mut buf).await {
                            let guard = recv_peers.lock().unwrap();
                            let tx = guard
                                .get(&sender)
                                .or_else(|| guard.values().next())
                                .cloned();
                            drop(guard);
                            if let Some(tx) = tx {
                                let _ = tx.try_send((sender, buf[..len].to_vec()));
                            }
                        }
                    });
                    Arc::new(SharedSocket { socket, peers })
                })
                .clone();
            Some(Arc::new(FullconeEndpoint { shared }))
        }
    }

    let fixture = Fixture::new()?;
    let fullcone = Arc::new(FullconeHandler::default());
    let _server = tokio::spawn(serve(
        SocketAddr::from(([127, 0, 0, 1], fixture.port)),
        "test-in".into(),
        fixture.inbound(json!({}))?,
        fullcone,
    ));

    let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let peer_c = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let addr_a = peer_a.local_addr()?;
    let addr_c = peer_c.local_addr()?;

    let outbound = Outbound::new(fixture.proxy(json!({}))?)?;
    let mut assoc = outbound
        .associate(Flow::new(
            calibox_transport::Target::new(addr_a.ip().to_string(), addr_a.port()),
            Origin::new("client", SocketAddr::from(([192, 0, 2, 42], 5555))),
        ))
        .await?
        .context("missing UDP association")?;

    assoc.send(b"ping-a".to_vec()).await?;
    let mut buf = [0u8; 64];
    let (n, external) = timeout(Duration::from_secs(3), peer_a.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"ping-a");

    // Normal reply from peer A preserves peer A as reply_peer().
    peer_a.send_to(b"reply-a", external).await?;
    assert_eq!(
        timeout(Duration::from_secs(3), assoc.recv()).await??,
        b"reply-a"
    );
    assert_eq!(assoc.reply_peer(), Some(addr_a));

    // Unsolicited third-party packet from peer C arrives on the same Fullcone socket
    // and is delivered to the client with peer C as reply_peer().
    peer_c.send_to(b"unsolicited-c", external).await?;
    assert_eq!(
        timeout(Duration::from_secs(3), assoc.recv()).await??,
        b"unsolicited-c"
    );
    assert_eq!(assoc.reply_peer(), Some(addr_c));

    // A second target of the same local endpoint keeps the server-side mapping.
    let local = |source: u16, target: SocketAddr| {
        Flow::new(
            calibox_transport::Target::new(target.ip().to_string(), target.port()),
            Origin::new("client", SocketAddr::from(([192, 0, 2, 42], source))),
        )
    };
    let mut second = outbound
        .associate(local(5555, addr_c))
        .await?
        .context("missing UDP association")?;
    second.send(b"ping-c".to_vec()).await?;
    let (n, from) = timeout(Duration::from_secs(3), peer_c.recv_from(&mut buf)).await??;
    assert_eq!((&buf[..n], from), (&b"ping-c"[..], external));
    peer_c.send_to(b"reply-c", external).await?;
    assert_eq!(
        timeout(Duration::from_secs(3), second.recv()).await??,
        b"reply-c"
    );
    assert_eq!(second.reply_peer(), Some(addr_c));
    peer_a.send_to(b"again-a", external).await?;
    assert_eq!(
        timeout(Duration::from_secs(3), assoc.recv()).await??,
        b"again-a"
    );

    // Another local endpoint gets a mapping of its own.
    let mut other = outbound
        .associate(local(5556, addr_a))
        .await?
        .context("missing UDP association")?;
    other.send(b"other".to_vec()).await?;
    let (n, from) = timeout(Duration::from_secs(3), peer_a.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"other");
    assert_ne!(from, external);

    // The shared session survives its first flow.
    drop(assoc);
    second.send(b"still-c".to_vec()).await?;
    let (n, from) = timeout(Duration::from_secs(3), peer_c.recv_from(&mut buf)).await??;
    assert_eq!((&buf[..n], from), (&b"still-c"[..], external));
    Ok(())
}

#[tokio::test]
async fn masquerade_file_serves_static_and_blocks_traversal() -> Result<()> {
    let fixture = Fixture::new()?;
    let site_root = fixture.dir.path().join("site");
    let sub = site_root.join("sub");
    fs::create_dir_all(&sub)?;
    fs::write(site_root.join("index.html"), b"<h1>hello</h1>")?;
    fs::write(sub.join("hello.txt"), b"plain text")?;
    fs::write(site_root.join("app.js"), b"console.log(1);")?;
    fs::write(fixture.dir.path().join("secret.txt"), b"top-secret")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        fixture.dir.path().join("secret.txt"),
        site_root.join("escape.txt"),
    )?;

    // Nonexistent directory is rejected by check().
    assert!(
        fixture
            .inbound(
                json!({"security": {"type": "masque", "config": {"type": "file", "dir": fixture.dir.path().join("missing")}}})
            )?
            .check()
            .is_err()
    );

    let masquerade = json!({"type": "masque", "config": {"type": "file", "dir": site_root}});
    let _server = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;

    let (resp, body) = browser.fetch(get("/"), b"").await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(seen(&resp, "content-type"), "text/html; charset=utf-8");
    assert_eq!(body, b"<h1>hello</h1>");

    let (resp, body) = browser.fetch(get("/app.js"), b"").await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        seen(&resp, "content-type"),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(body, b"console.log(1);");

    let head_req = http::Request::head("https://localhost/sub/hello.txt");
    let (resp, body) = browser.fetch(head_req, b"").await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(seen(&resp, "content-type"), "text/plain; charset=utf-8");
    assert_eq!(seen(&resp, "content-length"), "10");
    assert!(body.is_empty());

    let (resp, _) = browser.fetch(get("/does-not-exist"), b"").await?;
    assert_eq!(resp.status(), 404);

    let (resp, _) = browser
        .fetch(http::Request::post("https://localhost/"), b"")
        .await?;
    assert_eq!(resp.status(), 405);
    assert_eq!(seen(&resp, "allow"), "GET, HEAD");

    for bad in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/sub/../../secret.txt",
        "/sub/%2e%2e/%2e%2e/secret.txt",
    ] {
        let (resp, body) = browser.fetch(get(bad), b"").await?;
        assert_eq!(resp.status(), 403, "{bad}");
        assert!(body.is_empty());
    }
    #[cfg(unix)]
    {
        let (resp, body) = browser.fetch(get("/escape.txt"), b"").await?;
        assert_eq!(resp.status(), 403);
        assert!(body.is_empty());
    }

    // Authenticated HY2 clients still work alongside static file masquerade.
    echo(&Outbound::new(fixture.proxy(json!({}))?)?, b"hello").await?;
    Ok(())
}

#[tokio::test]
async fn masquerade_proxy_reuses_connections_and_rejects_http1_upgrade() -> Result<()> {
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;

    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin_port = listener.local_addr()?.port();
    let accepts_clone = accepts.clone();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, anyhow::Error>(
                        Response::builder()
                            .status(200)
                            .body(Full::new(Bytes::from_static(b"pong")))?,
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(io), svc)
                    .await;
            });
        }
    });

    let fixture = Fixture::new()?;
    let masquerade = json!({"type": "masque", "config": {"type": "proxy", "url": format!("http://127.0.0.1:{origin_port}")}});
    let _server = fixture.serve(fixture.inbound(json!({"security": masquerade}))?);
    let browser = Browser::open(&fixture).await?;

    // 4 sequential requests reuse the single pooled HTTP/1.1 origin connection.
    for _ in 0..4 {
        let (resp, body) = browser.fetch(get("/ping"), b"").await?;
        assert_eq!(resp.status(), 200);
        assert_eq!(body, b"pong");
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "expected HTTP/1.1 connection reuse"
    );

    // HTTP/1.1 Upgrade headers violate RFC 9114 §4.2 and must be rejected with H3_MESSAGE_ERROR.
    let ws_req = get("/ws")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(())?;
    let mut stream = browser.sender.clone().send_request(ws_req).await?;
    let res = timeout(Duration::from_secs(3), stream.recv_response()).await?;
    assert!(
        res.is_err(),
        "HTTP/3 masquerade proxy must reject Upgrade: websocket with stream error"
    );
    Ok(())
}

#[tokio::test]
async fn client_resolves_server_domain_via_transport_resolver() -> Result<()> {
    let fixture = Fixture::new()?;
    let _server = fixture.serve(fixture.inbound(json!({}))?);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();
    let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
        let calls = calls_clone.clone();
        Box::pin(async move {
            if host == "hy2-server.invalid" {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            } else {
                Ok(Vec::new())
            }
        })
    });

    let outbound = Outbound::new(fixture.proxy(json!({
        "server": "hy2-server.invalid",
        "tls": {"server-name": "localhost"},
    }))?)?
    .with_upstream(calibox_transport::Upstream {
        resolver: Some(resolver),
        ..Default::default()
    })?;
    echo(&outbound, b"resolved-via-hook").await?;
    assert!(calls.load(Ordering::SeqCst) >= 1);
    Ok(())
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let first = recv.read_u8().await?;
    let width = 1usize << (first >> 6);
    let mut raw = [0u8; 8];
    raw[8 - width] = first & 0x3f;
    recv.read_exact(&mut raw[9 - width..]).await?;
    Ok(u64::from_be_bytes(raw))
}

#[tokio::test]
async fn zero_rtt_out_of_order_early_tcp_stream_before_auth_succeeds() -> Result<()> {
    let fixture = Fixture::new()?;
    let (seen, _server) = fixture.serve(fixture.inbound(json!({"ext": {"send-earlydata": true}}))?);

    // 1. Authenticated connection where a `0x401` TCP stream arrives BEFORE `POST /auth`.
    let (endpoint, conn) = Browser::connect_raw(&fixture).await?;
    let (mut early_send, mut early_recv) = conn.open_bi().await?;
    let target = b"echo.invalid:443";
    let mut frame = vec![0x44, 0x01, target.len() as u8];
    frame.extend_from_slice(target);
    frame.push(0); // 0-byte padding
    early_send.write_all(&frame).await?;
    early_send.write_all(b"early-before-auth").await?;
    early_send.finish()?;

    // Ensure the server accepts and holds the `0x401` stream before `/auth` is sent.
    sleep(Duration::from_millis(80)).await;

    let (mut driver, mut sender) = h3::client::builder()
        .send_grease(false)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await?;
    tokio::spawn(async move { driver.wait_idle().await });
    let auth_req = http::Request::post("https://hysteria/auth")
        .header("hysteria-auth", &fixture.password)
        .header("hysteria-cc-rx", "0")
        .body(())?;
    let mut auth_stream = sender.send_request(auth_req).await?;
    auth_stream.finish().await?;
    let resp = timeout(Duration::from_secs(3), auth_stream.recv_response()).await??;
    assert_eq!(resp.status().as_u16(), 233);

    // Read HY2 TCP response status/message/padding then echoed early payload.
    assert_eq!(
        timeout(Duration::from_secs(3), early_recv.read_u8()).await??,
        0
    );
    let msg_len = read_varint(&mut early_recv).await? as usize;
    early_recv.read_exact(&mut vec![0u8; msg_len]).await?;
    let pad_len = read_varint(&mut early_recv).await? as usize;
    early_recv.read_exact(&mut vec![0u8; pad_len]).await?;
    let echo = timeout(Duration::from_secs(3), early_recv.read_to_end(1024)).await??;
    assert_eq!(echo, b"early-before-auth");
    assert_eq!(seen.connects.load(Ordering::SeqCst), 1);
    drop((sender, endpoint));

    // 2. Unauthenticated connection with an early `0x401` stream must NEVER dispatch to target.
    let (endpoint2, conn2) = Browser::connect_raw(&fixture).await?;
    let (mut early2_send, _early2_recv) = conn2.open_bi().await?;
    early2_send.write_all(&frame).await?;
    early2_send.write_all(b"unauth").await?;
    early2_send.finish()?;
    sleep(Duration::from_millis(40)).await;
    let (mut driver2, mut sender2) = h3::client::builder()
        .send_grease(false)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn2.clone()))
        .await?;
    tokio::spawn(async move { driver2.wait_idle().await });
    let bad_req = http::Request::post("https://hysteria/auth")
        .header("hysteria-auth", "wrong-password")
        .body(())?;
    let mut bad_stream = sender2.send_request(bad_req).await?;
    bad_stream.finish().await?;
    let bad_resp = timeout(Duration::from_secs(3), bad_stream.recv_response()).await??;
    assert_eq!(bad_resp.status().as_u16(), 404);
    conn2.close(0u32.into(), b"done");
    drop((sender2, endpoint2));
    sleep(Duration::from_millis(50)).await;
    assert_eq!(seen.connects.load(Ordering::SeqCst), 1);

    Ok(())
}

#[tokio::test]
async fn selects_certificate_by_sni_exact_wildcard_and_default() -> Result<()> {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir()?;
    let make_cert = |name: &str,
                     sans: &[&str]|
     -> Result<(
        std::path::PathBuf,
        std::path::PathBuf,
        String,
        String,
        String,
    )> {
        let cert = rcgen::generate_simple_self_signed(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )?;
        let pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();
        let cert_path = dir.path().join(format!("{name}.crt"));
        let key_path = dir.path().join(format!("{name}.key"));
        fs::write(&cert_path, &pem)?;
        fs::write(&key_path, &key_pem)?;
        let pin = Sha256::digest(cert.cert.der())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok((cert_path, key_path, pem, key_pem, pin))
    };

    let (ca_a, key_a, _, _, pin_a) = make_cert("a", &["alpha.example.test"])?;
    let (ca_b, _, pem_b, key_pem_b, _pin_b) = make_cert("b", &["beta.example.test"])?;
    let (ca_c, key_c, _, _, pin_c) = make_cert("c", &["*.wild.example.test"])?;
    let (ca_d, key_d, _, _, pin_d) = make_cert("d", &["internal.local"])?;

    let port = free_port();
    let password = "sni-multi-cert-secret";
    let inbound: Inbound = serde_json::from_value(json!({
        "users": [{"auth": password}],
        "tls": {
            "certs": [
                {"cert-file": &ca_a, "key-file": &key_a},
                {
                    "cert": pem_b.lines().map(str::to_owned).collect::<Vec<_>>(),
                    "key": key_pem_b.lines().map(str::to_owned).collect::<Vec<_>>(),
                },
                {"cert-file": &ca_c, "key-file": &key_c},
                {
                    "cert-file": &ca_d,
                    "key-file": &key_d,
                    "server-names": ["override.example.test"]
                }
            ]
        }
    }))?;
    inbound.check()?;
    let seen = Arc::new(Seen::default());
    let _server = tokio::spawn(serve(
        SocketAddr::from(([127, 0, 0, 1], port)),
        "test-in".into(),
        inbound,
        Arc::new(Target(seen)),
    ));

    let flow = Flow::new(
        calibox_transport::Target::new("echo.invalid", 443),
        Origin::new("client", SocketAddr::from(([192, 0, 2, 10], 40000))),
    );
    let dial = |extra: Value| {
        let flow = flow.clone();
        async move {
            let mut cfg = json!({
                "server": "127.0.0.1",
                "port": port,
                "password": password,
            });
            merge(&mut cfg, extra);
            let outbound = Outbound::new(serde_json::from_value(cfg)?)?;
            let mut stream = outbound.connect(flow).await?;
            stream.write_all(b"ok").await?;
            stream.shutdown().await?;
            let mut buf = Vec::new();
            timeout(Duration::from_secs(3), stream.read_to_end(&mut buf)).await??;
            ensure!(buf == b"ok");
            Ok::<_, anyhow::Error>(())
        }
    };

    // Exact match: alpha -> Cert A (passes with CA A, fails with CA B)
    dial(json!({"tls": {"server-name": "alpha.example.test", "ca-file": &ca_a}})).await?;
    assert!(
        dial(json!({"tls": {"server-name": "alpha.example.test", "ca-file": &ca_b}}))
            .await
            .is_err()
    );

    // Case-insensitive exact match (inline PEM): BETA -> Cert B
    dial(json!({"tls": {"server-name": "BETA.EXAMPLE.TEST", "ca-file": &ca_b}})).await?;
    assert!(
        dial(json!({"tls": {"server-name": "BETA.EXAMPLE.TEST", "ca-file": &ca_a}}))
            .await
            .is_err()
    );

    // Single-label wildcard match: sub.wild.example.test -> Cert C
    dial(json!({"tls": {"server-name": "sub.wild.example.test", "ca-file": &ca_c}})).await?;

    // Explicit `server-names` override: override.example.test -> Cert D
    dial(json!({
        "tls": {"server-name": "override.example.test", "disable-cert-verify": true, "pin-sha256": pin_d},
    }))
    .await?;

    // Multi-label domain must NOT match single-label wildcard -> falls back to default Cert A
    // Unknown SNI also falls back to default Cert A.
    for fallback_sni in ["deep.sub.wild.example.test", "unknown.example.test"] {
        dial(json!({
            "tls": {"server-name": fallback_sni, "disable-cert-verify": true, "pin-sha256": &pin_a},
        }))
        .await?;
        assert!(
            dial(json!({
                "tls": {"server-name": fallback_sni, "disable-cert-verify": true, "pin-sha256": &pin_c},
            }))
            .await
            .is_err(),
            "{fallback_sni} must present default Cert A, not Cert C"
        );
    }

    // Reject duplicate SNI across certificates, empty `server-names`, and empty `certs`.
    for bad_tls in [
        json!({"certs": []}),
        json!({"certs": [
            {"cert-file": &ca_a, "key-file": &key_a, "server-names": []}
        ]}),
        json!({"certs": [
            {"cert-file": &ca_a, "key-file": &key_a, "server-names": ["dup.example.test"]},
            {"cert-file": &ca_c, "key-file": &key_c, "server-names": ["DUP.EXAMPLE.TEST"]}
        ]}),
    ] {
        let bad: Inbound = serde_json::from_value(json!({
            "users": [{"auth": password}],
            "tls": bad_tls
        }))?;
        assert!(bad.check().is_err());
    }
    let dup_san: Inbound = serde_json::from_value(json!({
        "users": [{"auth": password}],
        "tls": {"certs": [
            {"cert-file": &ca_a, "key-file": &key_a},
            {"cert-file": &ca_a, "key-file": &key_a}
        ]}
    }))?;
    assert!(dup_san.check().is_err());

    Ok(())
}

#[tokio::test]
async fn cwnd_validation_and_congestion_controllers() -> Result<()> {
    let fixture = Fixture::new()?;
    for bad in [
        json!({"cwnd": 3}),
        json!({"cwnd": 20001}),
        json!({"congestion": "brutal", "brutal": {"up": "10 Mbps"}, "cwnd": 32}),
        json!({"congestion": "force-brutal", "brutal": {"up": "10 Mbps"}, "cwnd": 32}),
    ] {
        assert!(
            Outbound::new(fixture.proxy(json!({"quic": bad.clone()}))?).is_err(),
            "{bad}"
        );
        assert!(
            fixture
                .inbound(json!({"quic": bad.clone()}))?
                .check()
                .is_err(),
            "{bad}"
        );
    }

    for quic in [
        json!({"bbr-profile": "aggressive", "cwnd": 48}),
        json!({"congestion": "cubic", "cwnd": 4}),
        json!({"congestion": "reno", "cwnd": 32}),
        json!({"congestion": "bbr", "bbr-profile": "standard", "cwnd": 64}),
        json!({"congestion": "bbr", "bbr-profile": "aggressive", "cwnd": 48}),
        json!({"congestion": "bbr", "bbr-profile": "conservative", "cwnd": 16}),
    ] {
        let f = Fixture::new()?;
        let inbound = f.inbound(json!({"quic": quic.clone()}))?;
        inbound.check()?;
        let _server = f.serve(inbound);
        let outbound = Outbound::new(f.proxy(json!({"quic": quic}))?)?;
        echo(&outbound, b"cwnd-ok").await?;
    }
    Ok(())
}

#[tokio::test]
async fn udp_mtu_and_obfs_max_packet_size() -> Result<()> {
    let fixture = Fixture::new()?;
    for bad in [
        json!({"quic": {"udp-mtu": 1199}}),
        json!({"quic": {"udp-mtu": 1453}}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd", "max-packet-size": 1207}}}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd", "max-packet-size": 65508}}}),
        json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd"}}, "quic": {"udp-mtu": 1445}}),
        json!({
            "security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd", "max-packet-size": 1300}},
            "quic": {"udp-mtu": 1293}
        }),
    ] {
        assert!(Outbound::new(fixture.proxy(bad.clone())?).is_err(), "{bad}");
        assert!(fixture.inbound(bad.clone())?.check().is_err(), "{bad}");
    }

    // Chrome Parrot must not overwrite an explicit udp-mtu.
    assert_eq!(
        first_packet(&fixture, json!({"quic": {"udp-mtu": 1360}}))
            .await?
            .len(),
        1360
    );
    assert_eq!(
        first_packet(&fixture, json!({"quic": {"udp-mtu": 1200}}))
            .await?
            .len(),
        1200
    );
    // And obfs max-packet-size below 1258 caps Chrome Parrot's Initial packet.
    assert_eq!(
        first_packet(
            &fixture,
            json!({"security": {"type": "obfs", "config": {"type": "salamander", "password": "abcd", "max-packet-size": 1220}}})
        )
        .await?
        .len(),
        1220
    );

    let security = json!({"type": "obfs", "config": {"type": "salamander", "password": "abcd", "max-packet-size": 1300}});
    let quic = json!({"udp-mtu": 1292});
    let inbound = fixture.inbound(json!({"security": security.clone(), "quic": quic.clone()}))?;
    inbound.check()?;
    let _server = fixture.serve(inbound);
    let outbound = Outbound::new(fixture.proxy(json!({"security": security, "quic": quic}))?)?;
    echo(&outbound, &vec![5u8; 64 * 1024]).await?;
    assert_eq!(
        outbound.exchange(flow("192.0.2.1"), vec![7; 3000]).await?,
        vec![7; 3000]
    );
    Ok(())
}

#[tokio::test]
async fn custom_alpn_negotiation_and_validation() -> Result<()> {
    let fixture = Fixture::new()?;
    for bad_alpn in [json!([]), json!([""])] {
        let mut inbound = fixture.inbound(json!({}))?;
        inbound.tls.alpn = serde_json::from_value(bad_alpn.clone())?;
        assert!(inbound.check().is_err(), "{bad_alpn}");
        assert!(
            Outbound::new(fixture.proxy(json!({"tls": {"alpn": bad_alpn}}))?).is_err(),
            "client alpn"
        );
    }

    let mut inbound = fixture.inbound(json!({}))?;
    inbound.tls.alpn = Some(vec!["hy2-custom".into()]);
    inbound.check()?;
    let _server = fixture.serve(inbound);

    // Default ALPN ("h3") fails when server requires "hy2-custom".
    let default_client = Outbound::new(fixture.proxy(json!({}))?)?;
    assert!(default_client.connect(flow("echo.invalid")).await.is_err());

    for alpn in [json!(["hy2-custom"]), json!(["other", "hy2-custom"])] {
        let outbound = Outbound::new(fixture.proxy(json!({"tls": {"alpn": alpn}}))?)?;
        echo(&outbound, b"alpn-ok").await?;
    }
    Ok(())
}

#[tokio::test]
async fn mtls_client_authentication() -> Result<()> {
    let make_client_cert = |cn: &str| -> Result<(String, String)> {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()])?;
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok((cert.pem(), key.serialize_pem()))
    };

    let (cert_a_pem, key_a_pem) = make_client_cert("client-a.local")?;
    let (cert_b_pem, key_b_pem) = make_client_cert("client-b.local")?;
    let fixture = Fixture::new()?;
    let ca_path = fixture.dir.path().join("client-ca.pem");
    let cert_a_path = fixture.dir.path().join("client-a.pem");
    let key_a_path = fixture.dir.path().join("client-a.key");
    let cert_b_path = fixture.dir.path().join("client-b.pem");
    let key_b_path = fixture.dir.path().join("client-b.key");
    fs::write(&ca_path, &cert_a_pem)?;
    fs::write(&cert_a_path, &cert_a_pem)?;
    fs::write(&key_a_path, &key_a_pem)?;
    fs::write(&cert_b_path, &cert_b_pem)?;
    fs::write(&key_b_path, &key_b_pem)?;

    let cert_a_lines: Vec<String> = cert_a_pem.lines().map(str::to_owned).collect();
    let key_a_lines: Vec<String> = key_a_pem.lines().map(str::to_owned).collect();

    // Reject invalid mTLS configurations.
    let mut both_ca = fixture.inbound(json!({}))?;
    both_ca.tls.client_ca_file = Some(ca_path.clone());
    both_ca.tls.client_ca = Some(cert_a_lines.clone());
    assert!(both_ca.check().is_err());

    let mut empty_ca = fixture.inbound(json!({}))?;
    empty_ca.tls.client_ca = Some(Vec::new());
    assert!(empty_ca.check().is_err());

    for bad_client in [
        json!({"tls": {"client-cert-file": &cert_a_path}}),
        json!({"tls": {"client-key-file": &key_a_path}}),
        json!({"tls": {"client-cert": &cert_a_lines}}),
        json!({"tls": {"client-key": &key_a_lines}}),
        json!({
            "tls": {"client-cert-file": &cert_a_path, "client-cert": &cert_a_lines, "client-key-file": &key_a_path},
        }),
        json!({
            "tls": {"client-cert-file": &cert_a_path, "client-key-file": &key_a_path, "client-key": &key_a_lines},
        }),
    ] {
        assert!(
            Outbound::new(fixture.proxy(bad_client.clone())?).is_err(),
            "{bad_client}"
        );
    }

    // File-based client CA on inbound.
    let mut inbound = fixture.inbound(json!({}))?;
    inbound.tls.client_ca_file = Some(ca_path);
    inbound.check()?;
    let _server = fixture.serve(inbound);

    // Without client cert -> rejected.
    assert!(
        Outbound::new(fixture.proxy(json!({}))?)?
            .connect(flow("echo.invalid"))
            .await
            .is_err()
    );
    // With wrong client cert -> rejected.
    assert!(
        Outbound::new(fixture.proxy(json!({
            "tls": {"client-cert-file": &cert_b_path, "client-key-file": &key_b_path},
        }))?)?
        .connect(flow("echo.invalid"))
        .await
        .is_err()
    );
    // With matching file-based client cert -> accepted.
    let file_client = Outbound::new(fixture.proxy(json!({
        "tls": {"client-cert-file": &cert_a_path, "client-key-file": &key_a_path},
    }))?)?;
    echo(&file_client, b"mtls-file-ok").await?;

    // Inline client CA on inbound + inline client cert/key on outbound.
    let inline_fixture = Fixture::new()?;
    let mut inline_inbound = inline_fixture.inbound(json!({}))?;
    inline_inbound.tls.client_ca = Some(cert_a_lines.clone());
    inline_inbound.check()?;
    let _inline_server = inline_fixture.serve(inline_inbound);
    let inline_client = Outbound::new(inline_fixture.proxy(json!({
        "tls": {"client-cert": cert_a_lines, "client-key": key_a_lines},
    }))?)?;
    echo(&inline_client, b"mtls-inline-ok").await?;
    Ok(())
}

#[test]
fn ech_config_validation() -> Result<()> {
    use base64::Engine as _;

    let fixture = Fixture::new()?;
    let bad_ech = base64::engine::general_purpose::STANDARD.encode(b"not an ech config list");
    let empty_ech = base64::engine::general_purpose::STANDARD.encode([0u8, 0u8]);
    for bad in [
        "",
        "   \n\t ",
        "not-valid-base64!!!",
        bad_ech.as_str(),
        empty_ech.as_str(),
    ] {
        assert!(
            Outbound::new(fixture.proxy(json!({"tls": {"ech-config": bad}}))?).is_err(),
            "{bad:?}"
        );
    }

    // Valid ECHConfigList (draft-18, DHKEM(X25519), HKDF-SHA256, AES-128-GCM).
    let public_name = b"public.example";
    let mut contents = Vec::new();
    contents.push(1); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM_X25519_HKDF_SHA256
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x11u8; 32]); // public_key
    contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites length
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF_SHA256
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES_128_GCM
    contents.push(32); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name);
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

    let mut payload = Vec::new();
    payload.extend_from_slice(&0xfe0du16.to_be_bytes()); // EchVersion::V18
    payload.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    payload.extend_from_slice(&contents);

    let mut ech_list = Vec::new();
    ech_list.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    ech_list.extend_from_slice(&payload);

    let encoded = base64::engine::general_purpose::STANDARD.encode(&ech_list);
    let with_whitespace = format!("  {}\n{}  ", &encoded[..12], &encoded[12..]);
    assert!(Outbound::new(fixture.proxy(json!({"tls": {"ech-config": with_whitespace}}))?).is_ok());
    Ok(())
}
