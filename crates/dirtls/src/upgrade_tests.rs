//! Outbound and inbound over loopback, with origins that do and do not
//! complete a TLS 1.3 splice.
use crate::{
    config::{SampleOptions, VerLimit, sample, sample_with},
    direct_tests::server_hello,
};
use anyhow::{Result, ensure};
use calibox_reality::{RealityClientConfig, RealityClientConnection};
use calibox_transport::{Flow, Handler, Stream};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Routes every flow to one origin and counts them.
struct Route {
    origin: std::net::SocketAddr,
    opened: AtomicUsize,
}
#[async_trait::async_trait]
impl Handler for Route {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        if flow.inbound.starts_with("dialer/") {
            assert_eq!(flow.host, "edge.invalid");
            assert_eq!(flow.port, self.origin.port());
        }
        self.opened.fetch_add(1, Ordering::SeqCst);
        let socket = TcpStream::connect(self.origin).await?;
        // Dialers may return a buffered stream without a directly usable fd.
        Ok(Box::new(tokio::io::BufReader::new(socket)))
    }
}

/// A TLS 1.3 ClientHello as an application would send it.
fn client_hello() -> Result<Vec<u8>> {
    let mut hello = Vec::new();
    RealityClientConnection::new(RealityClientConfig {
        public_key: [9; 32],
        short_id: [0; 8],
        server_name: "origin.example".into(),
        cipher_suites: vec![],
        mldsa65_verify: None,
        client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
    })?
    .write_tls(&mut hello)?;
    Ok(hello)
}

struct Outcome {
    /// What the application read before the echo.
    answer: Vec<u8>,
    /// Bytes the proxy server wrote to the outbound, per connection.
    wire: Vec<Vec<u8>>,
    /// Bytes the outbound wrote to the proxy server, per connection.
    client_wire: Vec<Vec<u8>>,
    opened: usize,
    /// TCP connections and ClientHellos the origin received.
    origin: usize,
    /// TCP connections the REALITY target received.
    target: usize,
}

enum Redial {
    None,
    Direct,
    ViaDialer,
}

async fn flow(answer: Vec<u8>, redial: Redial, fingerprint: Option<&str>) -> Result<Outcome> {
    flows(answer, redial, fingerprint, 1).await
}

/// Runs `count` flows in turn through one outbound against an origin that answers the ClientHello with
/// `answer` and then echoes. To force a redial, the relay damages the end of the first flight
/// the proxy server sends on the first connection.
async fn flows(
    answer: Vec<u8>,
    redial: Redial,
    fingerprint: Option<&str>,
    count: usize,
) -> Result<Outcome> {
    flows_with(
        answer,
        redial,
        SampleOptions {
            fingerprint: fingerprint.map(Into::into),
            ..Default::default()
        },
        count,
    )
    .await
}

async fn flow_with(answer: Vec<u8>, redial: Redial, opts: SampleOptions) -> Result<Outcome> {
    flows_with(answer, redial, opts, 1).await
}

async fn flows_with(
    answer: Vec<u8>,
    redial: Redial,
    opts: SampleOptions,
    count: usize,
) -> Result<Outcome> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let hello = client_hello()?;
    let expected = hello.clone();
    let reply = answer.clone();
    let route = Arc::new(Route {
        origin: origin.local_addr()?,
        opened: AtomicUsize::new(0),
    });
    let origin_seen = Arc::new(AtomicUsize::new(0));
    let target_seen = Arc::new(AtomicUsize::new(0));
    let (seen, redials) = (origin_seen.clone(), target_seen.clone());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = origin.accept().await?;
            let (expected, reply, seen) = (expected.clone(), reply.clone(), seen.clone());
            tokio::spawn(async move {
                let mut got = vec![0; expected.len()];
                socket.read_exact(&mut got).await?;
                // The origin sees the application's ClientHello, not the masked one.
                assert!(got == expected);
                seen.fetch_add(1, Ordering::SeqCst);
                socket.write_all(&reply).await?;
                let mut data = [0; 4096];
                loop {
                    let n = socket.read(&mut data).await?;
                    if n == 0 {
                        return Ok::<_, anyhow::Error>(());
                    }
                    socket.write_all(&data[..n]).await?;
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    });
    // The REALITY target, only contacted when the outbound redials.
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let target_address = target.local_addr()?.to_string();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = target.accept().await?;
            redials.fetch_add(1, Ordering::SeqCst);
            let mut data = [0; 4096];
            let _ = socket.read(&mut data).await?;
            let mut flight = server_hello(0x1301, true);
            flight.extend([20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 40]);
            flight.extend([5; 40]);
            socket.write_all(&flight).await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    });

    // A recording relay between outbound and inbound. A REALITY redial
    // shows up as a second connection.
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let (mut outbound, server) = sample_with(front.local_addr()?.port(), &target_address, opts)?;
    // A failed upgrade must redial through the same handler, including after
    // the first connect future returns and the relay is running on its own.
    let dialer = Arc::new(Route {
        origin: front.local_addr()?,
        opened: AtomicUsize::new(0),
    });
    let lookups = Arc::new(AtomicUsize::new(0));
    let calls = lookups.clone();
    let address = front.local_addr()?;
    outbound.server = "edge.invalid".into();
    outbound = outbound.with_resolver(Some(Arc::new(move |host, port| {
        assert_eq!(host, "edge.invalid");
        assert_eq!(port, address.port());
        calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(vec![address]) })
    })));
    if matches!(redial, Redial::ViaDialer) {
        outbound = outbound.with_dialer(Some(calibox_transport::Dialer::new(dialer.clone())));
    }
    let corrupt = !matches!(redial, Redial::None);
    let address = inbound.local_addr()?;
    tokio::spawn(server.serve(inbound, "in".into(), route.clone()));
    let wire = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let client_wire = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let tap = wire.clone();
    let client_tap = client_wire.clone();
    tokio::spawn(async move {
        loop {
            let (client, _) = front.accept().await?;
            let server = TcpStream::connect(address).await?;
            let index = {
                let mut wire = tap.lock().unwrap();
                wire.push(Vec::new());
                client_tap.lock().unwrap().push(Vec::new());
                wire.len() - 1
            };
            let tap = tap.clone();
            let client_tap = client_tap.clone();
            tokio::spawn(async move {
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                tokio::spawn(async move {
                    let mut data = [0; 4096];
                    loop {
                        let n = client_read.read(&mut data).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        {
                            let mut tap = client_tap.lock().unwrap();
                            tap[index].extend_from_slice(&data[..n]);
                        }
                        if server_write.write_all(&data[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let mut data = [0; 4096];
                loop {
                    let n = server_read.read(&mut data).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let seen = {
                        let mut tap = tap.lock().unwrap();
                        tap[index].extend_from_slice(&data[..n]);
                        tap[index].len()
                    };
                    if corrupt && index == 0 && seen == n {
                        data[n - 1] ^= 1;
                    }
                    if client_write.write_all(&data[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    });

    let mut got = vec![0; answer.len()];
    for _ in 0..count {
        let mut app = outbound
            .connect(Flow {
                user: None,
                inbound: "test".into(),
                source: "127.0.0.1:9".parse()?,
                host: "origin.example".into(),
                port: 443,
                ingress: Default::default(),
            })
            .await?;
        app.write_all(&hello).await?;
        timeout(Duration::from_secs(10), app.read_exact(&mut got)).await??;
        assert!(got == answer);
        for round in 0..3u8 {
            let ping = vec![round; 3000];
            app.write_all(&ping).await?;
            let mut pong = vec![0; ping.len()];
            timeout(Duration::from_secs(10), app.read_exact(&mut pong)).await??;
            assert!(pong == ping);
        }
    }
    let wire = wire.lock().unwrap().clone();
    let client_wire = client_wire.lock().unwrap().clone();
    if matches!(redial, Redial::ViaDialer) {
        assert_eq!(lookups.load(Ordering::SeqCst), 0);
        assert_eq!(dialer.opened.load(Ordering::SeqCst), wire.len());
    } else {
        assert_eq!(lookups.load(Ordering::SeqCst), wire.len());
    }
    Ok(Outcome {
        answer: got,
        wire,
        client_wire,
        opened: route.opened.load(Ordering::SeqCst),
        origin: origin_seen.load(Ordering::SeqCst),
        target: target_seen.load(Ordering::SeqCst),
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn client_hello_extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
    assert_eq!(record[..3], [22, 3, 1]);
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let hello = &record[5..5 + record_len];
    let mut at = 39 + hello[38] as usize;
    let suites_len = u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    at += 2 + suites_len;
    at += 1 + hello[at] as usize;
    let exts_len = u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    let mut data = &hello[at + 2..at + 2 + exts_len];
    let mut extensions = Vec::new();
    while !data.is_empty() {
        let kind = u16::from_be_bytes([data[0], data[1]]);
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        extensions.push((kind, data[4..4 + len].to_vec()));
        data = &data[4 + len..];
    }
    extensions
}

#[tokio::test]
async fn tls13_origin_is_spliced_without_upgrade() -> Result<()> {
    let mut answer = server_hello(0x1301, true);
    answer.extend([20, 3, 3, 0, 1, 1]);
    let outcome = flow(answer.clone(), Redial::None, None).await?;
    assert!(outcome.answer == answer);
    assert_eq!((outcome.wire.len(), outcome.opened), (1, 1));
    assert_eq!((outcome.origin, outcome.target), (1, 0));
    // The origin's ServerHello is on the wire as is.
    assert!(outcome.wire[0].starts_with(&answer));
    Ok(())
}

#[tokio::test]
async fn tls12_origin_is_upgraded_on_the_same_connection() -> Result<()> {
    let mut answer = server_hello(0xc02f, false);
    answer.extend(b"certificate and the rest");
    let outcome = flow(answer.clone(), Redial::None, None).await?;
    assert!(outcome.answer == answer);
    // One proxy connection, one origin connection.
    assert_eq!((outcome.wire.len(), outcome.opened), (1, 1));
    // The origin got one TCP connection and one ClientHello, and the
    // REALITY target was never dialed.
    assert_eq!((outcome.origin, outcome.target), (1, 0));
    // The wire starts with a synthetic TLS 1.3 ServerHello and never shows
    // the origin's bytes.
    let wire = &outcome.wire[0];
    assert_eq!(wire[0], 22);
    assert!(crate::guard::classify(wire) == crate::guard::Kind::Tls13);
    assert!(!wire.starts_with(&answer));
    assert!(!contains(wire, b"certificate and the rest"));
    assert!(!contains(wire, &[1; 64]));
    Ok(())
}

#[tokio::test]
async fn retrying_origin_is_upgraded_on_the_same_connection() -> Result<()> {
    let mut answer = server_hello(0x1301, true);
    answer[11..43].copy_from_slice(&RETRY);
    let outcome = flow(answer.clone(), Redial::None, None).await?;
    assert!(outcome.answer == answer);
    assert_eq!((outcome.wire.len(), outcome.opened), (1, 1));
    assert_eq!((outcome.origin, outcome.target), (1, 0));
    assert!(!contains(&outcome.wire[0], &RETRY));
    Ok(())
}

/// A successful upgrade must not push later flows to the same origin onto
/// the redial path: every flow keeps one proxy and one origin connection.
#[tokio::test]
async fn repeated_flows_keep_upgrading_in_place() -> Result<()> {
    let mut legacy = server_hello(0xc02f, false);
    legacy.extend(b"certificate and the rest");
    let mut retry = server_hello(0x1301, true);
    retry[11..43].copy_from_slice(&RETRY);
    for answer in [legacy, retry] {
        let outcome = flows(answer.clone(), Redial::None, None, 3).await?;
        assert_eq!((outcome.wire.len(), outcome.opened), (3, 3));
        assert_eq!((outcome.origin, outcome.target), (3, 0));
        for wire in &outcome.wire {
            assert!(crate::guard::classify(wire) == crate::guard::Kind::Tls13);
            assert!(!wire.starts_with(&answer));
        }
    }
    Ok(())
}

#[tokio::test]
async fn direct_redial_resolves_the_server_again() -> Result<()> {
    let mut answer = server_hello(0xc02f, false);
    answer.extend(b"certificate and the rest");
    let outcome = flow(answer, Redial::Direct, None).await?;
    assert_eq!(outcome.wire.len(), 2);
    Ok(())
}

#[tokio::test]
async fn literal_server_skips_the_resolver() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (outbound, _) = sample(listener.local_addr()?.port(), "127.0.0.1:443", None)?;
    let outbound = outbound.with_resolver(Some(Arc::new(|_, _| panic!("unexpected DNS lookup"))));
    let _stream = outbound.dial().await?;
    Ok(())
}

#[tokio::test]
async fn damaged_upgrade_falls_back_to_a_new_reality_connection() -> Result<()> {
    let mut answer = server_hello(0xc02f, false);
    answer.extend(b"certificate and the rest");
    // The redial always uses Chrome 155, even when client-fingerprint is omitted.
    for fingerprint in [None, Some("chrome")] {
        let outcome = flow(answer.clone(), Redial::ViaDialer, fingerprint).await?;
        // The application still gets the origin's answer, over a second
        // connection that starts with the REALITY target's ServerHello.
        assert!(outcome.answer == answer);
        assert_eq!((outcome.wire.len(), outcome.opened), (2, 2));
        assert_eq!((outcome.origin, outcome.target), (2, 1));
        assert_eq!(outcome.client_wire.len(), 2);
        let exts = client_hello_extensions(&outcome.client_wire[1]);
        assert!(
            exts.iter()
                .any(|(kind, body)| *kind == 0xca34 && body.len() == 186)
        );
        assert!(exts.iter().any(|(kind, _)| *kind == 0xfe0d));
        let sigs = &exts.iter().find(|(kind, _)| *kind == 13).unwrap().1;
        assert!(contains(&sigs[2..], &[0x09, 0x04, 0x09, 0x05, 0x09, 0x06]));
        assert!(!contains(&outcome.wire[1], b"certificate and the rest"));
    }
    Ok(())
}

#[test]
fn both_ends_derive_the_same_upgrade_keys() -> Result<()> {
    use crate::splice::Identity;
    use x25519_dalek::{PublicKey, StaticSecret};
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let identity = Identity::new(
        "cover.example".into(),
        uuid::Uuid::from_bytes(rand::random()).to_string(),
        uuid::Uuid::from_bytes(rand::random()).to_string(),
    )?;
    let tags = std::collections::HashMap::from([(identity.user, 0)]);
    let sealed = identity.mask(
        &client_hello()?,
        "origin.example",
        443,
        &PublicKey::from(&private),
    )?;
    let opened = identity.open(&sealed.record, &private, &tags)?;
    let keys = opened.upgrade.expect("the client announces the upgrade");
    assert_eq!(keys.tag, sealed.upgrade.tag);
    assert_eq!(keys.vision, sealed.upgrade.vision);
    assert_eq!(
        opened.ephemeral,
        PublicKey::from(&StaticSecret::from(sealed.ephemeral)).to_bytes()
    );
    // Another connection gets other keys.
    let again = identity.mask(
        &client_hello()?,
        "origin.example",
        443,
        &PublicKey::from(&private),
    )?;
    assert_ne!(again.upgrade.tag, sealed.upgrade.tag);
    Ok(())
}

#[test]
fn unsupported_fingerprints_are_refused_at_load() {
    assert!(sample(1, "127.0.0.1:1", None).is_ok());
    assert!(sample(1, "127.0.0.1:1", Some("chrome")).is_ok());
    for name in [
        "firefox",
        "safari",
        "ios",
        "edge",
        "random",
        "randomized",
        "Chrome",
        "",
    ] {
        assert!(sample(1, "127.0.0.1:1", Some(name)).is_err(), "{name}");
    }
}

async fn direct_reality_roundtrip(opts: SampleOptions) -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let route = Arc::new(Route {
        origin: origin.local_addr()?,
        opened: AtomicUsize::new(0),
    });
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut data = [0; 4096];
                loop {
                    let n = socket.read(&mut data).await?;
                    if n == 0 {
                        return Ok::<_, anyhow::Error>(());
                    }
                    socket.write_all(&data[..n]).await?;
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    });

    let target = TcpListener::bind("127.0.0.1:0").await?;
    let target_address = target.local_addr()?.to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = target.accept().await {
            let mut data = [0; 4096];
            let _ = socket.read(&mut data).await;
            let mut flight = server_hello(0x1301, true);
            flight.extend([20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 40]);
            flight.extend([5; 40]);
            let _ = socket.write_all(&flight).await;
        }
    });

    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let inbound_port = inbound.local_addr()?.port();
    let (outbound, server) = sample_with(inbound_port, &target_address, opts)?;
    tokio::spawn(server.serve(inbound, "in".into(), route));

    let mut app = outbound
        .connect(Flow {
            user: None,
            inbound: "test".into(),
            source: "127.0.0.1:9".parse()?,
            host: "origin.example".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    app.write_all(b"ping").await?;
    let mut got = [0; 4];
    timeout(Duration::from_secs(5), app.read_exact(&mut got)).await??;
    ensure!(&got == b"ping", "unexpected echo");
    Ok(())
}

async fn reject_unlisted_splice_roundtrip(opts: SampleOptions) -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let route = Arc::new(Route {
        origin: origin.local_addr()?,
        opened: AtomicUsize::new(0),
    });
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            let mut data = [0; 4096];
            let _ = socket.read(&mut data).await;
            let _ = socket.write_all(&server_hello(0x1301, true)).await;
        }
    });

    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let inbound_port = inbound.local_addr()?.port();
    let (outbound, server) = sample_with(inbound_port, "127.0.0.1:1", opts)?;
    tokio::spawn(server.serve(inbound, "in".into(), route));

    let mut app = outbound
        .connect(Flow {
            user: None,
            inbound: "test".into(),
            source: "127.0.0.1:9".parse()?,
            host: "origin.example".into(),
            port: 443,
            ingress: Default::default(),
        })
        .await?;
    app.write_all(&client_hello()?).await?;
    let mut buf = [0; 16];
    let n = timeout(Duration::from_secs(5), app.read(&mut buf)).await??;
    ensure!(n == 0, "expected rejected connection, read {n} bytes");
    Ok(())
}

#[tokio::test]
async fn multi_domain_server_names_work_for_splice_upgrade_and_reality_fallback() -> Result<()> {
    let tls13_answer = {
        let mut answer = server_hello(0x1301, true);
        answer.extend([20, 3, 3, 0, 1, 1]);
        answer
    };
    let tls12_answer = {
        let mut answer = server_hello(0xc02f, false);
        answer.extend(b"certificate and the rest");
        answer
    };

    for (client_name, expected_wire_sni) in [
        ("cover.example", "cover.example"),
        ("alt.example", "alt.example"),
        ("ALT.EXAMPLE.", "alt.example"),
    ] {
        let opts = || SampleOptions {
            outbound_server_name: client_name.into(),
            inbound_server_name: None,
            inbound_server_names: Some(vec!["Cover.Example.".into(), "alt.example".into()]),
            ..Default::default()
        };

        let splice = flow_with(tls13_answer.clone(), Redial::None, opts()).await?;
        assert!(splice.answer == tls13_answer);
        assert_eq!((splice.wire.len(), splice.opened), (1, 1));
        assert!(
            client_hello_extensions(&splice.client_wire[0])
                .iter()
                .any(|(kind, body)| {
                    *kind == crate::hello::SNI && *body == crate::hello::sni(expected_wire_sni)
                })
        );

        let upgrade = flow_with(tls12_answer.clone(), Redial::None, opts()).await?;
        assert!(upgrade.answer == tls12_answer);
        assert_eq!((upgrade.wire.len(), upgrade.opened), (1, 1));

        let fallback = flow_with(tls12_answer.clone(), Redial::ViaDialer, opts()).await?;
        assert!(fallback.answer == tls12_answer);
        assert_eq!((fallback.wire.len(), fallback.opened), (2, 2));
        assert!(
            client_hello_extensions(&fallback.client_wire[1])
                .iter()
                .any(|(kind, body)| {
                    *kind == crate::hello::SNI && *body == crate::hello::sni(expected_wire_sni)
                })
        );
    }

    let rejected_opts = || SampleOptions {
        outbound_server_name: "other.example".into(),
        inbound_server_name: None,
        inbound_server_names: Some(vec!["cover.example".into(), "alt.example".into()]),
        ..Default::default()
    };
    assert!(direct_reality_roundtrip(rejected_opts()).await.is_err());
    reject_unlisted_splice_roundtrip(rejected_opts()).await?;
    Ok(())
}

#[test]
fn plain_reality_reports_the_matched_server_name() -> Result<()> {
    let (outbound, server) = sample_with(
        1,
        "127.0.0.1:1",
        SampleOptions {
            inbound_server_name: None,
            inbound_server_names: Some(vec!["Cover.Example.".into(), "alt.example".into()]),
            ..Default::default()
        },
    )?;
    for (sent, matched) in [
        ("cover.example", Some("cover.example")),
        ("alt.example", Some("alt.example")),
        ("ALT.Example", Some("alt.example")),
        ("other.example", None),
    ] {
        let mut config = outbound.reality().clone();
        config.server_name = sent.into();
        let mut hello = Vec::new();
        RealityClientConnection::new(config)?.write_tls(&mut hello)?;
        let got = server.validate_reality(&hello).ok().map(|(_, name)| name);
        assert_eq!(got.as_deref(), matched, "{sent}");
    }
    Ok(())
}

#[tokio::test]
async fn mldsa65_seed_and_verify_work_across_reality_and_in_place_upgrade() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    let seed = [0x33u8; calibox_reality::MLDSA65_SEED_LEN];
    let verify_key = calibox_reality::mldsa65_public_key(&seed)?;
    let wrong_verify = calibox_reality::mldsa65_public_key(&[0x34u8; 32])?;
    let seed_b64 = URL_SAFE_NO_PAD.encode(seed);
    let verify_b64 = URL_SAFE_NO_PAD.encode(verify_key);
    let wrong_verify_b64 = URL_SAFE_NO_PAD.encode(wrong_verify);

    let mut tls12_answer = server_hello(0xc02f, false);
    tls12_answer.extend(b"certificate and the rest");

    let upgrade = flow_with(
        tls12_answer.clone(),
        Redial::None,
        SampleOptions {
            mldsa65_seed: Some(seed_b64.clone()),
            mldsa65_verify: Some(verify_b64.clone()),
            ..Default::default()
        },
    )
    .await?;
    assert!(upgrade.answer == tls12_answer);
    assert_eq!((upgrade.wire.len(), upgrade.opened), (1, 1));

    let fallback = flow_with(
        tls12_answer.clone(),
        Redial::ViaDialer,
        SampleOptions {
            mldsa65_seed: Some(seed_b64.clone()),
            mldsa65_verify: Some(verify_b64.clone()),
            ..Default::default()
        },
    )
    .await?;
    assert!(fallback.answer == tls12_answer);
    assert_eq!((fallback.wire.len(), fallback.opened), (2, 2));

    direct_reality_roundtrip(SampleOptions {
        mldsa65_seed: Some(seed_b64.clone()),
        mldsa65_verify: None,
        ..Default::default()
    })
    .await?;

    assert!(
        direct_reality_roundtrip(SampleOptions {
            mldsa65_seed: Some(seed_b64),
            mldsa65_verify: Some(wrong_verify_b64),
            ..Default::default()
        })
        .await
        .is_err()
    );

    assert!(
        direct_reality_roundtrip(SampleOptions {
            mldsa65_seed: None,
            mldsa65_verify: Some(verify_b64),
            ..Default::default()
        })
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn client_version_bounds_enforce_reality_handshakes() -> Result<()> {
    direct_reality_roundtrip(SampleOptions {
        ver_limit: Some(VerLimit {
            enabled: true,
            min: Some("26.3.27".into()),
            max: Some("26.3.27".into()),
        }),
        ..Default::default()
    })
    .await?;

    // Explicit `client-ver` overrides the default version.
    direct_reality_roundtrip(SampleOptions {
        client_ver: Some("1.8.0".into()),
        ver_limit: Some(VerLimit {
            enabled: true,
            min: Some("1.8.0".into()),
            max: Some("1.8.0".into()),
        }),
        ..Default::default()
    })
    .await?;

    assert!(
        direct_reality_roundtrip(SampleOptions {
            ver_limit: Some(VerLimit {
                enabled: true,
                min: Some("26.3.28".into()),
                max: None,
            }),
            ..Default::default()
        })
        .await
        .is_err()
    );

    assert!(
        direct_reality_roundtrip(SampleOptions {
            ver_limit: Some(VerLimit {
                enabled: true,
                min: None,
                max: Some("26.3.26".into()),
            }),
            ..Default::default()
        })
        .await
        .is_err()
    );

    direct_reality_roundtrip(SampleOptions {
        ver_limit: Some(VerLimit {
            enabled: false,
            min: Some("99.9.9".into()),
            max: None,
        }),
        ..Default::default()
    })
    .await?;
    Ok(())
}

#[cfg(target_os = "linux")]
mod client_splice_tests {
    use super::*;
    use calibox_transport::TcpReply;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestMeter {
        up: AtomicUsize,
        down: AtomicUsize,
    }

    impl TestMeter {
        fn new() -> Self {
            Self {
                up: AtomicUsize::new(0),
                down: AtomicUsize::new(0),
            }
        }
    }

    impl calibox_transport::splice::Meter for TestMeter {
        fn upload(&self, bytes: usize) {
            self.up.fetch_add(bytes, Ordering::SeqCst);
        }
        fn download(&self, bytes: usize) {
            self.down.fetch_add(bytes, Ordering::SeqCst);
        }
    }

    struct RawOriginHandler {
        addr: std::net::SocketAddr,
    }

    #[async_trait::async_trait]
    impl Handler for RawOriginHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            Ok(Box::new(TcpStream::connect(self.addr).await?))
        }
    }

    #[tokio::test]
    async fn client_direct_tcp_splice_transfers_bulk_data_and_meters_exact_bytes() -> Result<()> {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let (outbound, server) = sample(server_listener.local_addr()?.port(), "127.0.0.1:1", None)?;
        let server = Arc::new(server);
        let handler: Arc<dyn Handler> = Arc::new(RawOriginHandler { addr: origin_addr });

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let down_bulk = vec![0x5Au8; 128 * 1024];
        let mut up_first = vec![23, 3, 3, 0, 140];
        up_first.extend(vec![0x33u8; 140]);
        let up_bulk = vec![0xA5u8; 128 * 1024];
        let hello = client_hello()?;

        let expected_origin_rx_len = hello.len() + up_first.len() + up_bulk.len();
        let hello_len = hello.len();
        let server_flight_c = server_flight.clone();
        let down_bulk_c = down_bulk.clone();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await?;
            let mut hello_buf = vec![0u8; hello_len];
            s.read_exact(&mut hello_buf).await?;
            s.write_all(&server_flight_c).await?;
            s.write_all(&down_bulk_c).await?;
            s.shutdown().await?;
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await?;
            Ok::<_, anyhow::Error>(hello_buf.len() + rest.len())
        });

        let server_task = tokio::spawn(async move {
            let (s, peer) = server_listener.accept().await?;
            server.accept(s, peer, "in".into(), handler).await
        });

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let meter = Arc::new(TestMeter::new());
        let meter_c = meter.clone();
        let outbound_c = outbound.clone();
        let relay_task = tokio::spawn(async move {
            let (client_sock, peer) = local.accept().await?;
            let flow = Flow {
                user: None,
                inbound: "tproxy".into(),
                source: peer,
                host: "origin.example".into(),
                port: 443,
                ingress: Default::default(),
            };
            let rest = outbound_c
                .relay_direct_tcp(client_sock, flow, &[], TcpReply::default(), Some(&*meter_c))
                .await?;
            assert!(rest.is_none());
            Ok::<_, anyhow::Error>(())
        });

        let mut app = TcpStream::connect(local_addr).await?;
        app.write_all(&hello).await?;
        let mut got_sh = vec![0u8; server_flight.len()];
        app.read_exact(&mut got_sh).await?;
        assert_eq!(got_sh, server_flight);

        // Send >128 bytes app record so guard::Tracker settles Healthy and switches uplink to splice(2),
        // then push 128 KiB uplink while concurrently draining 128 KiB downlink.
        app.write_all(&up_first).await?;
        let (mut app_r, mut app_w) = app.into_split();
        let write_up = async {
            app_w.write_all(&up_bulk).await?;
            app_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let read_down = async {
            let mut buf = Vec::new();
            app_r.read_to_end(&mut buf).await?;
            Ok::<_, anyhow::Error>(buf)
        };
        let (_, got_down) = tokio::try_join!(write_up, read_down)?;
        assert_eq!(got_down, down_bulk);

        timeout(Duration::from_secs(5), relay_task).await???;
        let origin_rx = timeout(Duration::from_secs(5), origin_task).await???;
        assert_eq!(origin_rx, expected_origin_rx_len);
        assert_eq!(meter.up.load(Ordering::SeqCst), expected_origin_rx_len);
        assert_eq!(
            meter.down.load(Ordering::SeqCst),
            server_flight.len() + down_bulk.len()
        );
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn client_direct_tcp_splice_with_pre_sniffed_prefix_and_reply() -> Result<()> {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let (outbound, server) = sample(server_listener.local_addr()?.port(), "127.0.0.1:1", None)?;
        let server = Arc::new(server);
        let handler: Arc<dyn Handler> = Arc::new(RawOriginHandler { addr: origin_addr });

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let hello = client_hello()?;
        let mut up_payload = vec![23, 3, 3, 0, 200];
        up_payload.extend(vec![0x42u8; 200]);

        let server_flight_c = server_flight.clone();
        let hello_c = hello.clone();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await?;
            let mut got_hello = vec![0u8; hello_c.len()];
            s.read_exact(&mut got_hello).await?;
            assert_eq!(got_hello, hello_c);
            s.write_all(&server_flight_c).await?;
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await?;
            s.shutdown().await?;
            Ok::<_, anyhow::Error>(rest)
        });

        let server_task = tokio::spawn(async move {
            let (s, peer) = server_listener.accept().await?;
            server.accept(s, peer, "in".into(), handler).await
        });

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let meter = Arc::new(TestMeter::new());
        let meter_c = meter.clone();
        let hello_prefix = hello.clone();
        let relay_task = tokio::spawn(async move {
            let (client_sock, peer) = local.accept().await?;
            let flow = Flow {
                user: None,
                inbound: "socks5".into(),
                source: peer,
                host: "origin.example".into(),
                port: 443,
                ingress: Default::default(),
            };
            const OK: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            outbound
                .relay_direct_tcp(
                    client_sock,
                    flow,
                    &hello_prefix,
                    TcpReply { ok: &OK, err: &[] },
                    Some(&*meter_c),
                )
                .await?;
            Ok::<_, anyhow::Error>(())
        });

        let mut app = TcpStream::connect(local_addr).await?;
        let mut socks_ok = [0u8; 10];
        app.read_exact(&mut socks_ok).await?;
        assert_eq!(socks_ok, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut got_sh = vec![0u8; server_flight.len()];
        app.read_exact(&mut got_sh).await?;
        assert_eq!(got_sh, server_flight);
        app.write_all(&up_payload).await?;
        app.shutdown().await?;

        timeout(Duration::from_secs(5), relay_task).await???;
        let got_up = timeout(Duration::from_secs(5), origin_task).await???;
        assert_eq!(got_up, up_payload);
        assert_eq!(
            meter.up.load(Ordering::SeqCst),
            hello.len() + up_payload.len()
        );
        assert_eq!(meter.down.load(Ordering::SeqCst), server_flight.len());
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn client_direct_tcp_splice_preserves_tracker_failure_circuit_breaker() -> Result<()> {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let (outbound, server) = sample(server_listener.local_addr()?.port(), "127.0.0.1:1", None)?;
        let server = Arc::new(server);
        let handler: Arc<dyn Handler> = Arc::new(RawOriginHandler { addr: origin_addr });

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let hello = client_hello()?;

        let server_flight_c = server_flight.clone();
        let hello_len = hello.len();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await?;
            let mut buf = vec![0u8; hello_len];
            s.read_exact(&mut buf).await?;
            s.write_all(&server_flight_c).await?;
            let mut alert = Vec::new();
            s.read_to_end(&mut alert).await?;
            s.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        let server_task = tokio::spawn(async move {
            let (s, peer) = server_listener.accept().await?;
            server.accept(s, peer, "in".into(), handler).await
        });

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let outbound_c = outbound.clone();
        let relay_task = tokio::spawn(async move {
            let (client_sock, peer) = local.accept().await?;
            let flow = Flow {
                user: None,
                inbound: "tproxy".into(),
                source: peer,
                host: "bad-mac.example".into(),
                port: 443,
                ingress: Default::default(),
            };
            outbound_c
                .relay_direct_tcp(client_sock, flow, &[], TcpReply::default(), None)
                .await?;
            Ok::<_, anyhow::Error>(())
        });

        let mut app = TcpStream::connect(local_addr).await?;
        app.write_all(&hello).await?;
        let mut got_sh = vec![0u8; server_flight.len()];
        app.read_exact(&mut got_sh).await?;
        // Send TLS fatal bad_record_mac alert (record=21, ver=3.3, len=2, level=2, desc=20).
        app.write_all(&[21, 3, 3, 0, 2, 2, 20]).await?;
        app.shutdown().await?;

        timeout(Duration::from_secs(5), relay_task).await???;
        timeout(Duration::from_secs(5), origin_task).await???;
        assert!(
            outbound
                .guards()
                .skip
                .lookup("bad-mac.example", 443, std::time::Instant::now())
                .is_some(),
            "guard::Tracker must mark backoff on fatal bad_record_mac"
        );
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn direct_tcp_splice_handles_prefetched_trailing_bytes() -> Result<()> {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_addr = target.local_addr()?.to_string();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_c = target_hits.clone();
        let target_task = tokio::spawn(async move {
            while let Ok((_s, _)) = target.accept().await {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let (outbound, server) = sample(server_listener.local_addr()?.port(), &target_addr, None)?;
        let server = Arc::new(server);
        let handler: Arc<dyn Handler> = Arc::new(RawOriginHandler { addr: origin_addr });

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let hello = client_hello()?;
        let mut trailing = vec![20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 140];
        trailing.extend(vec![0x51u8; 140]);
        let mut extra = vec![23, 3, 3, 0, 64];
        extra.extend(vec![0x7Au8; 64]);

        let expected_rx = [hello.as_slice(), trailing.as_slice(), extra.as_slice()].concat();
        let hello_len = hello.len();
        let server_flight_c = server_flight.clone();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await?;
            let mut got_hello = vec![0u8; hello_len];
            s.read_exact(&mut got_hello).await?;
            s.write_all(&server_flight_c).await?;
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await?;
            s.shutdown().await?;
            Ok::<_, anyhow::Error>([got_hello, rest].concat())
        });

        let server_task = tokio::spawn(async move {
            let (s, peer) = server_listener.accept().await?;
            server.accept(s, peer, "in".into(), handler).await
        });

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let meter = Arc::new(TestMeter::new());
        let meter_c = meter.clone();
        let prefetched = [hello.as_slice(), trailing.as_slice()].concat();
        let relay_task = tokio::spawn(async move {
            let (client_sock, peer) = local.accept().await?;
            let flow = Flow {
                user: None,
                inbound: "tproxy".into(),
                source: peer,
                host: "origin.example".into(),
                port: 443,
                ingress: Default::default(),
            };
            let rest = outbound
                .relay_direct_tcp(
                    client_sock,
                    flow,
                    &prefetched,
                    TcpReply::default(),
                    Some(&*meter_c),
                )
                .await?;
            assert!(rest.is_none());
            Ok::<_, anyhow::Error>(())
        });

        let mut app = TcpStream::connect(local_addr).await?;
        let mut got_sh = vec![0u8; server_flight.len()];
        app.read_exact(&mut got_sh).await?;
        assert_eq!(got_sh, server_flight);
        app.write_all(&extra).await?;
        app.shutdown().await?;

        timeout(Duration::from_secs(5), relay_task).await???;
        let got_origin = timeout(Duration::from_secs(5), origin_task).await???;
        assert_eq!(got_origin, expected_rx);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        assert_eq!(meter.up.load(Ordering::SeqCst), expected_rx.len());
        assert_eq!(meter.down.load(Ordering::SeqCst), server_flight.len());
        target_task.abort();
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn direct_tcp_in_place_upgrade_forwards_prefetched_trailing_bytes() -> Result<()> {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_addr = target.local_addr()?.to_string();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_c = target_hits.clone();
        let target_task = tokio::spawn(async move {
            while let Ok((_s, _)) = target.accept().await {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").await?;
        let (outbound, server) = sample(server_listener.local_addr()?.port(), &target_addr, None)?;
        let server = Arc::new(server);
        let handler: Arc<dyn Handler> = Arc::new(RawOriginHandler { addr: origin_addr });

        let mut tls12_answer = server_hello(0xc02f, false);
        tls12_answer.extend(b"tls12-origin-cert");
        let hello = client_hello()?;
        let trailing = b"prefetched-trailing-app-data".to_vec();
        let extra = b"-after-upgrade".to_vec();

        let expected_rx = [hello.as_slice(), trailing.as_slice(), extra.as_slice()].concat();
        let expected_rx_len = expected_rx.len();
        let hello_len = hello.len();
        let tls12_answer_c = tls12_answer.clone();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await?;
            let mut got_hello = vec![0u8; hello_len];
            s.read_exact(&mut got_hello).await?;
            s.write_all(&tls12_answer_c).await?;
            s.flush().await?;
            let mut rest = Vec::with_capacity(expected_rx_len - hello_len);
            while rest.len() < expected_rx_len - hello_len {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"origin-done").await?;
            s.shutdown().await?;
            Ok::<_, anyhow::Error>([got_hello, rest].concat())
        });

        let server_task = tokio::spawn(async move {
            let (s, peer) = server_listener.accept().await?;
            server.accept(s, peer, "in".into(), handler).await
        });

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = local.local_addr()?;
        let meter = Arc::new(TestMeter::new());
        let meter_c = meter.clone();
        let prefetched = [hello.as_slice(), trailing.as_slice()].concat();
        let relay_task = tokio::spawn(async move {
            let (client_sock, peer) = local.accept().await?;
            let flow = Flow {
                user: None,
                inbound: "tproxy".into(),
                source: peer,
                host: "origin.example".into(),
                port: 443,
                ingress: Default::default(),
            };
            let rest = outbound
                .relay_direct_tcp(
                    client_sock,
                    flow,
                    &prefetched,
                    TcpReply::default(),
                    Some(&*meter_c),
                )
                .await?;
            assert!(rest.is_none());
            Ok::<_, anyhow::Error>(())
        });

        let mut app = TcpStream::connect(local_addr).await?;
        let mut got_answer = vec![0u8; tls12_answer.len()];
        timeout(Duration::from_secs(5), app.read_exact(&mut got_answer)).await??;
        assert_eq!(got_answer, tls12_answer);
        app.write_all(&extra).await?;
        app.shutdown().await?;
        let mut tail = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut tail)).await??;
        assert_eq!(tail, b"origin-done");

        timeout(Duration::from_secs(5), relay_task).await???;
        let got_origin = timeout(Duration::from_secs(5), origin_task).await???;
        assert_eq!(got_origin, expected_rx);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        assert_eq!(meter.up.load(Ordering::SeqCst), expected_rx_len);
        assert_eq!(
            meter.down.load(Ordering::SeqCst),
            tls12_answer.len() + b"origin-done".len()
        );
        target_task.abort();
        server_task.abort();
        Ok(())
    }

    /// Simulates a middlebox injecting a TCP RST on the client<->proxy link
    /// during a burst upload after a spliced TLS 1.3 ServerHello, verifying
    /// that `Outbound::spliced` (the Android/generic path) marks the host in
    /// `skip` on the first RST and opens `breaker` on the second RST.
    #[tokio::test]
    async fn client_spliced_upstream_rst_marks_skip_and_trips_breaker() -> Result<()> {
        let rst_proxy = TcpListener::bind("127.0.0.1:0").await?;
        let rst_proxy_port = rst_proxy.local_addr()?.port();
        let (outbound, _server) = sample(rst_proxy_port, "127.0.0.1:1", None)?;

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let hello = client_hello()?;
        let mut burst = vec![20, 3, 3, 0, 1, 1];
        for _ in 0..4 {
            burst.extend([23, 3, 3, 0x40, 0x00]);
            burst.extend(vec![0x42u8; 16384]);
        }

        let server_flight_c = server_flight.clone();
        let proxy_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = rst_proxy.accept().await?;
                let mut ch = vec![0u8; 4096];
                let _ = s.read(&mut ch).await?;
                s.write_all(&server_flight_c).await?;
                s.flush().await?;
                // Wait for the client to start bursting upload bytes, then inject RST.
                let mut up = vec![0u8; 4096];
                let _ = s.read(&mut up).await?;
                s.set_zero_linger()?;
                drop(s);
            }
            Ok::<_, anyhow::Error>(())
        });

        for (idx, host) in ["rst-a.example", "rst-b.example"].into_iter().enumerate() {
            let flow = Flow {
                user: None,
                inbound: "socks".into(),
                source: "127.0.0.1:12345".parse().unwrap(),
                host: host.into(),
                port: 443,
                ingress: Default::default(),
            };
            let mut stream = outbound.connect(flow).await?;
            stream.write_all(&hello).await?;
            let mut got_sh = vec![0u8; server_flight.len()];
            timeout(Duration::from_secs(5), stream.read_exact(&mut got_sh)).await??;
            assert_eq!(got_sh, server_flight);
            let _ = stream.write_all(&burst).await;
            let mut eof = [0u8; 16];
            let _ = timeout(Duration::from_secs(5), stream.read(&mut eof)).await;
            drop(stream);

            // Wait briefly for the spawned relay task to observe the RST and update guards.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while outbound
                .guards()
                .skip
                .lookup(host, 443, std::time::Instant::now())
                .is_none()
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "host {host} was not marked in skip cache after upstream RST"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if idx == 1 {
                assert!(
                    outbound.guards().breaker.is_open(std::time::Instant::now()),
                    "breaker must open after two upstream RSTs within window"
                );
            }
        }

        timeout(Duration::from_secs(5), proxy_task).await???;
        Ok(())
    }

    #[tokio::test]
    async fn client_direct_tcp_splice_upstream_rst_marks_skip_and_trips_breaker() -> Result<()> {
        let rst_proxy = TcpListener::bind("127.0.0.1:0").await?;
        let rst_proxy_port = rst_proxy.local_addr()?.port();
        let (outbound, _server) = sample(rst_proxy_port, "127.0.0.1:1", None)?;

        let mut server_flight = server_hello(0x1301, true);
        server_flight.extend([20, 3, 3, 0, 1, 1]);
        let hello = client_hello()?;
        let mut burst = vec![20, 3, 3, 0, 1, 1];
        for _ in 0..4 {
            burst.extend([23, 3, 3, 0x40, 0x00]);
            burst.extend(vec![0x42u8; 16384]);
        }

        let server_flight_c = server_flight.clone();
        let proxy_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = rst_proxy.accept().await?;
                let mut ch = vec![0u8; 4096];
                let _ = s.read(&mut ch).await?;
                s.write_all(&server_flight_c).await?;
                s.flush().await?;
                let mut up = vec![0u8; 4096];
                let _ = s.read(&mut up).await?;
                s.set_zero_linger()?;
                drop(s);
            }
            Ok::<_, anyhow::Error>(())
        });

        for (idx, host) in ["tcp-rst-a.example", "tcp-rst-b.example"]
            .into_iter()
            .enumerate()
        {
            let local = TcpListener::bind("127.0.0.1:0").await?;
            let local_addr = local.local_addr()?;
            let outbound_c = outbound.clone();
            let host_owned = host.to_string();
            let relay_task = tokio::spawn(async move {
                let (client_sock, peer) = local.accept().await?;
                let flow = Flow {
                    user: None,
                    inbound: "tproxy".into(),
                    source: peer,
                    host: host_owned,
                    port: 443,
                    ingress: Default::default(),
                };
                let _ = outbound_c
                    .relay_direct_tcp(client_sock, flow, &[], TcpReply::default(), None)
                    .await;
                Ok::<_, anyhow::Error>(())
            });

            let mut app = TcpStream::connect(local_addr).await?;
            app.write_all(&hello).await?;
            let mut got_sh = vec![0u8; server_flight.len()];
            timeout(Duration::from_secs(5), app.read_exact(&mut got_sh)).await??;
            assert_eq!(got_sh, server_flight);
            let _ = app.write_all(&burst).await;
            let mut eof = [0u8; 16];
            let _ = timeout(Duration::from_secs(5), app.read(&mut eof)).await;
            drop(app);

            timeout(Duration::from_secs(5), relay_task).await???;
            assert!(
                outbound
                    .guards()
                    .skip
                    .lookup(host, 443, std::time::Instant::now())
                    .is_some(),
                "host {host} must be marked in skip cache after direct TCP upstream RST"
            );
            if idx == 1 {
                assert!(
                    outbound.guards().breaker.is_open(std::time::Instant::now()),
                    "breaker must open after two direct TCP upstream RSTs within window"
                );
            }
        }

        timeout(Duration::from_secs(5), proxy_task).await???;
        Ok(())
    }
}
