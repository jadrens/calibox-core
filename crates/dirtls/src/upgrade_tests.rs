//! Outbound and inbound over loopback, with origins that do and do not
//! complete a TLS 1.3 splice.
use crate::{config::sample, direct_tests::server_hello};
use anyhow::Result;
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
    async fn connect(&self, _: Flow) -> Result<Stream> {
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

async fn flow(answer: Vec<u8>, corrupt: bool, fingerprint: Option<&str>) -> Result<Outcome> {
    flows(answer, corrupt, fingerprint, 1).await
}

/// Runs `count` flows in turn through one outbound against an origin that answers the ClientHello with
/// `answer` and then echoes. `corrupt` damages the end of the first flight
/// the proxy server sends on the first connection.
async fn flows(
    answer: Vec<u8>,
    corrupt: bool,
    fingerprint: Option<&str>,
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
    let (mut outbound, server) = sample(front.local_addr()?.port(), &target_address, fingerprint)?;
    // A failed upgrade must redial through the same handler, including after
    // the first connect future returns and the relay is running on its own.
    let dialer = Arc::new(Route {
        origin: front.local_addr()?,
        opened: AtomicUsize::new(0),
    });
    if corrupt {
        outbound.server = "edge.invalid".into();
        outbound = outbound.with_dialer(Some(calibox_transport::Dialer::new(dialer.clone())));
    }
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
    if corrupt {
        assert_eq!(dialer.opened.load(Ordering::SeqCst), 2);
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
    let outcome = flow(answer.clone(), false, None).await?;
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
    let outcome = flow(answer.clone(), false, None).await?;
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
    let outcome = flow(answer.clone(), false, None).await?;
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
        let outcome = flows(answer.clone(), false, None, 3).await?;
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
async fn damaged_upgrade_falls_back_to_a_new_reality_connection() -> Result<()> {
    let mut answer = server_hello(0xc02f, false);
    answer.extend(b"certificate and the rest");
    // The redial always uses Chrome 155, even when client-fingerprint is omitted.
    for fingerprint in [None, Some("chrome")] {
        let outcome = flow(answer.clone(), true, fingerprint).await?;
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
