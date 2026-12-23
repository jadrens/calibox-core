use crate::{
    Outbound, Server,
    config::{Fallback, LimitFallback, sample_with_fallback},
};
use anyhow::Result;
use calibox_reality::{RealityClientConfig, RealityClientConnection};
use calibox_transport::{Flow, Handler, Stream};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

struct EchoHandler;

#[async_trait::async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let (a, mut b) = tokio::io::duplex(16384);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = b.read(&mut buf).await {
                if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(a))
    }
}

fn build_client_hello_with_sni(sni: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // SNI extension (0x0000)
    let sni_data = crate::hello::sni(sni);
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_data);
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&43u16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.extend_from_slice(&[2, 3, 4]);

    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x55; 32]); // random
    body.push(32);
    body.extend_from_slice(&[0xaa; 32]); // session_id
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[1, 0]); // compression methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(1); // ClientHello
    handshake.extend_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[22, 3, 1]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Minimal synthetic TLS 1.3 ServerHello + CCS + encrypted app data record so
/// `Server::finish_reality` can borrow record framing from a mock target.
fn mock_target_tls13_flight() -> Vec<u8> {
    let mut sh = vec![2, 0, 0, 46, 3, 3];
    sh.extend_from_slice(&[0x11; 32]);
    sh.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let mut out = Vec::new();
    out.extend_from_slice(&[22, 3, 3]);
    out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
    out.extend_from_slice(&sh);
    // ChangeCipherSpec
    out.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    // Encrypted handshake flight (type 23)
    let fake_enc = vec![0x77; 1200];
    out.extend_from_slice(&[23, 3, 3]);
    out.extend_from_slice(&(fake_enc.len() as u16).to_be_bytes());
    out.extend_from_slice(&fake_enc);
    out
}

fn make_server_and_outbound(
    port: u16,
    target: String,
    xver: u8,
    fallbacks: Vec<Fallback>,
) -> Result<(Outbound, Server, [u8; 32])> {
    sample_with_fallback(port, &target, xver, fallbacks, None)
}

#[tokio::test]
async fn unauthorized_tls_and_plaintext_fallback_with_xver_v1() -> Result<()> {
    // Mock nginx backend that requires PROXY protocol v1 and echoes back a marker + payload.
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = target_listener.accept().await?;
            tokio::spawn(async move {
                let mut line = Vec::new();
                while !line.ends_with(b"\r\n") && line.len() < 128 {
                    let b = sock.read_u8().await.unwrap();
                    line.push(b);
                }
                let header = String::from_utf8(line).unwrap();
                assert!(header.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "));
                let mut payload = vec![0u8; 4096];
                let n = sock.read(&mut payload).await.unwrap();
                let mut resp = format!("NGINX:{header}").into_bytes();
                resp.extend_from_slice(&payload[..n]);
                sock.write_all(&resp).await.unwrap();
                let _ = sock.shutdown().await;
            });
        }
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (_outbound, server, _pub) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        1,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    // 1. Unauthorized TLS ClientHello for co-hosted domain git.example.com
    let hello = build_client_hello_with_sni("git.example.com");
    let mut c1 = TcpStream::connect(server_addr).await?;
    c1.write_all(&hello).await?;
    c1.shutdown().await?;
    let mut resp1 = Vec::new();
    timeout(Duration::from_secs(3), c1.read_to_end(&mut resp1)).await??;
    assert!(resp1.starts_with(b"NGINX:PROXY TCP4 127.0.0.1 127.0.0.1 "));
    assert!(resp1.ends_with(&hello));

    // 2. Plaintext HTTP probe on port 443
    let http_probe = b"GET /health HTTP/1.1\r\nHost: box.example.com\r\n\r\n";
    let mut c2 = TcpStream::connect(server_addr).await?;
    c2.write_all(http_probe).await?;
    c2.shutdown().await?;
    let mut resp2 = Vec::new();
    timeout(Duration::from_secs(3), c2.read_to_end(&mut resp2)).await??;
    assert!(resp2.starts_with(b"NGINX:PROXY TCP4 127.0.0.1 127.0.0.1 "));
    assert!(resp2.ends_with(http_probe));

    target_task.await??;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wrong_short_id_falls_back_with_xver_v2_and_sni_fallback_override() -> Result<()> {
    // Primary target expecting PROXY protocol v2
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await?;
        let mut hdr = [0u8; 28];
        sock.read_exact(&mut hdr).await?;
        assert_eq!(&hdr[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(hdr[12], 0x21);
        assert_eq!(hdr[13], 0x11);
        let mut rest = vec![0u8; 4096];
        let n = sock.read(&mut rest).await?;
        assert!(n > 45 && rest[0] == 22);
        sock.write_all(b"PRIMARY_V2_OK").await?;
        let _ = sock.shutdown().await;
        Ok::<_, anyhow::Error>(())
    });

    // Dedicated SNI fallback target for special.example.com with xver 0
    let special_listener = TcpListener::bind("127.0.0.1:0").await?;
    let special_addr = special_listener.local_addr()?;
    let special_task = tokio::spawn(async move {
        let (mut sock, _) = special_listener.accept().await?;
        let mut rest = vec![0u8; 4096];
        let n = sock.read(&mut rest).await?;
        assert!(n > 45 && rest[0] == 22);
        sock.write_all(b"SPECIAL_SNI_OK").await?;
        let _ = sock.shutdown().await;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (_outbound, server, public) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        2,
        vec![Fallback {
            name: Some("special.example.com".into()),
            alpn: None,
            path: None,
            dest: special_addr.to_string(),
            xver: 0,
            rxcap: None,
            txcap: None,
        }],
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    // 1. REALITY ClientHello with cover SNI but WRONG short_id -> falls back to primary target with xver v2
    let mut bad_client = RealityClientConnection::new(RealityClientConfig {
        public_key: public,
        server_name: "cover.example".into(),
        short_id: [0xde, 0xad, 0, 0, 0, 0, 0, 0],
        cipher_suites: vec![],
        mldsa65_verify: None,
        client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
    })?;
    let mut bad_hello = Vec::new();
    bad_client.write_tls(&mut bad_hello)?;
    let mut c1 = TcpStream::connect(server_addr).await?;
    c1.write_all(&bad_hello).await?;
    c1.shutdown().await?;
    let mut resp1 = Vec::new();
    timeout(Duration::from_secs(3), c1.read_to_end(&mut resp1)).await??;
    assert_eq!(resp1, b"PRIMARY_V2_OK");

    // 2. SNI matching dedicated fallback rule -> routed to special_addr
    let special_hello = build_client_hello_with_sni("special.example.com");
    let mut c2 = TcpStream::connect(server_addr).await?;
    c2.write_all(&special_hello).await?;
    c2.shutdown().await?;
    let mut resp2 = Vec::new();
    timeout(Duration::from_secs(3), c2.read_to_end(&mut resp2)).await??;
    assert_eq!(resp2, b"SPECIAL_SNI_OK");

    target_task.await??;
    special_task.await??;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn authorized_reality_borrows_target_with_xver_v1() -> Result<()> {
    // Mock nginx target that strictly requires PROXY protocol v1 before TLS ClientHello,
    // then replies with a TLS 1.3 ServerHello + CCS + encrypted flight.
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await?;
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") && line.len() < 128 {
            line.push(sock.read_u8().await?);
        }
        let header = String::from_utf8(line)?;
        assert!(header.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "));
        let mut rec_hdr = [0u8; 5];
        sock.read_exact(&mut rec_hdr).await?;
        assert_eq!(rec_hdr[0], 22);
        let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await?;
        sock.write_all(&mock_target_tls13_flight()).await?;
        sock.flush().await?;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        1,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    // Plaintext port 80 forces the outbound straight onto REALITY/Vision (no dirtls splice),
    // exercising Server::finish_reality borrowing from xver=1 target.
    let mut stream = outbound
        .connect(Flow {
            user: None,
            source: "127.0.0.1:12345".parse()?,
            inbound: "test".into(),
            host: "example.com".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    let msg = b"hello through reality with xver=1";
    stream.write_all(msg).await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(&got, msg);

    target_task.await??;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn fallback_download_rate_limit_throttles_after_bytes() -> Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let payload_len = 24 * 1024;
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await?;
        let mut req = [0u8; 16];
        let _ = sock.read(&mut req).await?;
        let data = vec![0x42u8; payload_len];
        sock.write_all(&data).await?;
        let _ = sock.shutdown().await;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (_outbound, server, _pub) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        0,
        vec![Fallback {
            name: None,
            alpn: None,
            path: None,
            dest: target_addr.to_string(),
            xver: 0,
            rxcap: None,
            txcap: Some(LimitFallback {
                after: 4096,
                rate: 40_000,
                burst_rate: 4096,
            }),
        }],
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    let started = Instant::now();
    let mut c = TcpStream::connect(server_addr).await?;
    c.write_all(b"GET / HTTP/1.1\r\n").await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(5), c.read_to_end(&mut got)).await??;
    let elapsed = started.elapsed();
    assert_eq!(got.len(), payload_len);
    // Remaining after 4 KiB free + 4 KiB initial burst = 16 KiB at 40 KB/s => ~400ms.
    assert!(
        elapsed >= Duration::from_millis(250),
        "expected throttled fallback download, got {elapsed:?}"
    );

    target_task.await??;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn reality_caches_target_template_across_connections() -> Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_counter = target_accepts.clone();
    let target_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            accepts_counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut rec_hdr = [0u8; 5];
                if sock.read_exact(&mut rec_hdr).await.is_ok() {
                    let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
                    let mut body = vec![0u8; len];
                    let _ = sock.read_exact(&mut body).await;
                    let _ = sock.write_all(&mock_target_tls13_flight()).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        0,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    for i in 0..3 {
        let mut stream = outbound
            .connect(Flow {
                user: None,
                source: "127.0.0.1:12345".parse()?,
                inbound: "test".into(),
                host: "example.com".into(),
                port: 80,
                ingress: Default::default(),
            })
            .await?;
        let msg = format!("cached-reality-{i}");
        stream.write_all(msg.as_bytes()).await?;
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
        assert_eq!(got, msg.as_bytes());
    }

    assert_eq!(target_accepts.load(Ordering::SeqCst), 1);
    server_task.abort();
    target_task.abort();
    Ok(())
}

#[tokio::test]
async fn reality_succeeds_when_target_returns_hrr_or_is_unreachable() -> Result<()> {
    // Sub-case A: target replies with a TLS 1.3 HelloRetryRequest.
    let hrr_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hrr_addr = hrr_listener.local_addr()?;
    let hrr_task = tokio::spawn(async move {
        let (mut sock, _) = hrr_listener.accept().await?;
        let mut rec_hdr = [0u8; 5];
        sock.read_exact(&mut rec_hdr).await?;
        let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await?;
        let mut hrr = vec![2, 0, 0, 46, 3, 3];
        hrr.extend_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        hrr.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(hrr.len() as u16).to_be_bytes());
        record.extend_from_slice(&hrr);
        sock.write_all(&record).await?;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        hrr_addr.to_string(),
        0,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    let mut stream = outbound
        .connect(Flow {
            user: None,
            source: "127.0.0.1:12345".parse()?,
            inbound: "test".into(),
            host: "example.com".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    let msg = b"hrr-resilient-reality";
    stream.write_all(msg).await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(&got, msg);
    hrr_task.await??;
    server_task.abort();

    // Sub-case B: unreachable target address.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        closed_addr.to_string(),
        0,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    let mut stream = outbound
        .connect(Flow {
            user: None,
            source: "127.0.0.1:12346".parse()?,
            inbound: "test".into(),
            host: "example.com".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    let msg = b"unreachable-target-resilient-reality";
    stream.write_all(msg).await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(&got, msg);
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn reality_target_probe_collects_multiple_separate_encrypted_records() -> Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let mut expected_flight = Vec::new();
    let mut sh = vec![2, 0, 0, 46, 3, 3];
    sh.extend_from_slice(&[0x11; 32]);
    sh.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    expected_flight.extend_from_slice(&[22, 3, 3]);
    expected_flight.extend_from_slice(&(sh.len() as u16).to_be_bytes());
    expected_flight.extend_from_slice(&sh);
    expected_flight.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    let separate_payload_lens = [59usize, 895, 123, 59];
    for (idx, payload_len) in separate_payload_lens.iter().enumerate() {
        expected_flight.extend_from_slice(&[23, 3, 3]);
        expected_flight.extend_from_slice(&(*payload_len as u16).to_be_bytes());
        expected_flight.extend(vec![(idx + 1) as u8; *payload_len]);
    }
    let flight_bytes = expected_flight.clone();

    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await?;
        let mut rec_hdr = [0u8; 5];
        sock.read_exact(&mut rec_hdr).await?;
        let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await?;
        sock.write_all(&flight_bytes).await?;
        sock.flush().await?;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (_outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        target_addr.to_string(),
        0,
        Vec::new(),
    )?;

    let local_addr: std::net::SocketAddr = "127.0.0.1:443".parse()?;
    let source_addr: std::net::SocketAddr = "127.0.0.1:50000".parse()?;
    let probed = server
        .probe_target_template_for_test("cover.example", source_addr, local_addr)
        .await?;
    target_task.await??;
    assert_eq!(probed.len(), 6);
    assert_eq!(
        probed.iter().skip(2).map(|r| r.len()).collect::<Vec<_>>(),
        separate_payload_lens
            .iter()
            .map(|len| 5 + len)
            .collect::<Vec<_>>()
    );
    drop(server_listener);

    // Verify a REALITY handshake completes cleanly using a target serving this multi-record flight.
    let target_listener2 = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr2 = target_listener2.local_addr()?;
    let flight_bytes2 = expected_flight;
    let target_task2 = tokio::spawn(async move {
        let (mut sock, _) = target_listener2.accept().await?;
        let mut rec_hdr = [0u8; 5];
        sock.read_exact(&mut rec_hdr).await?;
        let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await?;
        sock.write_all(&flight_bytes2).await?;
        sock.flush().await?;
        Ok::<_, anyhow::Error>(())
    });
    let server_listener2 = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr2 = server_listener2.local_addr()?;
    let (outbound2, server2, _public2) = make_server_and_outbound(
        server_addr2.port(),
        target_addr2.to_string(),
        0,
        Vec::new(),
    )?;
    let server_task2 =
        tokio::spawn(server2.serve(server_listener2, "vless-in".into(), Arc::new(EchoHandler)));

    let mut stream = outbound2
        .connect(Flow {
            user: None,
            source: "127.0.0.1:12347".parse()?,
            inbound: "test".into(),
            host: "example.com".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    let msg = b"multi-record-separate-template";
    stream.write_all(msg).await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(&got, msg);
    target_task2.await??;
    server_task2.abort();
    Ok(())
}

#[tokio::test]
async fn fragmented_reality_client_hello_authenticates() -> Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await?;
        let mut rec_hdr = [0u8; 5];
        sock.read_exact(&mut rec_hdr).await?;
        let len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await?;
        sock.write_all(&mock_target_tls13_flight()).await?;
        sock.flush().await?;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;

    // TCP relay that fragments the outbound's first ClientHello TLS record into two records.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_addr = relay_listener.local_addr()?;
    let relay_task = tokio::spawn(async move {
        let (mut client_sock, _) = relay_listener.accept().await?;
        let mut server_sock = TcpStream::connect(server_addr).await?;
        let mut hdr = [0u8; 5];
        client_sock.read_exact(&mut hdr).await?;
        assert_eq!(hdr[0], 22);
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut hs = vec![0u8; len];
        client_sock.read_exact(&mut hs).await?;

        let mid = hs.len() / 2;
        let mut rec1 = vec![22, hdr[1], hdr[2]];
        rec1.extend_from_slice(&(mid as u16).to_be_bytes());
        rec1.extend_from_slice(&hs[..mid]);
        let mut rec2 = vec![22, 3, 3];
        rec2.extend_from_slice(&((hs.len() - mid) as u16).to_be_bytes());
        rec2.extend_from_slice(&hs[mid..]);

        server_sock.write_all(&rec1).await?;
        server_sock.flush().await?;
        server_sock.write_all(&rec2).await?;
        server_sock.flush().await?;

        tokio::io::copy_bidirectional(&mut client_sock, &mut server_sock).await?;
        Ok::<_, anyhow::Error>(())
    });

    let (outbound, server, _public) = make_server_and_outbound(
        relay_addr.port(),
        target_addr.to_string(),
        0,
        Vec::new(),
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    let mut stream = outbound
        .connect(Flow {
            user: None,
            source: "127.0.0.1:12350".parse()?,
            inbound: "test".into(),
            host: "example.com".into(),
            port: 80,
            ingress: Default::default(),
        })
        .await?;
    let msg = b"fragmented-reality-client-hello-ok";
    stream.write_all(msg).await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(&got, msg);
    drop(stream);

    target_task.await??;
    let _ = relay_task.await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn fragmented_unauthorized_client_hello_preserves_raw_and_matches_sni_fallback() -> Result<()>
{
    let primary_listener = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary_listener.local_addr()?;
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let primary_counter = primary_hits.clone();
    let primary_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = primary_listener.accept().await {
            primary_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let single = build_client_hello_with_sni("special.example.com");
    let hs = &single[5..];
    // Split right after the ClientHello random/session/suites so SNI lives in record #2.
    let split = 76;
    assert!(hs.len() > split + 10);
    let mut fragmented = Vec::new();
    fragmented.extend_from_slice(&[22, 3, 1]);
    fragmented.extend_from_slice(&(split as u16).to_be_bytes());
    fragmented.extend_from_slice(&hs[..split]);
    fragmented.extend_from_slice(&[22, 3, 3]);
    fragmented.extend_from_slice(&((hs.len() - split) as u16).to_be_bytes());
    fragmented.extend_from_slice(&hs[split..]);
    let expected_wire = fragmented.clone();

    let special_listener = TcpListener::bind("127.0.0.1:0").await?;
    let special_addr = special_listener.local_addr()?;
    let special_task = tokio::spawn(async move {
        let (mut sock, _) = special_listener.accept().await?;
        let mut received = vec![0u8; expected_wire.len()];
        sock.read_exact(&mut received).await?;
        assert_eq!(received, expected_wire);
        sock.write_all(b"SPECIAL_FRAG_OK").await?;
        let _ = sock.shutdown().await;
        Ok::<_, anyhow::Error>(())
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = server_listener.local_addr()?;
    let (_outbound, server, _public) = make_server_and_outbound(
        server_addr.port(),
        primary_addr.to_string(),
        0,
        vec![Fallback {
            name: Some("special.example.com".into()),
            alpn: None,
            path: None,
            dest: special_addr.to_string(),
            xver: 0,
            rxcap: None,
            txcap: None,
        }],
    )?;
    let server_task =
        tokio::spawn(server.serve(server_listener, "vless-in".into(), Arc::new(EchoHandler)));

    let mut client = TcpStream::connect(server_addr).await?;
    client.write_all(&fragmented[..split]).await?;
    client.flush().await?;
    client.write_all(&fragmented[split..]).await?;
    client.shutdown().await?;

    let mut resp = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut resp)).await??;
    assert_eq!(resp, b"SPECIAL_FRAG_OK");
    assert_eq!(primary_hits.load(Ordering::SeqCst), 0);

    special_task.await??;
    primary_task.abort();
    server_task.abort();
    Ok(())
}
