use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use base64::Engine as _;
use calibox_ss::{
    Inbound, Proxy, outbound_with, prepare_with_options, prepare_with_perf, validate,
};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

struct DirectLoopback;

#[async_trait]
impl Handler for DirectLoopback {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr: SocketAddr = format!("{}:{}", flow.target.host, flow.target.port).parse()?;
        Ok(Box::new(TcpStream::connect(addr).await?))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        let addr: SocketAddr = format!("{}:{}", flow.target.host, flow.target.port).parse()?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(addr).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(socket))))
    }
}

async fn spawn_half_close_echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                if sock.read_to_end(&mut req).await.is_ok() {
                    let mut resp = b"SS2022:".to_vec();
                    resp.extend_from_slice(&req);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    Ok((addr, handle))
}

async fn spawn_udp_echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 65_535];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let mut reply = b"UDP:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    Ok((addr, handle))
}

async fn pick_free_udp_addr() -> Result<SocketAddr> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = sock.local_addr()?;
    drop(sock);
    Ok(addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ss2022_over_adtp_forwarding_half_close_0rtt_concurrency_and_uot() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await?;
    let ss_key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    let psk_hex = "77".repeat(32);
    let listen_addr = pick_free_udp_addr().await?;

    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk_hex],
                "allow-zero-rtt": true
            }
        }
    }))?;
    validate("ss2022", &inbound)?;

    let serve_fut = prepare_with_perf(
        listen_addr,
        "ss2022-adtp-in".into(),
        "ss2022",
        inbound,
        Arc::new(DirectLoopback),
        Some(calibox_adtp::AdtpPerf::default()),
    )
    .await?;
    let serve_task = tokio::spawn(async move {
        let _ = serve_fut.await;
    });

    // Outbound omits udp-over-tcp: defaults to native fragmented ADTP datagrams
    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "send-earlydata": true
            }
        }
    }))?;
    let outbound = outbound_with(
        "ss2022",
        proxy,
        Default::default(),
        Some(calibox_adtp::AdtpPerf::default()),
    )?;

    // 1. Single-stream 0-RTT forwarding + half-close
    let payload = vec![0x3Cu8; 20 * 1024];
    let mut stream = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow::new(
            Target::new(echo_addr.ip().to_string(), echo_addr.port()),
            Origin::new("test", "127.0.0.1:20000".parse()?).user(0),
        )),
    )
    .await??;
    stream.write_all(&payload).await?;
    stream.shutdown().await?;

    let mut received = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut received)).await??;
    let mut expected = b"SS2022:".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(received, expected);

    // 2. Multi-stream concurrency over pooled ADTP connection
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let out = outbound.clone();
        handles.push(tokio::spawn(async move {
            let msg = format!("ss2022-adtp-stream-{idx}-{}", "y".repeat(4096));
            let mut s = timeout(
                Duration::from_secs(5),
                out.connect(Flow::new(
                    Target::new(echo_addr.ip().to_string(), echo_addr.port()),
                    Origin::new("test", "127.0.0.1:20001".parse().unwrap()).user(0),
                )),
            )
            .await??;
            s.write_all(msg.as_bytes()).await?;
            s.shutdown().await?;
            let mut buf = Vec::new();
            timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await??;
            let expected = format!("SS2022:{msg}");
            assert_eq!(buf, expected.as_bytes());
            Ok::<_, anyhow::Error>(())
        }));
    }
    for h in handles {
        h.await??;
    }

    // 3. Default native ADTP datagram UDP (small + 8 KiB fragmented)
    let mut assoc = timeout(
        Duration::from_secs(5),
        outbound.associate(Flow::new(
            Target::new(udp_echo_addr.ip().to_string(), udp_echo_addr.port()),
            Origin::new("test", "127.0.0.1:20002".parse()?).user(0),
        )),
    )
    .await??
    .expect("ADTP datagram UDP enabled");
    assoc.send(b"ping-dgram-adtp".to_vec()).await?;
    let reply = timeout(Duration::from_secs(5), assoc.recv()).await??;
    assert_eq!(reply, b"UDP:ping-dgram-adtp");

    let large = (0..8192u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    assoc.send(large.clone()).await?;
    let large_reply = timeout(Duration::from_secs(5), assoc.recv()).await??;
    let mut expected_large = b"UDP:".to_vec();
    expected_large.extend_from_slice(&large);
    assert_eq!(large_reply, expected_large);

    // 3b. Omitted udp-over-tcp + udp-over-tcp-version: 2 keeps native ADTP datagrams
    let ver_only_e2e_proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "udp-over-tcp-version": 2,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "send-earlydata": true
            }
        }
    }))?;
    let ver_only_outbound = outbound_with(
        "ss2022",
        ver_only_e2e_proxy,
        Default::default(),
        Some(calibox_adtp::AdtpPerf::default()),
    )?;
    let ver_only_reply = timeout(
        Duration::from_secs(5),
        ver_only_outbound.exchange(
            Flow::new(
                Target::new(udp_echo_addr.ip().to_string(), udp_echo_addr.port()),
                Origin::new("test", "127.0.0.1:20003".parse()?).user(0),
            ),
            b"ver-only-native-dgram".to_vec(),
        ),
    )
    .await??;
    assert_eq!(ver_only_reply, b"UDP:ver-only-native-dgram");

    // 4. Explicit udp-over-tcp: true (UoT v2) still works over ADTP streams
    let uot_proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "udp-over-tcp": true,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "send-earlydata": true
            }
        }
    }))?;
    let uot_outbound = outbound_with(
        "ss2022",
        uot_proxy,
        Default::default(),
        Some(calibox_adtp::AdtpPerf::default()),
    )?;
    let reply = timeout(
        Duration::from_secs(5),
        uot_outbound.exchange(
            Flow::new(
                Target::new(udp_echo_addr.ip().to_string(), udp_echo_addr.port()),
                Origin::new("test", "127.0.0.1:20003".parse()?).user(0),
            ),
            b"ping-uot-adtp".to_vec(),
        ),
    )
    .await??;
    assert_eq!(reply, b"UDP:ping-uot-adtp");

    serve_task.abort();
    echo_task.abort();
    udp_echo_task.abort();
    Ok(())
}

#[test]
fn ss_adtp_validation_rejects_legacy_plugin_and_explicit_uot_disable() {
    let ss_key = base64::engine::general_purpose::STANDARD.encode([0x22u8; 16]);
    let psk_hex = "55".repeat(32);

    // Inbound: top-level plugin field is strictly rejected by deny_unknown_fields
    assert!(
        serde_json::from_value::<Inbound>(serde_json::json!({
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "plugin": "obfs-local",
            "transport": {
                "type": "adtp-udp",
                "config": { "psks": [psk_hex] }
            }
        }))
        .is_err()
    );

    // Outbound: top-level plugin field is strictly rejected by deny_unknown_fields
    assert!(
        serde_json::from_value::<Proxy>(serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "plugin": "obfs-local",
            "transport": {
                "type": "adtp-udp",
                "config": { "psk": psk_hex }
            }
        }))
        .is_err()
    );

    // Outbound: transport: adtp-udp + allow-udp: true + udp-over-tcp: false (or omitted with
    // udp-over-tcp-version set) selects native ADTP datagrams
    let native_dgram_proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "udp-over-tcp": false,
        "transport": {
            "type": "adtp-udp",
            "config": { "psk": psk_hex }
        }
    }))
    .unwrap();
    assert!(outbound_with("ss2022", native_dgram_proxy, Default::default(), None).is_ok());

    let ver_only_proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "udp-over-tcp-version": 2,
        "transport": {
            "type": "adtp-udp",
            "config": { "psk": psk_hex }
        }
    }))
    .unwrap();
    assert!(outbound_with("ss2022", ver_only_proxy, Default::default(), None).is_ok());

    // Outbound: invalid udp-over-tcp-version is still rejected
    let bad_uot_ver: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "allow-udp": true,
        "udp-over-tcp-version": 3,
        "transport": {
            "type": "adtp-udp",
            "config": { "psk": psk_hex }
        }
    }))
    .unwrap();
    assert!(outbound_with("ss2022", bad_uot_ver, Default::default(), None).is_err());

    // ADTP mode-scoped validation via SS/SS2022 config:
    // 1. dial is FEC-only (rejected in retransmit mode)
    let bad_dial_retx: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "cipher": "chacha8-ietf-poly1305",
        "password": "secret",
        "transport": {
            "type": "adtp-udp",
            "config": {
                "mode": "retransmit",
                "dial": 30
            }
        }
    }))
    .unwrap();
    assert!(outbound_with("ss", bad_dial_retx, Default::default(), None).is_err());

    // 2. congestion is Retransmit-only (rejected in fec mode)
    let bad_cc_fec: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "cipher": "2022-blake3-chacha8-poly1305",
        "password": base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]),
        "transport": {
            "type": "adtp-udp",
            "config": {
                "mode": "fec",
                "congestion": { "algo": "bbr3" }
            }
        }
    }))
    .unwrap();
    assert!(outbound_with("ss2022", bad_cc_fec, Default::default(), None).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn software_fast_ciphers_tcp_udp_and_adtp_roundtrip() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await?;
    let key32 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
    let key16 = base64::engine::general_purpose::STANDARD.encode([0x24u8; 16]);

    let cases: &[(&str, &str, &str)] = &[
        ("ss", "none", ""),
        ("ss", "plain", "optional-pw"),
        ("ss", "chacha8-lite", "soft-fast-lite"),
        ("ss", "chacha8-ietf-poly1305", "soft-fast-pw-8"),
        ("ss", "chacha12-ietf-poly1305", "soft-fast-pw-12"),
        ("ss2022", "2022-blake3-none", &key16),
        ("ss2022", "2022-blake3-chacha8-lite", &key16),
        ("ss2022", "2022-blake3-chacha8-poly1305", &key32),
        ("ss2022", "2022-blake3-chacha12-poly1305", &key32),
    ];

    // 1. Plain TCP + UDP roundtrip for all unofficial software-fast ciphers
    for &(kind, cipher, password) in cases {
        let listen_sock = TcpListener::bind("127.0.0.1:0").await?;
        let listen_addr = listen_sock.local_addr()?;
        drop(listen_sock);

        let inbound: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": cipher,
            "password": password,
            "allow-udp": true
        }))?;
        validate(kind, &inbound)?;

        let serve_fut = prepare_with_perf(
            listen_addr,
            format!("{cipher}-in"),
            kind,
            inbound,
            Arc::new(DirectLoopback),
            None,
        )
        .await?;
        let serve_task = tokio::spawn(async move {
            let _ = serve_fut.await;
        });

        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": listen_addr.port(),
            "cipher": cipher,
            "password": password,
            "allow-udp": true
        }))?;
        let outbound = outbound_with(kind, proxy, Default::default(), None)?;

        // TCP multi-chunk (> 16 KiB + 64 KiB) + half-close
        let payload = vec![0x5Au8; 72 * 1024];
        let mut s = timeout(
            Duration::from_secs(5),
            outbound.connect(Flow::new(
                Target::new(echo_addr.ip().to_string(), echo_addr.port()),
                Origin::new("test", "127.0.0.1:21000".parse()?).user(0),
            )),
        )
        .await??;
        s.write_all(&payload).await?;
        s.shutdown().await?;
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await??;
        let mut expected = b"SS2022:".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(got, expected, "TCP mismatch for {cipher}");

        // Native UDP exchange
        let udp_reply = timeout(
            Duration::from_secs(5),
            outbound.exchange(
                Flow::new(
                    Target::new(udp_echo_addr.ip().to_string(), udp_echo_addr.port()),
                    Origin::new("test", "127.0.0.1:21001".parse()?).user(0),
                ),
                format!("udp-{cipher}").into_bytes(),
            ),
        )
        .await??;
        assert_eq!(
            udp_reply,
            format!("UDP:udp-{cipher}").into_bytes(),
            "UDP mismatch for {cipher}"
        );

        serve_task.abort();
    }

    // 2. Transit-style SS2022 (2022-blake3-none & 2022-blake3-chacha8-lite) and SS (none + ADTP chacha8-lite)
    let psk_hex = "4242424242424242424242424242424242424242424242424242424242424242";
    for (kind, ss_cipher, ss_pw, adtp_cipher) in [
        ("ss2022", "2022-blake3-none", key16.as_str(), "none"),
        ("ss2022", "2022-blake3-chacha8-lite", key32.as_str(), "none"),
        ("ss", "none", "", "chacha8-lite"),
        ("ss", "chacha8-ietf-poly1305", "adtp-soft-fast-pw", "none"),
    ] {
        let listen_addr = pick_free_udp_addr().await?;
        let inbound: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": ss_cipher,
            "password": ss_pw,
            "allow-udp": true,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "cipher": adtp_cipher,
                    "psks": [psk_hex],
                    "mode": "fec",
                    "dial": 50
                }
            }
        }))?;
        validate(kind, &inbound)?;
        let serve_fut = prepare_with_perf(
            listen_addr,
            format!("{ss_cipher}-{adtp_cipher}-in"),
            kind,
            inbound,
            Arc::new(DirectLoopback),
            Some(calibox_adtp::AdtpPerf::default()),
        )
        .await?;
        let serve_task = tokio::spawn(async move {
            let _ = serve_fut.await;
        });

        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": listen_addr.port(),
            "cipher": ss_cipher,
            "password": ss_pw,
            "allow-udp": true,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "cipher": adtp_cipher,
                    "psk": psk_hex,
                    "mode": "fec",
                    "dial": 50,
                    "max-streams": 128
                }
            }
        }))?;
        let outbound = outbound_with(
            kind,
            proxy,
            Default::default(),
            Some(calibox_adtp::AdtpPerf::default()),
        )?;
        let mut s = timeout(
            Duration::from_secs(5),
            outbound.connect(Flow::new(
                Target::new(echo_addr.ip().to_string(), echo_addr.port()),
                Origin::new("test", "127.0.0.1:21002".parse()?).user(0),
            )),
        )
        .await??;
        let msg = vec![0x7Eu8; 40 * 1024];
        s.write_all(&msg).await?;
        s.shutdown().await?;
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await??;
        let mut expected = b"SS2022:".to_vec();
        expected.extend_from_slice(&msg);
        assert_eq!(
            got, expected,
            "ADTP E2E mismatch for {ss_cipher}/{adtp_cipher}"
        );

        // Verify UoT v2 over ADTP works for every unofficial cipher too
        let uot_reply = timeout(
            Duration::from_secs(5),
            outbound.exchange(
                Flow::new(
                    Target::new(udp_echo_addr.ip().to_string(), udp_echo_addr.port()),
                    Origin::new("test", "127.0.0.1:21003".parse()?).user(0),
                ),
                b"uot-fast-cipher".to_vec(),
            ),
        )
        .await??;
        assert_eq!(uot_reply, b"UDP:uot-fast-cipher");

        serve_task.abort();
    }
    echo_task.abort();
    udp_echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ss2022_over_adtp_resolves_hostname_server() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let ss_key = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);
    let psk_hex = "9a".repeat(32);
    let sock = UdpSocket::bind("[::]:0").await?;
    let listen_addr = sock.local_addr()?;
    drop(sock);

    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "cipher": "2022-blake3-chacha8-lite",
        "password": ss_key,
        "allow-udp": true,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "cipher": "none",
                "psks": [psk_hex],
                "allow-zero-rtt": true,
                "mode": "fec",
                "dial": 0,
                "max-streams": 32
            }
        }
    }))?;
    validate("ss2022", &inbound)?;
    let serve_fut = prepare_with_perf(
        listen_addr,
        "ss2022-adtp-dns-in".into(),
        "ss2022",
        inbound,
        Arc::new(DirectLoopback),
        None,
    )
    .await?;
    let serve_task = tokio::spawn(serve_fut);

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "localhost",
        "port": listen_addr.port(),
        "cipher": "2022-blake3-chacha8-lite",
        "password": ss_key,
        "allow-udp": true,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "cipher": "none",
                "psk": psk_hex,
                "send-earlydata": true,
                "mode": "fec",
                "dial": 0,
                "max-streams": 32
            }
        }
    }))?;
    let outbound = outbound_with("ss2022", proxy, Default::default(), None)?;

    let mut s = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow::new(
            Target::new(echo_addr.ip().to_string(), echo_addr.port()),
            Origin::new("test", "127.0.0.1:21100".parse()?).user(0),
        )),
    )
    .await??;
    s.write_all(b"ddns-hostname-ok").await?;
    s.shutdown().await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await??;
    assert_eq!(got, b"SS2022:ddns-hostname-ok");

    serve_task.abort();
    echo_task.abort();
    Ok(())
}

/// A path that loses everything the server sends.
async fn spawn_one_way(server: SocketAddr) -> Result<SocketAddr> {
    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let addr = front.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 65_535];
        while let Ok((n, _)) = front.recv_from(&mut buf).await {
            let _ = back.send_to(&buf[..n], server).await;
        }
    });
    Ok(addr)
}

/// What reaches the target although the client never hears from the server.
async fn assert_early_data(make: impl Fn() -> Result<Arc<dyn Handler>>) -> Result<()> {
    let flow = |target: SocketAddr| {
        Flow::new(
            Target::new(target.ip().to_string(), target.port()),
            Origin::new("test", "127.0.0.1:12345".parse().unwrap()).user(0),
        )
    };
    let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
    hello.resize(1792, 0x5a);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    for (data, early) in [(hello, true), (b"GET / HTTP/1.1\r\n\r\n".to_vec(), false)] {
        let outbound = make()?;
        let mut stream = outbound.connect(flow(listener.local_addr()?)).await?;
        stream.write_all(&data).await?;
        stream.flush().await?;
        let arrives = async {
            let mut got = vec![0; data.len()];
            listener.accept().await?.0.read_exact(&mut got).await?;
            anyhow::Ok(got)
        };
        if early {
            assert_eq!(timeout(Duration::from_secs(10), arrives).await??, data);
        } else {
            assert!(timeout(Duration::from_secs(1), arrives).await.is_err());
        }
    }
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let outbound = make()?;
    let mut udp = outbound
        .associate(flow(target.local_addr()?))
        .await?
        .unwrap();
    udp.send(b"question".to_vec()).await?;
    let mut buf = [0; 64];
    let n = timeout(Duration::from_secs(10), target.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"question");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ss_first_flight_carries_a_client_hello_and_datagrams() -> Result<()> {
    let key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    for (kind, cipher, password) in [
        ("ss2022", "2022-blake3-aes-128-gcm", key.as_str()),
        ("ss", "aes-128-gcm", "a test password"),
    ] {
        let listen = pick_free_udp_addr().await?;
        // The server only trusts first flights once it runs for longer than the replay window.
        let inbound: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": cipher,
            "password": password,
            "allow-udp": true,
            "transport": { "type": "adtp-udp", "config": { "replay-window-ms": 500 } }
        }))?;
        let serve = prepare_with_perf(
            listen,
            "ss-early-in".into(),
            kind,
            inbound,
            Arc::new(DirectLoopback),
            None,
        )
        .await?;
        let serving = tokio::spawn(async move {
            let _ = serve.await;
        });
        let path = spawn_one_way(listen).await?;
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_early_data(|| {
            let proxy: Proxy = serde_json::from_value(serde_json::json!({
                "server": "127.0.0.1",
                "port": path.port(),
                "cipher": cipher,
                "password": password,
                "allow-udp": true,
                "transport": { "type": "adtp-udp" }
            }))?;
            Ok(outbound_with(kind, proxy, Default::default(), None)?)
        })
        .await?;
        serving.abort();
    }
    Ok(())
}

/// `interface-name` changes where the server listens, not what it speaks there.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_on_one_interface_keeps_its_disguise() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    let psk = "77".repeat(32);
    let listen = pick_free_udp_addr().await?;
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "cipher": "2022-blake3-aes-128-gcm",
        "password": key,
        "transport": { "type": "adtp-udp-quic", "config": { "cipher": "auto", "psks": [psk] } }
    }))?;
    let serve = prepare_with_options(
        listen,
        "ss2022-adtp-in".into(),
        "ss2022",
        inbound,
        Some("lo"),
        Arc::new(DirectLoopback),
        None,
    )
    .await?;
    let serve_task = tokio::spawn(async move {
        let _ = serve.await;
    });
    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen.port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": key,
        "transport": {
            "type": "adtp-udp-quic",
            "config": { "cipher": "auto", "psk": psk, "sni": "www.example.com" }
        }
    }))?;
    let outbound = outbound_with("ss2022", proxy, Default::default(), None)?;
    let connect = outbound.connect(Flow::new(
        Target::new(echo_addr.ip().to_string(), echo_addr.port()),
        Origin::new("test", "127.0.0.1:20000".parse()?).user(0),
    ));
    let mut stream = timeout(Duration::from_secs(10), connect).await??;
    stream.write_all(b"hello").await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut got)).await??;
    assert_eq!(got, b"SS2022:hello");
    serve_task.abort();
    echo_task.abort();
    Ok(())
}
