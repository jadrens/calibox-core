//! Records a live `adtp-udp-quic` session (`client -> UDP forwarder -> server`, with `target`
//! pointing to a real site or a local QUIC HTTP/3 server) for `tools/quic_compare.py` and CI.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use calibox_adtp::config::{AdtpMode, CarrierKind, CipherSuite, ClientConfig, ServerConfig};
use calibox_adtp::{AdtpClientPool, AdtpListener};
use rand::RngCore;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

const PSK: [u8; 32] = [0x5b; 32];
const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(20);

struct LocalSite {
    address: SocketAddr,
    _endpoint: quinn::Endpoint,
}

impl LocalSite {
    fn open(cid_len: usize, max_udp_payload: u16, sni: &str) -> Self {
        struct FixedCidGen(usize);
        impl quinn::ConnectionIdGenerator for FixedCidGen {
            fn generate_cid(&mut self) -> quinn::ConnectionId {
                let mut bytes = vec![0u8; self.0];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                quinn::ConnectionId::new(&bytes)
            }
            fn cid_len(&self) -> usize {
                self.0
            }
            fn cid_lifetime(&self) -> Option<Duration> {
                None
            }
        }

        let mut names = vec!["localhost".to_owned(), sni.to_owned()];
        names.extend((0..72).map(|n| format!("alt-{n}.example.com")));
        names.sort();
        names.dedup();
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let certificate = cert.cert.der().clone();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.initial_mtu(max_udp_payload);
        transport.min_mtu(max_udp_payload);
        transport.mtu_discovery_config(None);
        config.transport_config(Arc::new(transport));
        let mut endpoint_cfg = quinn::EndpointConfig::default();
        endpoint_cfg.cid_generator(move || Box::new(FixedCidGen(cid_len)));
        let std_sock = std::net::UdpSocket::bind(LOCAL).unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let endpoint = quinn::Endpoint::new(
            endpoint_cfg,
            Some(config),
            std_sock,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                tokio::spawn(async move {
                    if let Ok(connecting) = incoming.accept() {
                        let _ = connecting.await;
                    }
                });
            }
        });
        Self {
            address: endpoint.local_addr().unwrap(),
            _endpoint: endpoint,
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_and_verify_quic_disguise() {
    let target_env = std::env::var("CALIBOX_QUIC_TARGET")
        .ok()
        .filter(|s| !s.is_empty());
    let local_cid_len: usize = std::env::var("CALIBOX_QUIC_LOCAL_CID_LEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let local_mtu: u16 = std::env::var("CALIBOX_QUIC_LOCAL_MTU")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1200);

    let (_local_site, target, default_sni, strict_down_cap) = match target_env {
        Some(t) if t != "local" => {
            let host = t
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']).to_owned())
                .unwrap_or_else(|| "www.cloudflare.com".into());
            (None, t, host, None)
        }
        _ => {
            let sni = std::env::var("CALIBOX_QUIC_SNI")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "localhost".into());
            let site = LocalSite::open(local_cid_len, local_mtu, &sni);
            let target = format!("localhost:{}", site.address.port());
            (Some(site), target, sni, Some(usize::from(local_mtu)))
        }
    };
    let sni = std::env::var("CALIBOX_QUIC_SNI")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sni);

    let server_cfg = ServerConfig {
        listen_addr: LOCAL.parse().unwrap(),
        psks: vec![PSK],
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        mode: AdtpMode::Fec,
        target: Some(target),
        replay_window_ms: 300,
        ..Default::default()
    };
    let listener = AdtpListener::bind(server_cfg).await.unwrap();
    let server_addr = listener.local_addr();
    let echo = tokio::spawn(async move {
        while let Ok(conn) = listener.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = conn.accept_stream().await {
                    let mut req = Vec::new();
                    stream.read_to_end(&mut req).await.unwrap();
                    let reply_len = match req.len() {
                        200_000 => 240_000usize,
                        120_000 => 150_000,
                        _ => panic!("unexpected upload length {}", req.len()),
                    };
                    let reply: Vec<u8> = (0..reply_len)
                        .map(|i| (i.wrapping_mul(131).wrapping_add(17)) as u8)
                        .collect();
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    // Wait briefly so initial target measurement finishes when target has a hostname.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let front = Arc::new(UdpSocket::bind(LOCAL).await.unwrap());
    let forwarder_addr = front.local_addr().unwrap();
    let started = Instant::now();
    let log: Arc<Mutex<Vec<(f64, char, u16, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let forwarder = {
        let front = Arc::clone(&front);
        let log = Arc::clone(&log);
        tokio::spawn(async move {
            let mut upstreams: std::collections::HashMap<SocketAddr, Arc<UdpSocket>> =
                std::collections::HashMap::new();
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, client)) = front.recv_from(&mut buf).await {
                let t = started.elapsed().as_secs_f64();
                log.lock()
                    .unwrap()
                    .push((t, '>', client.port(), buf[..n].to_vec()));
                let back = if let Some(existing) = upstreams.get(&client) {
                    Arc::clone(existing)
                } else {
                    let sock = Arc::new(UdpSocket::bind(LOCAL).await.unwrap());
                    sock.connect(server_addr).await.unwrap();
                    upstreams.insert(client, Arc::clone(&sock));
                    let front_rx = Arc::clone(&front);
                    let sock_rx = Arc::clone(&sock);
                    let log_rx = Arc::clone(&log);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        // Give early writes one simulated RTT before delivering the first reply.
                        let mut first = true;
                        while let Ok(m) = sock_rx.recv(&mut rbuf).await {
                            if first {
                                first = false;
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            let t = started.elapsed().as_secs_f64();
                            log_rx.lock().unwrap().push((
                                t,
                                '<',
                                client.port(),
                                rbuf[..m].to_vec(),
                            ));
                            let _ = front_rx.send_to(&rbuf[..m], client).await;
                        }
                    });
                    sock
                };
                let _ = back.send(&buf[..n]).await;
            }
        })
    };

    // 1. Full handshake flow: 200 KB upload + 240 KB download.
    let base_client = ClientConfig {
        server_addr: forwarder_addr,
        psk: Some(PSK),
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        mode: AdtpMode::Fec,
        sni: Some(sni.clone()),
        send_earlydata: Some(true),
        ..Default::default()
    };
    {
        let pool = AdtpClientPool::new(base_client.clone()).unwrap();
        let conn = tokio::time::timeout(WAIT, pool.connect())
            .await
            .unwrap()
            .unwrap();
        let mut stream = conn.open_stream().await.unwrap();
        let upload: Vec<_> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(73) >> 2) as u8)
            .collect();
        stream.write_all(&upload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut down = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut down))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(down.len(), 240_000);
        conn.close(0, "done");
    }

    // Allow measurement triggered by custom SNI (if different from target host) to settle before resumed flow.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 2. Resumed 0-RTT flow: early data + 120 KB upload + 150 KB download.
    {
        let pool = AdtpClientPool::new(base_client).unwrap();
        let stream = pool.open_stream().await.unwrap();
        let mut stream = stream.early_gate().watch(stream);
        let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
        hello.resize(1792, 5);
        stream.write_all(&hello).await.unwrap();
        let upload: Vec<_> = (1792..120_000u32)
            .map(|i| (i.wrapping_mul(41) >> 1) as u8)
            .collect();
        stream.write_all(&upload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut down = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut down))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(down.len(), 150_000);
        let conn = pool.get_connection().await.unwrap();
        assert!(conn.stats().zero_rtt_accepted);
        conn.close(0, "done");
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    forwarder.abort();
    echo.abort();

    let records = log.lock().unwrap();
    assert!(records.len() > 200);
    for (_, dir, _, bytes) in records.iter() {
        if *dir == '>' {
            assert!(
                bytes.len() <= 1250,
                "uplink UDP payload {} exceeded 1250",
                bytes.len()
            );
        } else if let Some(cap) = strict_down_cap {
            assert!(
                bytes.len() <= cap,
                "downlink UDP payload {} exceeded {cap}",
                bytes.len()
            );
        }
    }

    if let Ok(out_path) = std::env::var("CALIBOX_QUIC_CAPTURE_OUT")
        && !out_path.is_empty()
    {
        let mut file = std::fs::File::create(out_path).unwrap();
        for (t, d, port, bytes) in records.iter() {
            writeln!(
                file,
                "{{\"t\":{t:.6},\"d\":\"{d}\",\"p\":{port},\"b\":\"{}\"}}",
                hex_encode(bytes)
            )
            .unwrap();
        }
    }
}
