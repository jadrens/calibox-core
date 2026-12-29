//! The carrier in front of a real QUIC server, which stands for the web site.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::client::Client;
use super::shape::Shape;
use super::*;
use crate::config::{CarrierKind, CipherSuite, ClientConfig, MtuConfig, ServerConfig};
use crate::{AdtpClientPool, AdtpListener};

const PSK: [u8; 32] = [0x42; 32];
const WAIT: Duration = Duration::from_secs(20);
const LOCAL: &str = "127.0.0.1:0";

/// An HTTP/3 site as far as TLS goes. It echoes streams and reports the server name of every
/// client that says hello.
struct Site {
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    greeted: mpsc::UnboundedReceiver<String>,
    _endpoint: quinn::Endpoint,
}

impl Site {
    fn open() -> Self {
        Self::open_configured(8, 1250)
    }

    fn open_configured(cid_len: usize, max_udp_payload: u16) -> Self {
        struct FixedCidGen(usize);
        impl quinn::ConnectionIdGenerator for FixedCidGen {
            fn generate_cid(&mut self) -> quinn::ConnectionId {
                use rand::RngCore;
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

        let mut names = vec!["www.example.com".to_owned(), "other.example".into()];
        // A chain of the usual length takes more than one datagram.
        names.extend((0..80).map(|n| format!("alternative-name-{n}.example.com")));
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let certificate = cert.cert.der().clone();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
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
        let (tx, greeted) = mpsc::unbounded_channel();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut connecting = incoming.accept().unwrap();
                    let data = connecting.handshake_data().await.unwrap();
                    let data = data.downcast::<quinn::crypto::rustls::HandshakeData>();
                    let _ = tx.send(data.unwrap().server_name.unwrap());
                    let Ok(connection) = connecting.await else {
                        return;
                    };
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        let data = recv.read_to_end(1 << 24).await.unwrap();
                        send.write_all(&data).await.unwrap();
                        send.finish().unwrap();
                    }
                });
            }
        });
        Self {
            address: endpoint.local_addr().unwrap(),
            certificate,
            greeted,
            _endpoint: endpoint,
        }
    }

    async fn next_name(&mut self) -> String {
        timeout(WAIT, self.greeted.recv()).await.unwrap().unwrap()
    }

    /// Connects only to a server that has the certificate of the site.
    fn browser(&self) -> quinn::Endpoint {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client(LOCAL.parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        endpoint
    }
}

fn configs(target: Option<SocketAddr>) -> (ServerConfig, ClientConfig) {
    let server = ServerConfig {
        listen_addr: LOCAL.parse().unwrap(),
        psks: vec![PSK],
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        target: target.map(|address| address.to_string()),
        ..Default::default()
    };
    let client = ClientConfig {
        psk: Some(PSK),
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        sni: Some("www.example.com".into()),
        ..Default::default()
    };
    (server, client)
}

async fn echo_all(listener: AdtpListener) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok(connection) = listener.accept().await {
        tokio::spawn(async move {
            while let Ok(mut stream) = connection.accept_stream().await {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
    }
}

async fn adtp_echo(client: ClientConfig) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let pool = AdtpClientPool::new(client).unwrap();
    let connection = timeout(WAIT, pool.connect()).await.unwrap().unwrap();
    let mut stream = connection.open_stream().await.unwrap();
    let data: Vec<u8> = (0..300_000u32)
        .map(|n| (n.wrapping_mul(n) >> 7) as u8)
        .collect();
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got == data);
    connection.close(0, "done");
}

#[tokio::test]
async fn an_ordinary_client_reaches_the_site() {
    let mut site = Site::open();
    let (server, client) = configs(Some(site.address));
    let listener = AdtpListener::bind(server).await.unwrap();
    let address = listener.local_addr();
    tokio::spawn(echo_all(listener));

    for name in ["www.example.com", "other.example"] {
        let browser = site.browser();
        let connecting = browser.connect(address, name).unwrap();
        let connection = timeout(WAIT, connecting).await.unwrap().unwrap();
        // The server may be asking the site for its shape at the same time.
        while site.next_name().await != name {}
        // Enough for the site to need the address proven.
        let data = vec![7; 1 << 20];
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let got = timeout(WAIT, recv.read_to_end(1 << 24)).await.unwrap();
        assert!(got.unwrap() == data);
        // The certificate is that of the site, and nobody took the connection for ADTP. Our own
        // client gets through all the same.
        adtp_echo(ClientConfig {
            server_addr: address,
            ..client.clone()
        })
        .await;
    }
}

/// Sends datagrams from a new port and returns the answers.
async fn ask(address: SocketAddr, datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let socket = UdpSocket::bind(LOCAL).await.unwrap();
    for datagram in datagrams {
        socket.send_to(datagram, address).await.unwrap();
    }
    let mut answers = Vec::new();
    let mut buf = vec![0; 4096];
    let mut wait = WAIT;
    while let Ok(got) = timeout(wait, socket.recv_from(&mut buf)).await {
        answers.push(buf[..got.unwrap().0].to_vec());
        wait = Duration::from_millis(300);
    }
    answers
}

fn opening(psk: &[u8; 32], name: &str) -> Vec<Vec<u8>> {
    let packet = vec![0x13; 150];
    let server = [127, 0, 0, 1].into();
    Client::new(psk, name, false).open_with(server, &packet, Instant::now())
}

fn dcid(opening: &[Vec<u8>]) -> Cid {
    opening[0][6..14].try_into().unwrap()
}

#[tokio::test]
async fn a_wrong_key_and_a_recorded_opening_reach_the_site() {
    let mut site = Site::open();
    let udp = UdpCarrier::bind(LOCAL.parse().unwrap()).await.unwrap();
    let target = site.address.to_string();
    let server = QuicCarrier::server(udp, &[PSK], Some((&target, Default::default()))).unwrap();
    let server = Arc::new(server);
    let address = server.local_addr().unwrap();
    let (tx, mut packets) = mpsc::unbounded_channel();
    let receiver = Arc::clone(&server);
    tokio::spawn(async move {
        let mut buf = vec![0; 65_535];
        while let Ok((packet, src)) = receiver.recv_packet_bytes(&mut buf).await {
            tx.send((packet.to_vec(), src)).unwrap();
        }
    });

    let stranger = opening(&[0x17; 32], "stranger.example");
    let answers = ask(address, &stranger).await;
    assert_eq!(site.next_name().await, "stranger.example");
    assert!(Shape::read(&answers, &dcid(&stranger)).is_some());

    // The genuine opening goes to ADTP, which does not answer here. The site is asked how it would
    // look, with a connection ID that nobody else knows.
    let genuine = opening(&PSK, "recorded.example");
    let first = UdpSocket::bind(LOCAL).await.unwrap();
    for datagram in &genuine {
        first.send_to(datagram, address).await.unwrap();
    }
    let (packet, src) = timeout(WAIT, packets.recv()).await.unwrap().unwrap();
    assert_eq!(
        (packet, src),
        (vec![0x13; 150], first.local_addr().unwrap())
    );
    assert_eq!(site.next_name().await, "recorded.example");

    let answers = ask(address, &genuine).await;
    assert_eq!(site.next_name().await, "recorded.example");
    assert!(Shape::read(&answers, &dcid(&genuine)).is_some());
    assert!(packets.try_recv().is_err());
}

/// The answer of our server has the datagrams of the real one.
#[tokio::test]
async fn the_server_copies_the_shape_of_the_site() {
    let site = Site::open();
    let udp = UdpCarrier::bind(LOCAL.parse().unwrap()).await.unwrap();
    let target = format!("localhost:{}", site.address.port());
    let site_socket = Some((&target[..], Default::default()));
    let server = QuicCarrier::server(udp, &[PSK], site_socket).unwrap();
    let End::Server(state, _) = &server.end else {
        unreachable!()
    };
    // The name in `target` is measured at the start.
    let made_up = state.shapes().get("other.example");
    let measured = timeout(WAIT, async {
        loop {
            let pair = state.shapes().get("localhost");
            if !Arc::ptr_eq(&pair, &made_up) {
                return pair;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let measured = measured.await.unwrap();

    let real = opening(&[0x17; 32], "localhost");
    let real = Shape::read(&ask(site.address, &real).await, &dcid(&real)).unwrap();
    let sizes = |shape: &Shape| -> Vec<Vec<usize>> {
        let datagrams = shape.datagrams.iter();
        datagrams
            .map(|parts| parts.iter().map(|part| part.len()).collect())
            .collect()
    };
    let total = |shape: &Shape| sizes(shape).into_iter().flatten().sum::<usize>();
    assert_eq!(measured.full.datagrams.len(), real.datagrams.len());
    // The signature and the ACK delay vary by a few bytes.
    assert!(total(&measured.full).abs_diff(total(&real)) < 16);
    assert!(measured.full.datagrams.len() >= 3);

    let src = "192.0.2.1:1000".parse().unwrap();
    let flight = opening(&PSK, "localhost");
    for datagram in &flight {
        state.accept(&mut datagram.clone(), src);
    }
    let ours = Shape::read(&state.open_with(src, &[0x13; 150]), &dcid(&flight)).unwrap();
    let copied = sizes(&measured.full);
    assert_eq!(sizes(&ours)[..copied.len() - 1], copied[..copied.len() - 1]);
}

/// The second connection resumes, and the first data of a flow leaves behind its CLIENT_HELLO
/// before the server has said anything. It is taken even if everything arrives in reverse.
#[tokio::test]
async fn early_data_leaves_in_the_first_flight_of_a_resumed_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut server, client) = configs(None);
    // The server takes no early data that may be older than itself.
    server.replay_window_ms = 300;
    let listener = AdtpListener::bind(server).await.unwrap();
    let address = listener.local_addr();
    tokio::spawn(echo_all(listener));
    tokio::time::sleep(Duration::from_millis(600)).await;

    let mut data = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
    data.resize(1792, 5);
    for (resumed, reversed) in [(false, false), (true, false), (true, true)] {
        let front = UdpSocket::bind(LOCAL).await.unwrap();
        let back = UdpSocket::bind(LOCAL).await.unwrap();
        let client = ClientConfig {
            server_addr: front.local_addr().unwrap(),
            sni: Some("early.example".into()),
            send_earlydata: Some(true),
            mtu: MtuConfig {
                initial: 1460,
                max: 1460,
            },
            ..client.clone()
        };
        // What the client sends before the first answer, which takes a while.
        let first_flight = tokio::spawn(async move {
            let mut flight: Vec<Vec<u8>> = Vec::new();
            let (mut answered, mut held) = (false, reversed);
            let (mut up, mut down) = (vec![0; 4096], vec![0; 4096]);
            let (tx, mut later) = mpsc::unbounded_channel::<Vec<u8>>();
            let mut from = None;
            loop {
                tokio::select! {
                    got = front.recv_from(&mut up) => {
                        let Ok((n, src)) = got else { continue };
                        from = Some(src);
                        if !answered {
                            flight.push(up[..n].to_vec());
                        }
                        if !held {
                            back.send_to(&up[..n], address).await.unwrap();
                        } else if flight.len() == 5 {
                            held = false;
                            for datagram in flight.iter().rev() {
                                back.send_to(datagram, address).await.unwrap();
                            }
                        }
                    }
                    Ok((n, _)) = back.recv_from(&mut down) => {
                        let (tx, datagram) = (tx.clone(), down[..n].to_vec());
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let _ = tx.send(datagram);
                        });
                    }
                    Some(datagram) = later.recv() => {
                        answered = true;
                        front.send_to(&datagram, from.unwrap()).await.unwrap();
                    }
                    () = tokio::time::sleep(Duration::from_secs(1)) => return flight,
                }
            }
        });
        let pool = AdtpClientPool::new(client).unwrap();
        let stream = pool.open_stream().await.unwrap();
        let mut stream = stream.early_gate().watch(stream);
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data);
        let connection = pool.get_connection().await.unwrap();
        assert_eq!(connection.stats().zero_rtt_accepted, resumed);
        connection.close(0, "done");

        let kinds: Vec<u8> = first_flight
            .await
            .unwrap()
            .iter()
            .map(|datagram| datagram[0] >> 4 & 3)
            .collect();
        // Two Initials, the CLIENT_HELLO and two packets with data.
        let expected: &[u8] = if resumed { &[0, 0, 1, 1, 1] } else { &[0, 0] };
        assert_eq!(kinds, expected);
    }
}

/// Without a way to the site strangers hear nothing, and our clients notice nothing.
#[tokio::test]
async fn a_missing_site_does_not_disturb_our_clients() {
    let free = UdpSocket::bind(LOCAL).await.unwrap().local_addr().unwrap();
    for target in [None, Some(free)] {
        let (server, client) = configs(target);
        let listener = AdtpListener::bind(server).await.unwrap();
        let address = listener.local_addr();
        tokio::spawn(echo_all(listener));
        let socket = UdpSocket::bind(LOCAL).await.unwrap();
        for datagram in opening(&[0x17; 32], "stranger.example") {
            socket.send_to(&datagram, address).await.unwrap();
        }
        for _ in 0..2 {
            adtp_echo(ClientConfig {
                server_addr: address,
                send_earlydata: Some(true),
                ..client.clone()
            })
            .await;
        }
        let mut buf = [0; 2048];
        assert!(socket.try_recv_from(&mut buf).is_err());
    }
}

/// A site that answers without end, to a stranger that never shows that it listens.
#[tokio::test]
async fn a_stranger_gets_at_most_three_times_its_bytes() {
    let site = UdpSocket::bind(LOCAL).await.unwrap();
    let udp = UdpCarrier::bind(LOCAL.parse().unwrap()).await.unwrap();
    let target = site.local_addr().unwrap().to_string();
    let server = QuicCarrier::server(udp, &[PSK], Some((&target, Default::default()))).unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { server.recv_inner(&mut [0; 65_535]).await.map(|_| ()) });

    let stranger = UdpSocket::bind(LOCAL).await.unwrap();
    let mut first = vec![0; 1200];
    first[..15].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0]);
    stranger.send_to(&first, address).await.unwrap();
    let mut buf = [0; 2048];
    let (n, relay) = timeout(WAIT, site.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[..n], first);
    // Without the port of the listener, or the site would know it is behind something.
    assert_ne!(relay, stranger.local_addr().unwrap());

    let mut answer = vec![9; 1000];
    answer[..15].copy_from_slice(&[0xc0, 0, 0, 0, 1, 0, 8, 1, 1, 1, 1, 2, 2, 2, 2]);
    for _ in 0..10 {
        site.send_to(&answer, relay).await.unwrap();
    }
    for _ in 0..3 {
        let got = timeout(WAIT, stranger.recv_from(&mut buf)).await;
        assert_eq!(got.unwrap().unwrap(), (1000, address));
    }
    let more = timeout(Duration::from_millis(200), stranger.recv_from(&mut buf));
    assert!(more.await.is_err());

    // Using the connection ID of the site proves the address.
    let mut proof = vec![0x40; 30];
    proof[1..9].copy_from_slice(&[1, 1, 1, 1, 2, 2, 2, 2]);
    stranger.send_to(&proof, address).await.unwrap();
    let (n, _) = timeout(WAIT, site.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[..n], proof);
    for _ in 0..10 {
        site.send_to(&answer, relay).await.unwrap();
        let got = timeout(WAIT, stranger.recv_from(&mut buf)).await;
        assert_eq!(got.unwrap().unwrap(), (1000, address));
    }
}

#[tokio::test]
async fn wire_datagrams_respect_site_mtu_and_cid_lengths_end_to_end() {
    use crate::config::AdtpMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (cid_len, site_mtu, mode, user_small_mtu) in [
        (20usize, 1200u16, AdtpMode::Fec, None),
        (8, 1250, AdtpMode::Retransmit, None),
        (4, 1200, AdtpMode::Fec, Some(1200u16)),
    ] {
        let site = Site::open_configured(cid_len, site_mtu);
        let target = format!("localhost:{}", site.address.port());
        let mut server_cfg = ServerConfig {
            listen_addr: LOCAL.parse().unwrap(),
            psks: vec![PSK],
            carrier: CarrierKind::UdpQuic,
            cipher: CipherSuite::ChaCha20Poly1305,
            mode,
            target: Some(target),
            ..Default::default()
        };
        let mut client_cfg = ClientConfig {
            psk: Some(PSK),
            carrier: CarrierKind::UdpQuic,
            cipher: CipherSuite::ChaCha20Poly1305,
            mode,
            sni: Some("localhost".into()),
            ..Default::default()
        };
        if let Some(m) = user_small_mtu {
            client_cfg.mtu = MtuConfig { initial: m, max: m };
            server_cfg.mtu = MtuConfig { initial: m, max: m };
        }

        let listener = AdtpListener::bind(server_cfg).await.unwrap();
        let server_addr = listener.local_addr();
        let echo = tokio::spawn(echo_all(listener));
        // Allow initial target shape measurement of `localhost` to finish.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let front = UdpSocket::bind(LOCAL).await.unwrap();
        let back = UdpSocket::bind(LOCAL).await.unwrap();
        client_cfg.server_addr = front.local_addr().unwrap();

        let recorded = Arc::new(std::sync::Mutex::new(Vec::<(bool, Vec<u8>)>::new()));
        let rec_clone = Arc::clone(&recorded);
        let proxy = tokio::spawn(async move {
            let mut client_addr = None;
            let (mut a, mut b) = (vec![0u8; 65_535], vec![0u8; 65_535]);
            loop {
                tokio::select! {
                    Ok((n, src)) = front.recv_from(&mut a) => {
                        client_addr = Some(src);
                        rec_clone.lock().unwrap().push((true, a[..n].to_vec()));
                        let _ = back.send_to(&a[..n], server_addr).await;
                    }
                    Ok((n, _)) = back.recv_from(&mut b) => {
                        rec_clone.lock().unwrap().push((false, b[..n].to_vec()));
                        if let Some(c) = client_addr {
                            let _ = front.send_to(&b[..n], c).await;
                        }
                    }
                }
            }
        });

        let pool = AdtpClientPool::new(client_cfg).unwrap();
        let conn = timeout(WAIT, pool.connect()).await.unwrap().unwrap();
        let mut stream = conn.open_stream().await.unwrap();
        let payload: Vec<u8> = (0..260_000u32)
            .map(|n| (n.wrapping_mul(37) >> 3) as u8)
            .collect();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        conn.close(0, "done");
        proxy.abort();
        echo.abort();

        let log = recorded.lock().unwrap();
        let up_cap = user_small_mtu
            .map(|m| (usize::from(m) + 1 + cid_len).min(1250))
            .unwrap_or(1250);
        let mut up_hs_lengths = Vec::new();
        let mut max_up_short = 0usize;
        let mut max_dn_short = 0usize;
        for (up, dgram) in log.iter() {
            if *up {
                assert!(
                    dgram.len() <= 1250,
                    "uplink datagram {} exceeded 1250 (cid_len={cid_len})",
                    dgram.len()
                );
                if dgram[0] & 0x80 == 0 {
                    assert!(dgram.len() <= up_cap);
                    max_up_short = max_up_short.max(dgram.len());
                } else if (dgram[0] >> 4) & 3 == packet::HANDSHAKE {
                    up_hs_lengths.push(dgram.len());
                }
            } else {
                assert!(
                    dgram.len() <= usize::from(site_mtu),
                    "downlink datagram {} exceeded site_mtu={site_mtu} (cid_len={cid_len})",
                    dgram.len()
                );
                if dgram[0] & 0x80 == 0 {
                    max_dn_short = max_dn_short.max(dgram.len());
                }
            }
        }
        assert!(max_up_short > 1100);
        assert!(max_dn_short > 1100);
        assert_eq!(up_hs_lengths, vec![31 + cid_len, 65 + cid_len]);
    }
}

#[tokio::test]
async fn http_target_serves_real_h3_strangers_matches_shape_and_releases_ports() {
    use bytes::{Buf, Bytes};
    use http::{Method, Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Plain HTTP/1.1 origin server (no TLS, no HTTP/3).
    let origin_listener = tokio::net::TcpListener::bind(LOCAL).await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&origin_hits);
    let large_body: Bytes = Bytes::from(
        (0..(384 * 1024))
            .map(|i| ((i * 53 + 7) & 0xff) as u8)
            .collect::<Vec<u8>>(),
    );
    let large_for_origin = large_body.clone();
    let origin_task = tokio::spawn(async move {
        while let Ok((stream, _)) = origin_listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            let large = large_for_origin.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    let large = large.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let method = req.method().clone();
                        let path = req.uri().to_string();
                        let host = req
                            .headers()
                            .get(http::header::HOST)
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let out = if method == Method::POST {
                            let mut v = format!("POST {path}|{host}|{}|", body.len()).into_bytes();
                            v.extend_from_slice(&body);
                            Bytes::from(v)
                        } else {
                            let mut v = format!("GET {path}|{host}|").into_bytes();
                            v.extend_from_slice(&large);
                            Bytes::from(v)
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(out)))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Self-signed certificate for `own-cover.example` ONLY (no `127.0.0.1`).
    let mut names = vec!["own-cover.example".to_owned()];
    names.extend((0..60).map(|i| format!("alt-{i}.own-cover.example")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let cert_der = shaped_rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let dir = tempfile::tempdir().unwrap();
    let cert_file = dir.path().join("cover.crt");
    let key_file = dir.path().join("cover.key");
    std::fs::write(&cert_file, certified.cert.pem()).unwrap();
    std::fs::write(&key_file, certified.signing_key.serialize_pem()).unwrap();

    let server_cfg = ServerConfig {
        listen_addr: LOCAL.parse().unwrap(),
        psks: vec![PSK],
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        http_target: Some(crate::config::HttpTargetConfig {
            dest: Some(origin_addr.to_string()),
            host: Some("origin.local".into()),
            cert_file: Some(cert_file),
            key_file: Some(key_file),
            ..Default::default()
        }),
        ..Default::default()
    };

    let listener = AdtpListener::bind(server_cfg).await.unwrap();
    let listen_addr = listener.local_addr();
    let cover_addr = listener.cover_local_addr().expect("cover listener started");
    let echo_task = tokio::spawn(echo_all(listener));

    // 1. Genuine ADTP client connects on `listen_addr` with SNI `own-cover.example`.
    let client_cfg = ClientConfig {
        server_addr: listen_addr,
        psk: Some(PSK),
        carrier: CarrierKind::UdpQuic,
        cipher: CipherSuite::ChaCha20Poly1305,
        sni: Some("own-cover.example".into()),
        ..Default::default()
    };
    adtp_echo(client_cfg.clone()).await;

    // 2. Verify `quic/shape.rs` successfully measured the local HTTP/3 cover site using client SNI.
    let stranger_probe = opening(&[0x19; 32], "own-cover.example");
    let stranger_shape = Shape::read(
        &ask(listen_addr, &stranger_probe).await,
        &dcid(&stranger_probe),
    )
    .expect("cover-site QUIC ServerHello + Handshake shape must parse");
    assert!(stranger_shape.datagrams.len() >= 2);
    assert!(stranger_shape.datagram() <= 1250);

    // Stranger sending an unrelated SNI still receives the cover server's default certificate.
    let other_probe = opening(&[0x19; 32], "unrelated-sni.invalid");
    let other_shape = Shape::read(&ask(listen_addr, &other_probe).await, &dcid(&other_probe))
        .expect("unrelated SNI must still receive default certificate flight");
    assert_eq!(other_shape.datagrams.len(), stranger_shape.datagrams.len());

    // 3. Real HTTP/3 client (`xray-quinn` + `xray-h3`) reaches the HTTP/1.1 origin through
    //    `adtp-udp-quic` port, verifies our certificate, downloads large GET body, and uploads POST.
    let mut roots = shaped_rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut h3_tls = shaped_rustls::ClientConfig::builder_with_provider(Arc::new(
        shaped_rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&shaped_rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    let h3_crypto = xray_quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls).unwrap();
    let mut h3_ep = xray_quinn::Endpoint::client(LOCAL.parse().unwrap()).unwrap();
    h3_ep.set_default_client_config(xray_quinn::ClientConfig::new(Arc::new(h3_crypto)));

    let qconn = timeout(
        WAIT,
        h3_ep.connect(listen_addr, "own-cover.example").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut h3_driver, mut h3_sender) =
        xray_h3::client::new(xray_h3_quinn::Connection::new(qconn))
            .await
            .unwrap();
    let h3_drv_task = tokio::spawn(async move {
        let _ = h3_driver.wait_idle().await;
    });

    // Large GET response.
    let mut get_stream = h3_sender
        .send_request(
            Request::get("https://own-cover.example/assets/big.bin?v=1")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    get_stream.finish().await.unwrap();
    let get_resp = timeout(WAIT, get_stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let mut get_bytes = Vec::new();
    while let Some(mut chunk) = timeout(WAIT, get_stream.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        get_bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let expected_get_head = b"GET /assets/big.bin?v=1|origin.local|";
    assert!(get_bytes.starts_with(expected_get_head));
    assert_eq!(&get_bytes[expected_get_head.len()..], &large_body[..]);

    // Streaming POST request.
    let post_data: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 19) & 0xff) as u8).collect();
    let mut post_stream = h3_sender
        .send_request(
            Request::post("https://own-cover.example/submit")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    for part in post_data.chunks(16 * 1024) {
        post_stream
            .send_data(Bytes::copy_from_slice(part))
            .await
            .unwrap();
    }
    post_stream.finish().await.unwrap();
    let post_resp = timeout(WAIT, post_stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let mut post_echo = Vec::new();
    while let Some(mut chunk) = timeout(WAIT, post_stream.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        post_echo.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let expected_post_head = format!("POST /submit|origin.local|{}|", post_data.len());
    assert!(post_echo.starts_with(expected_post_head.as_bytes()));
    assert_eq!(&post_echo[expected_post_head.len()..], &post_data[..]);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

    // Genuine ADTP client still works concurrently on the same port.
    adtp_echo(client_cfg).await;

    // 4. Stopping the inbound releases both the outer port and the loopback cover port.
    drop(h3_sender);
    h3_drv_task.abort();
    drop(h3_ep);
    echo_task.abort();
    let _ = echo_task.await;
    origin_task.abort();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if std::net::UdpSocket::bind(cover_addr).is_ok()
            && std::net::UdpSocket::bind(listen_addr).is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "ports were not released after stopping inbound ({listen_addr}, {cover_addr})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
