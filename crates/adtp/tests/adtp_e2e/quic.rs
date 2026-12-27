//! `adtp-udp-quic` from end to end.

use std::collections::{HashMap, HashSet};

use calibox_adtp::AdtpConnection;

use super::*;

fn quic_configs(server_addr: SocketAddr) -> (ServerConfig, ClientConfig) {
    let mut server = base_server_config(server_addr);
    server.carrier = CarrierKind::UdpQuic;
    let mut client = base_client_config(server_addr);
    client.carrier = CarrierKind::UdpQuic;
    client.sni = Some("www.example.com".into());
    (server, client)
}

/// Echoes the first stream of every connection. A client that misses the answer to its handshake
/// repeats it under a new connection ID, which leaves an unused connection behind.
async fn echo_all(listener: AdtpListener) {
    while let Ok(conn) = listener.accept().await {
        tokio::spawn(async move {
            let Ok(mut stream) = conn.accept_stream().await else {
                return;
            };
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
            conn.closed().await;
        });
    }
}

/// Loses one datagram of the opening in either direction, or none. ADTP repeats its handshake, and
/// the data must arrive whole whatever the disguise has lost.
#[tokio::test]
async fn udp_quic_survives_the_loss_of_any_opening_datagram() {
    for (lost_up, lost_down) in [(9, 9), (0, 9), (1, 9), (2, 9), (3, 9), (9, 0), (9, 1)] {
        let (server_cfg, mut client_cfg) = quic_configs("127.0.0.1:0".parse().unwrap());
        let listener = AdtpListener::bind(server_cfg).await.unwrap();
        let server_addr = listener.local_addr();
        let echo = tokio::spawn(echo_all(listener));

        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_cfg.server_addr = front.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (mut up, mut down) = (0, 0);
            let mut client = None;
            let (mut a, mut b) = (vec![0; 65_535], vec![0; 65_535]);
            loop {
                tokio::select! {
                    got = front.recv_from(&mut a) => {
                        let (n, src) = got.unwrap();
                        client = Some(src);
                        if up != lost_up {
                            back.send_to(&a[..n], server_addr).await.unwrap();
                        }
                        up += 1;
                    }
                    got = back.recv_from(&mut b) => {
                        let (n, _) = got.unwrap();
                        if down != lost_down {
                            front.send_to(&b[..n], client.unwrap()).await.unwrap();
                        }
                        down += 1;
                    }
                }
            }
        });

        let pool = AdtpClientPool::new(client_cfg).unwrap();
        let conn = pool.connect().await.unwrap();
        let payload = pattern(200_000);
        let mut stream = conn.open_stream().await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert!(got == payload, "lost {lost_up} up, {lost_down} down");
        conn.close(0, "done");
        echo.abort();
        relay.abort();
    }
}

#[tokio::test]
async fn udp_quic_opens_every_path_of_a_multi_socket_connection() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let (mut server_cfg, mut client_cfg) = quic_configs("127.0.0.1:0".parse().unwrap());
        server_cfg.mode = mode;
        client_cfg.mode = mode;
        client_cfg.sockets = 4;
        let listener = AdtpListener::bind(server_cfg).await.unwrap();
        client_cfg.server_addr = listener.local_addr();
        let echo = tokio::spawn(echo_all(listener));
        let conn = AdtpClientPool::new(client_cfg)
            .unwrap()
            .connect()
            .await
            .unwrap();
        let all_paths = async {
            while conn.stats().active_paths < 4 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), all_paths)
            .await
            .expect("four validated paths");
        let payload = pattern(512 * 1024 + 13);
        let mut stream = conn.open_stream().await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert!(got == payload, "{mode:?}");
        conn.close(0, "done");
        echo.abort();
    }
}

#[tokio::test]
async fn udp_quic_ignores_a_client_with_the_wrong_key() {
    let (server_cfg, mut client_cfg) = quic_configs("127.0.0.1:0".parse().unwrap());
    let listener = AdtpListener::bind(server_cfg).await.unwrap();
    client_cfg.server_addr = listener.local_addr();
    client_cfg.psk = Some([0x99; 32]);
    client_cfg.handshake_timeout_ms = 450;
    let pool = AdtpClientPool::new(client_cfg).unwrap();
    assert!(pool.connect().await.is_err());
}

/// A datagram that a [`Router`] has seen.
struct Seen {
    client: SocketAddr,
    /// The address the client used for the server.
    to: SocketAddr,
    up: bool,
    datagram: Vec<u8>,
}

#[derive(Default)]
struct Log {
    seen: Vec<Seen>,
    dead: HashSet<SocketAddr>,
}

impl Log {
    /// Addresses from which the client has opened a path, in the order in which they did.
    fn clients(&self) -> Vec<SocketAddr> {
        let mut clients = Vec::new();
        for seen in &self.seen {
            let open = seen.up && seen.datagram[0] & 0x80 == 0;
            if open && !clients.contains(&seen.client) {
                clients.push(seen.client);
            }
        }
        clients
    }
}

/// Stands between clients and the server, with several addresses for the latter. The server sees
/// every address of a client as one of the router.
struct Router {
    addresses: Vec<SocketAddr>,
    log: Arc<Mutex<Log>>,
}

impl Router {
    async fn new(server: SocketAddr, addresses: usize) -> Self {
        let log = Arc::new(Mutex::new(Log::default()));
        let mut all = Vec::new();
        for _ in 0..addresses {
            let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            all.push(front.local_addr().unwrap());
            tokio::spawn(Self::route(front, server, Arc::clone(&log)));
        }
        Self {
            addresses: all,
            log,
        }
    }

    async fn route(front: Arc<tokio::net::UdpSocket>, server: SocketAddr, log: Arc<Mutex<Log>>) {
        let to = front.local_addr().unwrap();
        let pass = move |log: &Mutex<Log>, client, up, datagram: &[u8]| {
            let mut log = log.lock().unwrap();
            log.seen.push(Seen {
                client,
                to,
                up,
                datagram: datagram.to_vec(),
            });
            !log.dead.contains(&client)
        };
        let mut backs = HashMap::new();
        let mut buf = vec![0; 65_535];
        while let Ok((n, client)) = front.recv_from(&mut buf).await {
            if !backs.contains_key(&client) {
                let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                back.connect(server).await.unwrap();
                backs.insert(client, Arc::clone(&back));
                let (front, log) = (Arc::clone(&front), Arc::clone(&log));
                tokio::spawn(async move {
                    let mut buf = vec![0; 65_535];
                    while let Ok(n) = back.recv(&mut buf).await {
                        if pass(&log, client, false, &buf[..n]) {
                            let _ = front.send_to(&buf[..n], client).await;
                        }
                    }
                });
            }
            if pass(&log, client, true, &buf[..n]) {
                let _ = backs[&client].send(&buf[..n]).await;
            }
        }
    }

    /// Everything looks like QUIC, and every address of the client has opened in the given form.
    fn check(&self, resumed: impl Fn(SocketAddr) -> bool) {
        let log = self.log.lock().unwrap();
        for client in log.clients() {
            let mut up = Vec::new();
            for seen in log.seen.iter().filter(|seen| seen.client == client) {
                assert!(
                    seen.datagram.len() <= 1250,
                    "datagram len {} exceeded 1250",
                    seen.datagram.len()
                );
                let first = seen.datagram[0];
                assert_eq!(first & 0x40, 0x40, "the fixed bit is missing");
                if first & 0x80 == 0 {
                    continue;
                }
                assert_eq!(seen.datagram[1..5], [0, 0, 0, 1]);
                if seen.up {
                    up.push((first >> 4 & 3, seen.datagram.len()));
                }
            }
            assert_eq!(up[..2], [(0, 1250), (0, 1250)], "{client}");
            let early = up.iter().any(|(kind, _)| *kind == 1);
            assert_eq!(early, resumed(client), "{client}");
            let handshakes: Vec<usize> = up
                .iter()
                .filter_map(|&(kind, len)| (kind == 2).then_some(len))
                .collect();
            assert_eq!(handshakes, vec![39, 73], "{client}");
        }
    }
}

/// A connection through a router, in the full form or, after a visit before it, resumed.
async fn routed(
    addresses: usize,
    resumed: bool,
    sni: &str,
    settings: impl Fn(&mut ClientConfig, &Router),
) -> (Router, AdtpConnection) {
    let (server, mut client) = quic_configs("127.0.0.1:0".parse().unwrap());
    let listener = AdtpListener::bind(server).await.unwrap();
    client.sni = Some(sni.into());
    client.send_earlydata = Some(resumed);
    client.server_addr = listener.local_addr();
    tokio::spawn(echo_all(listener));
    if resumed {
        let pool = AdtpClientPool::new(client.clone()).unwrap();
        pool.connect().await.unwrap().close(0, "done");
    }
    let router = Router::new(client.server_addr, addresses).await;
    client.server_addr = router.addresses[0];
    settings(&mut client, &router);
    let connection = AdtpClientPool::new(client).unwrap().connect().await;
    (router, connection.unwrap())
}

/// Sends until `done`, then checks that everything came back.
async fn stream_until(connection: &AdtpConnection, mut done: impl FnMut() -> bool) {
    let mut stream = connection.open_stream().await.unwrap();
    let chunk = pattern(8192);
    let mut sent = 0;
    let sending = async {
        while !done() {
            stream.write_all(&chunk).await.unwrap();
            sent += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(40), sending)
        .await
        .expect("the paths did not change as they should");
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    let reading = stream.read_to_end(&mut got);
    let read = tokio::time::timeout(Duration::from_secs(40), reading).await;
    read.unwrap().unwrap();
    assert!(got == chunk.repeat(sent));
}

/// The route of one path dies while data flows. The client opens a new 5-tuple for it, which
/// starts a QUIC connection of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_quic_replaces_a_dead_path() {
    for resumed in [false, true] {
        let several = |client: &mut ClientConfig, _: &Router| client.sockets = 3;
        let (router, connection) = routed(1, resumed, "dead-path.example", several).await;
        let mut killed = None;
        stream_until(&connection, || {
            let mut log = router.log.lock().unwrap();
            let clients = log.clients();
            let paths = connection.stats().active_paths;
            match killed {
                None if paths == 3 => {
                    log.dead.insert(clients[1]);
                    killed = Some(clients.len());
                    false
                }
                None => false,
                Some(before) => clients.len() > before && paths == 3,
            }
        })
        .await;
        connection.close(0, "done");
        router.check(|_| resumed);
    }
}

/// With several sockets, and with other ports of the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_quic_hops_between_ports() {
    let hop = async |resumed| {
        let hopping = |client: &mut ClientConfig, router: &Router| {
            client.sockets = 2;
            client.hop_interval_sec = 5;
            let ports = router.addresses.iter().map(|a| a.port().to_string());
            client.hop_ports = Some(ports.collect::<Vec<_>>().join(","));
        };
        let sni = ["hop.example", "hop-again.example"][usize::from(resumed)];
        let (router, connection) = routed(3, resumed, sni, hopping).await;
        stream_until(&connection, || {
            router.log.lock().unwrap().clients().len() >= 4 && connection.stats().active_paths == 2
        })
        .await;
        connection.close(0, "done");
        router.check(|_| resumed);
        let log = router.log.lock().unwrap();
        let used: HashSet<_> = log.seen.iter().map(|seen| seen.to).collect();
        assert!(used.len() >= 2);
    };
    tokio::join!(hop(false), hop(true));
}

/// If the first opening stays without an answer for two seconds, the client switches to a new
/// source port while keeping multi-socket, port hopping, and socket `protect` working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_quic_rotates_source_port_after_two_seconds_and_protects_sockets() {
    #[cfg(unix)]
    let protected_fds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    #[cfg(unix)]
    let _guard = {
        let count = Arc::clone(&protected_fds);
        calibox_transport::net::install_protection(Arc::new(move |_fd| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }))
        .ok()
    };

    let (server, mut client) = quic_configs("127.0.0.1:0".parse().unwrap());
    let listener = AdtpListener::bind(server).await.unwrap();
    let server_addr = listener.local_addr();
    tokio::spawn(echo_all(listener));

    let router = Router::new(server_addr, 2).await;
    // Blackhole the very first source port that touches the router so its opening gets no answer.
    let front_block = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let entry_addr = front_block.local_addr().unwrap();
    let first_blocked_port = Arc::new(Mutex::new(None::<u16>));
    let seen_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
    {
        let front = Arc::clone(&front_block);
        let target = router.addresses[1];
        let blocked = Arc::clone(&first_blocked_port);
        let ports = Arc::clone(&seen_ports);
        tokio::spawn(async move {
            let mut backs: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, src)) = front.recv_from(&mut buf).await {
                {
                    let mut p = ports.lock().unwrap();
                    if !p.contains(&src.port()) {
                        p.push(src.port());
                    }
                }
                let drop_port = *blocked.lock().unwrap().get_or_insert(src.port());
                if src.port() == drop_port {
                    continue;
                }
                if !backs.contains_key(&src) {
                    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    back.connect(target).await.unwrap();
                    backs.insert(src, Arc::clone(&back));
                    let front_back = Arc::clone(&front);
                    let back_rx = Arc::clone(&back);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        while let Ok(m) = back_rx.recv(&mut rbuf).await {
                            let _ = front_back.send_to(&rbuf[..m], src).await;
                        }
                    });
                }
                let _ = backs[&src].send(&buf[..n]).await;
            }
        });
    }

    client.server_addr = router.addresses[0];
    client.sni = Some("rotate-port.example".into());
    client.handshake_timeout_ms = 8000;
    client.sockets = 2;
    client.hop_interval_sec = 5;
    client.hop_ports = Some(format!(
        "{},{}",
        router.addresses[0].port(),
        entry_addr.port()
    ));

    let pool = AdtpClientPool::new(client).unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(15), pool.connect())
        .await
        .unwrap()
        .unwrap();

    let ports_after_open = seen_ports.lock().unwrap().clone();
    assert!(
        ports_after_open.len() >= 2,
        "expected port rotation after 2s unanswered opening, saw {ports_after_open:?}"
    );
    assert_eq!(
        Some(ports_after_open[0]),
        *first_blocked_port.lock().unwrap()
    );

    stream_until(&conn, || conn.stats().active_paths == 2).await;
    conn.close(0, "done");
    router.check(|_| false);

    #[cfg(unix)]
    if _guard.is_some() {
        assert!(protected_fds.load(std::sync::atomic::Ordering::Relaxed) >= 3);
    }
}
