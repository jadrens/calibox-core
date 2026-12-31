//! Connections with several sockets over emulated routes, in virtual time.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::{
    AdtpClientPool, AdtpConnection, AdtpListener, AdtpMode, AdtpPerf, CipherSuite, ClientConfig,
    PerfProfile, ServerConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

const PSK: [u8; 32] = [0x42; 32];
const MBIT: f64 = 125_000.0;

type Inbox = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

/// One direction of a route: a bounded queue before a bottleneck, then a delay.
struct Wire {
    bytes_per_s: f64,
    delay: Duration,
    queue: Duration,
    free_at: Mutex<Instant>,
    dead: AtomicBool,
    bytes: AtomicU64,
    pipe: mpsc::UnboundedSender<(Instant, Inbox, Vec<u8>, SocketAddr)>,
}

impl Wire {
    fn new(mbps: f64, delay_ms: u64) -> Arc<Self> {
        Self::with_queue(mbps, delay_ms, Duration::from_millis(100))
    }

    fn with_queue(mbps: f64, delay_ms: u64, queue: Duration) -> Arc<Self> {
        let (pipe, mut rx) = mpsc::unbounded_channel::<(Instant, Inbox, Vec<u8>, SocketAddr)>();
        tokio::spawn(async move {
            while let Some((at, to, pkt, from)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                let _ = to.send((pkt, from));
            }
        });
        Arc::new(Self {
            bytes_per_s: mbps * MBIT,
            delay: Duration::from_millis(delay_ms),
            queue,
            free_at: Mutex::new(Instant::now()),
            dead: AtomicBool::new(false),
            bytes: AtomicU64::new(0),
            pipe,
        })
    }

    fn send(&self, to: &Inbox, pkt: &[u8], from: SocketAddr) {
        if self.dead.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        let mut free_at = self.free_at.lock().unwrap();
        let start = (*free_at).max(now);
        if start - now > self.queue {
            return;
        }
        *free_at = start + Duration::from_secs_f64(pkt.len() as f64 / self.bytes_per_s);
        self.bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        let _ = self
            .pipe
            .send((*free_at + self.delay, to.clone(), pkt.to_vec(), from));
    }
}

struct Route {
    up: Arc<Wire>,
    down: Arc<Wire>,
}

impl Route {
    fn new(mbps: f64, delay_ms: u64) -> Self {
        Self {
            up: Wire::new(mbps, delay_ms),
            down: Wire::new(mbps, delay_ms),
        }
    }

    fn with_bdp_queue(mbps: f64, delay_ms: u64) -> Self {
        let q = Duration::from_millis(delay_ms * 2);
        Self {
            up: Wire::with_queue(mbps, delay_ms, q),
            down: Wire::with_queue(mbps, delay_ms, q),
        }
    }

    fn kill(&self) {
        self.up.dead.store(true, Ordering::Relaxed);
        self.down.dead.store(true, Ordering::Relaxed);
    }
}

/// A socket. The server's has a way back to every client it may answer.
struct Socket {
    local: SocketAddr,
    legs: Mutex<HashMap<SocketAddr, (Arc<Wire>, Inbox)>>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
}

impl Socket {
    fn new(local: SocketAddr) -> (Arc<Self>, Inbox) {
        let (tx, rx) = mpsc::unbounded_channel();
        let socket = Self {
            local,
            legs: Mutex::default(),
            rx: tokio::sync::Mutex::new(rx),
        };
        (Arc::new(socket), tx)
    }
}

impl PacketCarrier for Socket {
    fn max_inner_payload(&self, link_mtu: usize, _is_ipv6: bool) -> usize {
        link_mtu - 28
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            if let Some((wire, to)) = self.legs.lock().unwrap().get(&dst) {
                wire.send(to, packet, self.local);
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (pkt, from) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf[..pkt.len()].copy_from_slice(&pkt);
            Ok((pkt.len(), from))
        })
    }
}

/// Connect with `sockets` sockets, the nth of which goes over route n modulo their number.
async fn connect(
    mode: AdtpMode,
    routes: &Arc<Vec<Route>>,
    sockets: u8,
) -> (AdtpConnection, AdtpConnection) {
    connect_with_perf(mode, routes, sockets, AdtpPerf::default()).await
}

async fn connect_with_perf(
    mode: AdtpMode,
    routes: &Arc<Vec<Route>>,
    sockets: u8,
    perf: AdtpPerf,
) -> (AdtpConnection, AdtpConnection) {
    let server_addr: SocketAddr = "10.0.0.1:443".parse().unwrap();
    let (server, server_inbox) = Socket::new(server_addr);
    let listener = AdtpListener::with_carrier(
        ServerConfig {
            listen_addr: server_addr,
            psks: vec![PSK],
            cipher: CipherSuite::None,
            mode,
            perf,
            max_streams: 1024,
            ..Default::default()
        },
        server.clone(),
    )
    .unwrap();
    let routes = Arc::clone(routes);
    let opened = AtomicU64::new(0);
    let pool = AdtpClientPool::with_carrier_factory(
        ClientConfig {
            server_addr,
            psk: Some(PSK),
            cipher: CipherSuite::None,
            mode,
            sockets,
            perf,
            max_streams: 1024,
            ..Default::default()
        },
        Arc::new(move |_| {
            let n = opened.fetch_add(1, Ordering::Relaxed);
            let route = &routes[n as usize % routes.len()];
            let local = SocketAddr::from(([10, 0, 1, 1], 20_000 + n as u16));
            let (socket, inbox) = Socket::new(local);
            let up = (route.up.clone(), server_inbox.clone());
            socket.legs.lock().unwrap().insert(server_addr, up);
            let down = (route.down.clone(), inbox);
            server.legs.lock().unwrap().insert(local, down);
            Box::pin(async move { Ok(socket as Arc<dyn PacketCarrier>) })
        }),
    )
    .unwrap();
    let local = pool.connect().await.unwrap();
    let remote = listener.accept().await.unwrap();
    // Neither may go away before the connections do.
    tokio::spawn(async move {
        let _keep = (pool, listener);
        std::future::pending::<()>().await;
    });
    (local, remote)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// Send `len` bytes and return how long that took.
async fn transfer(from: &AdtpConnection, to: &AdtpConnection, len: usize) -> Duration {
    let data = pattern(len);
    let started = Instant::now();
    let send = async {
        let mut s = from.open_stream().await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
    };
    let receive = async {
        let mut s = to.accept_stream().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert!(got == data, "the data arrived damaged");
    };
    tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(send, receive)
    })
    .await
    .expect("transfer takes too long");
    started.elapsed()
}

#[tokio::test(start_paused = true)]
async fn separate_routes_add_up_in_both_directions() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        for down in [false, true] {
            let mut took = Vec::new();
            for sockets in [1, 2] {
                let routes = Arc::new(vec![Route::new(20.0, 20), Route::new(20.0, 20)]);
                let (local, remote) = connect(mode, &routes, sockets).await;
                let (from, to) = if down {
                    (&remote, &local)
                } else {
                    (&local, &remote)
                };
                took.push(transfer(from, to, 10_000_000).await.as_secs_f64());
            }
            assert!(
                took[1] < took[0] * 0.7,
                "{mode:?} down={down}: {took:?} s with 1 and 2 sockets"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn one_socket_opens_no_further_path() {
    let routes = Arc::new(vec![Route::new(20.0, 20), Route::new(20.0, 20)]);
    let (local, remote) = connect(AdtpMode::Fec, &routes, 1).await;
    transfer(&local, &remote, 1_000_000).await;
    assert_eq!(local.stats().active_paths, 1);
    assert!(local.stats().paths.is_empty() && remote.stats().paths.is_empty());
    assert_eq!(routes[1].up.bytes.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_dead_route_does_not_stop_the_transfer() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        for dying in [0, 1] {
            let routes = Arc::new(vec![Route::new(20.0, 20), Route::new(20.0, 20)]);
            let (local, remote) = connect(mode, &routes, 2).await;
            let killer = tokio::spawn({
                let routes = Arc::clone(&routes);
                async move {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    routes[dying].kill();
                }
            });
            let took = transfer(&local, &remote, 10_000_000).await;
            killer.await.unwrap();
            // 4 s over one route alone.
            assert!(
                took < Duration::from_secs(6),
                "{mode:?} route {dying}: {took:?}"
            );
        }
    }
}

/// Too little traffic to have many packets in flight.
#[tokio::test(start_paused = true)]
async fn a_dead_route_hardly_delays_small_messages() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        for dying in [0, 1] {
            let routes = Arc::new(vec![Route::new(20.0, 20), Route::new(20.0, 20)]);
            let (local, remote) = connect(mode, &routes, 2).await;
            let mut before = 0;
            for i in 0..40 {
                if i == 20 {
                    before = local.stats().path_switches;
                    routes[dying].kill();
                }
                let there = transfer(&local, &remote, 100).await;
                let back = transfer(&remote, &local, 100).await;
                let slowest = there.max(back);
                assert!(
                    slowest < Duration::from_millis(400),
                    "{mode:?} route {dying} message {i}: {slowest:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let stats = local.stats();
            assert!(stats.path_switches > before, "{mode:?} {dying}: {stats:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_burst_does_not_make_a_path_dead() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let routes = Arc::new(vec![Route::new(20.0, 20), Route::new(20.0, 20)]);
        let (local, remote) = connect(mode, &routes, 2).await;
        while local.stats().active_paths < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let switches = local.stats().path_switches;
        let up = &routes[1].up;
        let before = up.bytes.load(Ordering::Relaxed);
        up.dead.store(true, Ordering::Relaxed);
        let revive = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            up.dead.store(false, Ordering::Relaxed);
        };
        // So little that nothing new is left to send once the route works again.
        tokio::join!(transfer(&local, &remote, 200_000), revive);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            up.bytes.load(Ordering::Relaxed) > before,
            "{mode:?}: never probed"
        );
        let stats = local.stats();
        assert_eq!(stats.path_switches, switches, "{mode:?} {stats:?}");
        assert_eq!(stats.active_paths, 2);
    }
}

#[tokio::test(start_paused = true)]
async fn paths_behind_one_queue_leave_it_to_one_of_them() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let shared = Arc::new(vec![Route::new(20.0, 20)]);
        let (local, remote) = connect(mode, &shared, 3).await;
        transfer(&local, &remote, 40_000_000).await;
        let resting = local.stats().paths.iter().filter(|p| p.resting).count();
        assert_eq!(resting, 2, "{mode:?} {:?}", local.stats().paths);

        let apart = Arc::new((0..3).map(|_| Route::new(20.0, 20)).collect::<Vec<_>>());
        let (local, remote) = connect(mode, &apart, 3).await;
        transfer(&local, &remote, 120_000_000).await;
        let stats = local.stats();
        assert!(stats.paths.iter().all(|p| !p.resting), "{mode:?} {stats:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_replaced_route_carries_further_transfers() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let routes = Arc::new(vec![
            Route::new(20.0, 20),
            Route::new(20.0, 20),
            Route::new(20.0, 20),
        ]);
        let (local, remote) = connect(mode, &routes, 2).await;
        while local.stats().active_paths < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        transfer(&local, &remote, 4_000_000).await;
        transfer(&remote, &local, 4_000_000).await;
        assert!(routes[1].up.bytes.load(Ordering::Relaxed) > 1_000_000);
        assert!(routes[1].down.bytes.load(Ordering::Relaxed) > 1_000_000);

        // Two routes this alike may for a while pass for one queue. A path that rests because of
        // that is not watched. It is tested again after 10 s.
        let mut more = 0;
        while local.stats().paths.iter().any(|p| p.resting) {
            assert!(more < 60, "{mode:?}: a route of its own goes on resting");
            transfer(&local, &remote, 1_000_000).await;
            more += 1;
        }

        let switches = local.stats().path_switches;
        routes[1].kill();
        transfer(&local, &remote, 500_000).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while local.stats().active_paths < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("replacement route did not come up");
        assert!(local.stats().path_switches > switches);

        // Force traffic through the replaced path so its stripe continuity is exercised.
        routes[0].kill();
        transfer(&local, &remote, 1_000_000).await;
        transfer(&remote, &local, 1_000_000).await;
    }
}

#[tokio::test(start_paused = true)]
async fn overspeed_datagrams_stay_bounded_and_keep_newest() {
    use bytes::{BufMut, Bytes, BytesMut};

    let balanced_cap = AdtpPerf::default().conn_window;
    let low_mem_perf = AdtpPerf::from_profile(PerfProfile::LowMemory);
    let low_mem_cap = low_mem_perf.conn_window;

    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        // Fast path: all packets arrive.
        {
            let routes = Arc::new(vec![Route::new(40.0, 10)]);
            let (local, remote) = connect(mode, &routes, 1).await;
            let rx = tokio::spawn(async move {
                let mut got = 0usize;
                while let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(300), remote.recv_datagram()).await
                {
                    got += 1;
                    if got == 1000 {
                        break;
                    }
                }
                got
            });
            let payload = Bytes::from(vec![0x42; 1000]);
            for _ in 0..1000 {
                local.send_datagram(payload.clone()).unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let got = rx.await.unwrap();
            assert_eq!(got, 1000, "{mode:?}: fast path must deliver all datagrams");
            local.close(0, "done");
        }

        // Overspeed path: backlog and arrival delay stay bounded.
        {
            let routes = Arc::new(vec![Route::new(4.0, 20)]);
            let (local, remote) = connect(mode, &routes, 1).await;
            let epoch = Instant::now();
            let samples: Arc<Mutex<Vec<(u64, f64)>>> = Arc::new(Mutex::new(Vec::new()));
            let samples_rx = Arc::clone(&samples);
            let rx = tokio::spawn(async move {
                while let Ok(dg) = remote.recv_datagram().await {
                    if dg.len() >= 16 {
                        let sent_us = u64::from_be_bytes(dg[8..16].try_into().unwrap());
                        let now_us = epoch.elapsed().as_micros() as u64;
                        let delay_ms = now_us.saturating_sub(sent_us) as f64 / 1000.0;
                        samples_rx.lock().unwrap().push((now_us / 1000, delay_ms));
                    }
                }
            });

            let mut seq = 0u64;
            for _ in 0..6000u64 {
                for _ in 0..2 {
                    let sent_us = epoch.elapsed().as_micros() as u64;
                    let mut buf = BytesMut::with_capacity(1000);
                    buf.put_u64(seq);
                    buf.put_u64(sent_us);
                    buf.put_bytes(0x5a, 984);
                    local.send_datagram(buf.freeze()).unwrap();
                    seq += 1;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let wire_at_stop = routes[0].up.bytes.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(20)).await;
            let wire_after_stop = routes[0]
                .up
                .bytes
                .load(Ordering::Relaxed)
                .saturating_sub(wire_at_stop);

            let recorded = samples.lock().unwrap().clone();
            let late_arrivals = recorded
                .iter()
                .filter(|(at_ms, _)| (4500..=6000).contains(at_ms))
                .count();
            let max_delay_ms = recorded.iter().map(|(_, d)| *d).fold(0.0f64, f64::max);
            assert!(
                late_arrivals > 100,
                "{mode:?}: datagrams must keep flowing under overspeed load, got {late_arrivals}"
            );
            assert!(
                max_delay_ms <= 750.0,
                "{mode:?}: datagram arrival delay grew unboundedly to {max_delay_ms:.1} ms"
            );
            assert!(
                wire_after_stop <= 1_000_000,
                "{mode:?}: sender datagram queue accumulated {wire_after_stop} wire bytes after stop"
            );
            local.close(0, "done");
            rx.abort();
        }

        // Byte cap follows perf.conn_window and drops oldest first.
        for (perf, cap, total_pkts, min_keep) in [
            (AdtpPerf::default(), balanced_cap, 6000u64, 1800u64),
            (low_mem_perf, low_mem_cap, 2000u64, 900u64),
        ] {
            let routes = Arc::new(vec![Route::new(80.0, 10)]);
            let (local, remote) = connect_with_perf(mode, &routes, 1, perf).await;
            let rx = tokio::spawn(async move {
                let mut seqs = Vec::new();
                let mut bytes = 0usize;
                while let Ok(Ok(dg)) =
                    tokio::time::timeout(Duration::from_millis(400), remote.recv_datagram()).await
                {
                    let seq = u64::from_be_bytes(dg[0..8].try_into().unwrap());
                    bytes += dg.len();
                    seqs.push(seq);
                }
                (seqs, bytes)
            });

            for seq in 0..total_pkts {
                let mut buf = BytesMut::with_capacity(1000);
                buf.put_u64(seq);
                buf.put_bytes(0x3c, 992);
                local.send_datagram(buf.freeze()).unwrap();
            }
            let (seqs, received_bytes) = rx.await.unwrap();
            assert!(
                received_bytes <= cap,
                "{mode:?}: burst delivered {received_bytes} B > {cap} B cap"
            );
            assert!(
                received_bytes >= (cap * 3) / 4,
                "{mode:?}: burst delivered too little: {received_bytes} B (cap {cap})"
            );
            let min_seq = *seqs.iter().min().unwrap();
            let max_seq = *seqs.iter().max().unwrap();
            assert!(
                min_seq >= min_keep,
                "{mode:?}: oldest datagrams should be dropped first, got min_seq={min_seq}"
            );
            assert_eq!(
                max_seq,
                total_pkts - 1,
                "{mode:?}: newest datagram should be kept, got max_seq={max_seq}"
            );
            local.close(0, "done");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn handshake_and_refused_early_datagrams_stay_bounded() {
    use bytes::{BufMut, BytesMut};

    let max_queue_bytes = AdtpPerf::default().conn_window;
    let server_addr: SocketAddr = "10.0.0.1:443".parse().unwrap();

    for (mode, allow_zero_rtt) in [
        (AdtpMode::Fec, true),
        (AdtpMode::Retransmit, true),
        (AdtpMode::Fec, false),
        (AdtpMode::Retransmit, false),
    ] {
        let route = Route::new(200.0, 15);
        let (server, server_inbox) = Socket::new(server_addr);
        let listener = AdtpListener::with_carrier(
            ServerConfig {
                listen_addr: server_addr,
                psks: vec![PSK],
                cipher: CipherSuite::ChaCha20Poly1305,
                mode,
                allow_zero_rtt,
                ..Default::default()
            },
            server.clone(),
        )
        .unwrap();
        if allow_zero_rtt {
            tokio::time::sleep(Duration::from_secs(31)).await;
        }
        let up_wire = route.up.clone();
        let down_wire = route.down.clone();
        let server_sock = server.clone();
        let srv_in = server_inbox.clone();
        let opened = AtomicU64::new(0);
        let pool = AdtpClientPool::with_carrier_factory(
            ClientConfig {
                server_addr,
                psk: Some(PSK),
                cipher: CipherSuite::ChaCha20Poly1305,
                mode,
                send_earlydata: Some(true),
                ..Default::default()
            },
            Arc::new(move |_| {
                let n = opened.fetch_add(1, Ordering::Relaxed);
                let local = SocketAddr::from(([10, 0, 1, 1], 21_000 + n as u16));
                let (socket, inbox) = Socket::new(local);
                socket
                    .legs
                    .lock()
                    .unwrap()
                    .insert(server_addr, (up_wire.clone(), srv_in.clone()));
                server_sock
                    .legs
                    .lock()
                    .unwrap()
                    .insert(local, (down_wire.clone(), inbox));
                Box::pin(async move { Ok(socket as Arc<dyn PacketCarrier>) })
            }),
        )
        .unwrap();

        let accept_task = tokio::spawn(async move {
            let remote = listener.accept().await.unwrap();
            let mut seqs = Vec::new();
            let mut bytes = 0usize;
            while let Ok(Ok(dg)) =
                tokio::time::timeout(Duration::from_millis(400), remote.recv_datagram()).await
            {
                let seq = u64::from_be_bytes(dg[0..8].try_into().unwrap());
                bytes += dg.len();
                seqs.push(seq);
            }
            (seqs, bytes, remote, listener)
        });

        let conn = pool.get_connection().await.unwrap();
        if allow_zero_rtt {
            for seq in 0..6000u64 {
                let mut buf = BytesMut::with_capacity(1000);
                buf.put_u64(seq);
                buf.put_bytes(0x71, 992);
                conn.send_datagram(buf.freeze()).unwrap();
            }
        } else {
            for seq in 0..10u64 {
                let mut buf = BytesMut::with_capacity(1000);
                buf.put_u64(seq);
                buf.put_bytes(0x72, 992);
                conn.send_datagram(buf.freeze()).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            for seq in 10..4600u64 {
                let mut buf = BytesMut::with_capacity(1000);
                buf.put_u64(seq);
                buf.put_bytes(0x73, 992);
                conn.send_datagram(buf.freeze()).unwrap();
            }
        }

        let (seqs, received_bytes, remote, _listener) = accept_task.await.unwrap();
        let expected_last = if allow_zero_rtt { 5999 } else { 4599 };
        let min_expected = if allow_zero_rtt { 1800 } else { 400 };
        assert!(
            received_bytes <= max_queue_bytes,
            "{mode:?} allow_zero_rtt={allow_zero_rtt}: handshake delivered {received_bytes} B > {max_queue_bytes} B"
        );
        assert!(
            received_bytes >= (max_queue_bytes * 3) / 4,
            "{mode:?} allow_zero_rtt={allow_zero_rtt}: delivered too few bytes: {received_bytes}"
        );
        let min_seq = *seqs.iter().min().unwrap();
        let max_seq = *seqs.iter().max().unwrap();
        assert!(
            min_seq >= min_expected,
            "{mode:?} allow_zero_rtt={allow_zero_rtt}: oldest handshake/refused datagrams must be evicted, got min_seq={min_seq}"
        );
        assert_eq!(
            max_seq, expected_last,
            "{mode:?} allow_zero_rtt={allow_zero_rtt}: newest datagram must arrive, got max_seq={max_seq}"
        );
        conn.close(0, "done");
        remote.closed().await;
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_and_streams_make_mutual_progress() {
    use bytes::{BufMut, BytesMut};
    use std::sync::atomic::AtomicUsize;

    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        // 1,300 B datagram flood must not starve a concurrent stream.
        {
            let routes = Arc::new(vec![Route::new(4.0, 20)]);
            let (local, remote) = connect(mode, &routes, 1).await;
            let stop_flood = Arc::new(AtomicBool::new(false));
            let dgram_recv_count = Arc::new(AtomicUsize::new(0));

            let rx_dgram_conn = remote.clone();
            let dgram_cnt = Arc::clone(&dgram_recv_count);
            let rx_dgrams = tokio::spawn(async move {
                while rx_dgram_conn.recv_datagram().await.is_ok() {
                    dgram_cnt.fetch_add(1, Ordering::Relaxed);
                }
            });

            let flood_conn = local.clone();
            let stop_flag = Arc::clone(&stop_flood);
            let flooder = tokio::spawn(async move {
                let mut seq = 0u64;
                while !stop_flag.load(Ordering::Relaxed) {
                    for _ in 0..2 {
                        let mut b = BytesMut::with_capacity(1300);
                        b.put_u64(seq);
                        b.put_bytes(0xaa, 1292);
                        if flood_conn.send_datagram(b.freeze()).is_err() {
                            return;
                        }
                        seq += 1;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });

            tokio::time::sleep(Duration::from_millis(200)).await;
            let stream_data = pattern(300_000);
            let expected = stream_data.clone();
            let stream_check = async {
                let send = async {
                    let mut s = local.open_stream().await.unwrap();
                    s.write_all(&stream_data).await.unwrap();
                    s.shutdown().await.unwrap();
                };
                let recv = async {
                    let mut s = remote.accept_stream().await.unwrap();
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).await.unwrap();
                    assert_eq!(got, expected);
                };
                tokio::join!(send, recv);
            };
            tokio::time::timeout(Duration::from_secs(10), stream_check)
                .await
                .unwrap_or_else(|_| {
                    panic!("{mode:?}: reliable stream stalled under full datagram queue")
                });
            stop_flood.store(true, Ordering::Relaxed);
            flooder.await.unwrap();
            assert!(
                dgram_recv_count.load(Ordering::Relaxed) > 50,
                "{mode:?}: datagrams must also arrive during stream transfer"
            );
            local.close(0, "done");
            rx_dgrams.abort();
        }

        // Saturated stream must not starve datagrams.
        {
            let routes = Arc::new(vec![Route::new(4.0, 20)]);
            let (local, remote) = connect(mode, &routes, 1).await;
            let epoch = Instant::now();
            let bulk = pattern(1_500_000);
            let expected = bulk.clone();

            let stream_send_conn = local.clone();
            let stream_send = tokio::spawn(async move {
                let mut s = stream_send_conn.open_stream().await.unwrap();
                s.write_all(&bulk).await.unwrap();
                s.shutdown().await.unwrap();
            });
            let stream_recv_conn = remote.clone();
            let stream_recv = tokio::spawn(async move {
                let mut s = stream_recv_conn.accept_stream().await.unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected);
            });

            let mid_dgrams = Arc::new(Mutex::new(Vec::<f64>::new()));
            let mid_dgrams_rx = Arc::clone(&mid_dgrams);
            let dgram_rx_conn = remote.clone();
            let dgram_rx = tokio::spawn(async move {
                while let Ok(dg) = dgram_rx_conn.recv_datagram().await {
                    let sent_us = u64::from_be_bytes(dg[0..8].try_into().unwrap());
                    let now_us = epoch.elapsed().as_micros() as u64;
                    if now_us <= 1_300_000 {
                        mid_dgrams_rx
                            .lock()
                            .unwrap()
                            .push(now_us.saturating_sub(sent_us) as f64 / 1000.0);
                    }
                }
            });

            for _ in 0..50 {
                let sent_us = epoch.elapsed().as_micros() as u64;
                let mut b = BytesMut::with_capacity(800);
                b.put_u64(sent_us);
                b.put_bytes(0x55, 792);
                local.send_datagram(b.freeze()).unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(
                !stream_recv.is_finished(),
                "{mode:?}: bulk stream finished before mid-transfer datagram check"
            );
            let delays = mid_dgrams.lock().unwrap().clone();
            assert!(
                delays.len() >= 35,
                "{mode:?}: datagrams starved behind bulk stream, only {} arrived mid-transfer",
                delays.len()
            );
            let max_d = delays.iter().copied().fold(0.0f64, f64::max);
            assert!(
                max_d <= 750.0,
                "{mode:?}: datagram delayed {max_d:.1} ms behind bulk stream"
            );

            tokio::time::timeout(Duration::from_secs(10), async {
                stream_send.await.unwrap();
                stream_recv.await.unwrap();
            })
            .await
            .expect("bulk stream should finish");
            local.close(0, "done");
            dgram_rx.abort();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_keep_priority_over_bulk_stream() {
    use bytes::{BufMut, BytesMut};
    use std::sync::atomic::AtomicUsize;

    const TOTAL_DGRAMS: u64 = 6819;
    const PKT_LEN: usize = 1100;

    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let routes = Arc::new(vec![Route::with_bdp_queue(10.0, 25)]);
        let (local, remote) = connect(mode, &routes, 1).await;

        let stop_stream = Arc::new(AtomicBool::new(false));
        let stream_rx_bytes = Arc::new(AtomicUsize::new(0));
        let stop_writer = Arc::clone(&stop_stream);
        let writer_conn = local.clone();
        let stream_writer = tokio::spawn(async move {
            let mut s = writer_conn.open_stream().await.unwrap();
            let chunk = vec![0x42u8; 32 * 1024];
            while !stop_writer.load(Ordering::Relaxed) {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let _ = s.shutdown().await;
        });

        let reader_conn = remote.clone();
        let rx_bytes = Arc::clone(&stream_rx_bytes);
        let stream_reader = tokio::spawn(async move {
            let mut s = reader_conn.accept_stream().await.unwrap();
            let mut buf = vec![0u8; 32 * 1024];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                rx_bytes.fetch_add(n, Ordering::Relaxed);
            }
        });

        let epoch = Instant::now();
        let dgram_rx_conn = remote.clone();
        let dgram_rx = tokio::spawn(async move {
            let mut delays = Vec::new();
            while let Ok(Ok(dg)) =
                tokio::time::timeout(Duration::from_millis(800), dgram_rx_conn.recv_datagram())
                    .await
            {
                let sent_us = u64::from_be_bytes(dg[8..16].try_into().unwrap());
                let now_us = epoch.elapsed().as_micros() as u64;
                delays.push((now_us, now_us.saturating_sub(sent_us) as f64 / 1000.0));
            }
            delays
        });

        for i in 0..TOTAL_DGRAMS {
            let at = epoch + Duration::from_nanos(i * (PKT_LEN as u64 * 8 * 1_000) / 6);
            tokio::time::sleep_until(at).await;
            let sent_us = epoch.elapsed().as_micros() as u64;
            let mut b = BytesMut::with_capacity(PKT_LEN);
            b.put_u64(i);
            b.put_u64(sent_us);
            b.put_bytes(0x33, PKT_LEN - 16);
            local.send_datagram(b.freeze()).unwrap();
        }

        stop_stream.store(true, Ordering::Relaxed);
        let delays = dgram_rx.await.unwrap();
        let delivered = delays.len();
        let tail_start = delays.len().saturating_sub(1000);
        let mut tail: Vec<f64> = delays[tail_start..].iter().map(|(_, d)| *d).collect();
        tail.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let tail_median = tail.get(tail.len() / 2).copied().unwrap_or(0.0);

        assert!(
            delivered >= 6750,
            "{mode:?}: expected >= 6750/{TOTAL_DGRAMS} datagrams alongside bulk stream, got {delivered} (tail_median={tail_median:.1} ms)"
        );
        assert!(
            tail_median <= 140.0,
            "{mode:?}: datagram tail median delay too high alongside bulk stream: {tail_median:.1} ms (delivered={delivered})"
        );
        assert!(
            stream_rx_bytes.load(Ordering::Relaxed) >= 1_500_000,
            "{mode:?}: bulk stream made too little progress"
        );

        local.close(0, "done");
        stream_writer.abort();
        stream_reader.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn long_rtt_startup_does_not_drop_normal_rate_datagrams() {
    use bytes::{BufMut, BytesMut};

    const TOTAL_DGRAMS: u64 = 5682;
    const PKT_LEN: usize = 1100;

    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let routes = Arc::new(vec![Route::with_bdp_queue(50.0, 300)]);
        let (local, remote) = connect(mode, &routes, 1).await;
        let epoch = Instant::now();

        let rx = tokio::spawn(async move {
            let mut got = 0u64;
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(1500), remote.recv_datagram()).await
            {
                got += 1;
                if got == TOTAL_DGRAMS {
                    break;
                }
            }
            got
        });

        for i in 0..TOTAL_DGRAMS {
            let at = epoch + Duration::from_nanos(i * (PKT_LEN as u64 * 8 * 1_000) / 5);
            tokio::time::sleep_until(at).await;
            let mut b = BytesMut::with_capacity(PKT_LEN);
            b.put_u64(i);
            b.put_bytes(0x7a, PKT_LEN - 8);
            local.send_datagram(b.freeze()).unwrap();
        }

        let got = rx.await.unwrap();
        assert_eq!(
            got,
            TOTAL_DGRAMS,
            "{mode:?}: 5 Mbps over 50 Mbps / 600 ms RTT dropped {} packets",
            TOTAL_DGRAMS - got
        );
        local.close(0, "done");
    }
}

#[tokio::test(start_paused = true)]
async fn refused_early_datagrams_survive_slow_handshake() {
    use bytes::{BufMut, BytesMut};

    let server_addr: SocketAddr = "10.0.0.1:443".parse().unwrap();
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let route = Route::with_bdp_queue(20.0, 350);
        let (server, server_inbox) = Socket::new(server_addr);
        let listener = AdtpListener::with_carrier(
            ServerConfig {
                listen_addr: server_addr,
                psks: vec![PSK],
                cipher: CipherSuite::ChaCha20Poly1305,
                mode,
                allow_zero_rtt: false,
                ..Default::default()
            },
            server.clone(),
        )
        .unwrap();

        let up_wire = route.up.clone();
        let down_wire = route.down.clone();
        let server_sock = server.clone();
        let srv_in = server_inbox.clone();
        let opened = AtomicU64::new(0);
        let pool = AdtpClientPool::with_carrier_factory(
            ClientConfig {
                server_addr,
                psk: Some(PSK),
                cipher: CipherSuite::ChaCha20Poly1305,
                mode,
                send_earlydata: Some(true),
                ..Default::default()
            },
            Arc::new(move |_| {
                let n = opened.fetch_add(1, Ordering::Relaxed);
                let local = SocketAddr::from(([10, 0, 1, 1], 22_000 + n as u16));
                let (socket, inbox) = Socket::new(local);
                socket
                    .legs
                    .lock()
                    .unwrap()
                    .insert(server_addr, (up_wire.clone(), srv_in.clone()));
                server_sock
                    .legs
                    .lock()
                    .unwrap()
                    .insert(local, (down_wire.clone(), inbox));
                Box::pin(async move { Ok(socket as Arc<dyn PacketCarrier>) })
            }),
        )
        .unwrap();

        let accept_task = tokio::spawn(async move {
            let remote = listener.accept().await.unwrap();
            let mut seqs = Vec::new();
            while let Ok(Ok(dg)) =
                tokio::time::timeout(Duration::from_millis(1000), remote.recv_datagram()).await
            {
                seqs.push(u64::from_be_bytes(dg[0..8].try_into().unwrap()));
                if seqs.len() == 15 {
                    break;
                }
            }
            (seqs, remote, listener)
        });

        let conn = pool.get_connection().await.unwrap();
        for seq in 0..15u64 {
            let mut b = BytesMut::with_capacity(64);
            b.put_u64(seq);
            b.put_bytes(0x51, 56);
            conn.send_datagram(b.freeze()).unwrap();
        }

        let (mut seqs, remote, _listener) = accept_task.await.unwrap();
        seqs.sort_unstable();
        assert_eq!(
            seqs,
            (0..15u64).collect::<Vec<_>>(),
            "{mode:?}: refused and queued datagrams must survive >500 ms handshake"
        );
        conn.close(0, "done");
        remote.closed().await;
    }
}
