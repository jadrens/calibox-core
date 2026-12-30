//! Connections with several sockets over emulated routes, in virtual time.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::{
    AdtpClientPool, AdtpConnection, AdtpListener, AdtpMode, CipherSuite, ClientConfig, ServerConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

const PSK: [u8; 32] = [0x42; 32];
const MBIT: f64 = 125_000.0;

type Inbox = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

/// One direction of a route: a queue of up to 100 ms before a bottleneck, then a delay.
struct Wire {
    bytes_per_s: f64,
    delay: Duration,
    free_at: Mutex<Instant>,
    dead: AtomicBool,
    bytes: AtomicU64,
    pipe: mpsc::UnboundedSender<(Instant, Inbox, Vec<u8>, SocketAddr)>,
}

impl Wire {
    fn new(mbps: f64, delay_ms: u64) -> Arc<Self> {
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
        if start - now > Duration::from_millis(100) {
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
    let server_addr: SocketAddr = "10.0.0.1:443".parse().unwrap();
    let (server, server_inbox) = Socket::new(server_addr);
    let listener = AdtpListener::with_carrier(
        ServerConfig {
            listen_addr: server_addr,
            psks: vec![PSK],
            cipher: CipherSuite::None,
            mode,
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
