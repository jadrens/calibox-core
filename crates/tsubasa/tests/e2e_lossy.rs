// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Lossy-link experiment and UDP loopback E2E tests for `calibox-tsubasa`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_transport::udp::Association;
use calibox_transport::{Flow, Handler, Stream};
use calibox_tsubasa::cc::{Ack, Estimator};
use calibox_tsubasa::stream::{Config as StreamConfig, StreamConn};
use calibox_tsubasa::{Inbound, Outbound, Proxy, prepare_with_interface};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Simple deterministic xorshift64 PRNG so lossy-link runs are reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
}

struct SimPipe {
    tx: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
    wire_bytes: Arc<AtomicU64>,
    dropped_pkts: Arc<AtomicU64>,
}

fn spawn_sim_direction(
    est_rx_side: Arc<Estimator>,
    est_tx_side: Arc<Estimator>,
    target: Arc<tokio::sync::OnceCell<Arc<StreamConn>>>,
    one_way_delay: Duration,
    loss_prob: f64,
    seed: u64,
) -> (SimPipe, Arc<AtomicU64>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let wire_bytes = Arc::new(AtomicU64::new(0));
    let dropped_pkts = Arc::new(AtomicU64::new(0));
    let delivered_bytes = Arc::new(AtomicU64::new(0));

    let wb = wire_bytes.clone();
    let dp = dropped_pkts.clone();
    let db = delivered_bytes.clone();

    tokio::spawn(async move {
        let mut rng = Rng::new(seed);
        let epoch = Instant::now();
        let mut rx_pkts = 0u64;
        let mut rx_bytes = 0u64;
        let mut send_ctr = 0u64;
        let mut last_ack_at = Instant::now();
        let overhead = 40usize; // simulated tunnel+UDP header overhead

        while let Some((send_time, pkt)) = rx.recv().await {
            send_ctr += 1;
            let pkt_wire = pkt.len() + overhead;
            wb.fetch_add(pkt_wire as u64, Ordering::Relaxed);
            est_tx_side.on_send(send_ctr, pkt_wire, pkt.len() <= 32, send_time);

            if rng.next_f64() < loss_prob {
                dp.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let deliver_at = send_time + one_way_delay;
            let now = Instant::now();
            if deliver_at > now {
                tokio::time::sleep(deliver_at - now).await;
            }
            rx_pkts += 1;
            rx_bytes += pkt_wire as u64;
            db.fetch_add(pkt_wire as u64, Ordering::Relaxed);

            let recv_at = Instant::now().saturating_duration_since(epoch);
            let _ = est_rx_side; // receiver estimator unused directly
            if let Some(conn) = target.get() {
                conn.receive(&pkt);
            }
            // Synthesize path ACK report back to sender immediately (delayed by one_way_delay).
            let ack_est = est_tx_side.clone();
            let ack = Ack {
                ctr: send_ctr,
                number: send_ctr,
                packets: rx_pkts,
                bytes: rx_bytes,
                recv_at,
                hold: Duration::ZERO,
            };
            let need_fast = rx_pkts <= 16 || last_ack_at.elapsed() >= Duration::from_millis(2);
            if need_fast {
                last_ack_at = Instant::now();
                let target_rev = one_way_delay;
                tokio::spawn(async move {
                    tokio::time::sleep(target_rev).await;
                    ack_est.on_ack(ack, Instant::now());
                });
            }
        }
    });

    (
        SimPipe {
            tx,
            wire_bytes,
            dropped_pkts,
        },
        delivered_bytes,
    )
}

async fn run_lossy_transfer(loss_prob: f64, one_way_delay: Duration, payload_bytes: usize) {
    let client_est = Arc::new(Estimator::new());
    let server_est = Arc::new(Estimator::new());
    let client_cell: Arc<tokio::sync::OnceCell<Arc<StreamConn>>> =
        Arc::new(tokio::sync::OnceCell::new());
    let server_cell: Arc<tokio::sync::OnceCell<Arc<StreamConn>>> =
        Arc::new(tokio::sync::OnceCell::new());

    let seed_base = ((loss_prob * 1000.0) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE;
    let (c2s, _) = spawn_sim_direction(
        server_est.clone(),
        client_est.clone(),
        server_cell.clone(),
        one_way_delay,
        loss_prob,
        seed_base ^ 1,
    );
    let (s2c, _) = spawn_sim_direction(
        client_est.clone(),
        server_est.clone(),
        client_cell.clone(),
        one_way_delay,
        loss_prob,
        seed_base ^ 2,
    );

    let c2s_tx = c2s.tx.clone();
    let client_est_cb = client_est.clone();
    let client = StreamConn::new(StreamConfig {
        client: true,
        send: Arc::new(move |pkt, _filler| {
            let _ = c2s_tx.send((Instant::now(), pkt.to_vec()));
            Ok(())
        }),
        overhead: 40,
        path: Arc::new(move || client_est_cb.clone()),
        reporting: None,
        max_packet: Arc::new(|| 1200),
        stream_window: 0,
        conn_window: 0,
        send_buffer: 0,
        max_ack_delay: Duration::from_millis(5),
        max_streams: 128,
        reserve: None,
        tail_repair: true,
        idle_timeout: Duration::from_secs(30),
        keepalive: Duration::from_secs(10),
        resume: None,
    });
    let _ = client_cell.set(client.clone());

    let s2c_tx = s2c.tx.clone();
    let server_est_cb = server_est.clone();
    let server = StreamConn::new(StreamConfig {
        client: false,
        send: Arc::new(move |pkt, _filler| {
            let _ = s2c_tx.send((Instant::now(), pkt.to_vec()));
            Ok(())
        }),
        overhead: 40,
        path: Arc::new(move || server_est_cb.clone()),
        reporting: None,
        max_packet: Arc::new(|| 1200),
        stream_window: 0,
        conn_window: 0,
        send_buffer: 0,
        max_ack_delay: Duration::from_millis(5),
        max_streams: 128,
        reserve: None,
        tail_repair: true,
        idle_timeout: Duration::from_secs(30),
        keepalive: Duration::from_secs(10),
        resume: None,
    });
    let _ = server_cell.set(server.clone());

    let expected: Vec<u8> = (0..payload_bytes)
        .map(|i| ((i * 131 + i / 257) & 0xFF) as u8)
        .collect();
    let expected_s = expected.clone();

    let server_task = tokio::spawn(async move {
        let mut s = server.accept().await.expect("server accept");
        let mut sink = Vec::new();
        s.read_to_end(&mut sink).await.expect("server read_to_end");
        assert_eq!(sink.len(), expected_s.len(), "byte count mismatch");
        assert!(sink == expected_s, "payload corrupted");
        server.stats()
    });

    let start = Instant::now();
    let mut cs = client.open("bench.local:443".into()).await.expect("open");
    cs.write_all(&expected).await.expect("write_all");
    cs.shutdown().await.expect("shutdown");

    let s_stats = tokio::time::timeout(Duration::from_secs(30), server_task)
        .await
        .expect("lossy transfer timed out")
        .expect("server task panicked");
    let elapsed = start.elapsed();
    let c_stats = client.stats();

    let wire = c2s.wire_bytes.load(Ordering::Relaxed);
    let overhead_ratio = wire as f64 / payload_bytes as f64;
    let mbps = (payload_bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
    println!(
        "[loss={:4.0}% rtt={:?}] payload={}B elapsed={:.0}ms goodput={:.2}Mbps wire_ratio={:.2}x repairs_sent={} rebuilt={} dropped_c2s={} lost_est={:.3}",
        loss_prob * 100.0,
        one_way_delay * 2,
        payload_bytes,
        elapsed.as_secs_f64() * 1000.0,
        mbps,
        overhead_ratio,
        c_stats.repairs_sent,
        s_stats.rebuilt_packets,
        c2s.dropped_pkts.load(Ordering::Relaxed),
        c_stats.packet_loss,
    );

    client.close();
}

#[tokio::test]
async fn lossy_link_0_10_20_30_percent() {
    let payload = 512 * 1024;
    for loss in [0.0, 0.10, 0.20, 0.30] {
        run_lossy_transfer(loss, Duration::from_millis(20), payload).await;
    }
}

/// Picks a UDP port outside the Linux ephemeral range (32768..60999) so parallel tests
/// do not race on port reuse before the server binds it.
fn pick_udp_port() -> SocketAddr {
    static NEXT: std::sync::LazyLock<AtomicU64> =
        std::sync::LazyLock::new(|| AtomicU64::new((std::process::id() as u64).wrapping_mul(97)));
    loop {
        let port = 10_000 + (NEXT.fetch_add(1, Ordering::Relaxed) % 22_000) as u16;
        if let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return sock.local_addr().unwrap();
        }
    }
}

#[tokio::test]
async fn lossy_link_stream_fairness_with_paused_reader() {
    let loss_prob = 0.10;
    let one_way_delay = Duration::from_millis(20);
    let client_est = Arc::new(Estimator::new());
    let server_est = Arc::new(Estimator::new());
    let client_cell: Arc<tokio::sync::OnceCell<Arc<StreamConn>>> =
        Arc::new(tokio::sync::OnceCell::new());
    let server_cell: Arc<tokio::sync::OnceCell<Arc<StreamConn>>> =
        Arc::new(tokio::sync::OnceCell::new());

    let (c2s, _) = spawn_sim_direction(
        server_est.clone(),
        client_est.clone(),
        server_cell.clone(),
        one_way_delay,
        loss_prob,
        0x000F_00D1,
    );
    let (s2c, _) = spawn_sim_direction(
        client_est.clone(),
        server_est.clone(),
        client_cell.clone(),
        one_way_delay,
        loss_prob,
        0x000F_00D2,
    );

    let c2s_tx = c2s.tx.clone();
    let ce = client_est.clone();
    let client = StreamConn::new(StreamConfig {
        client: true,
        send: Arc::new(move |pkt, _| {
            let _ = c2s_tx.send((Instant::now(), pkt.to_vec()));
            Ok(())
        }),
        overhead: 40,
        path: Arc::new(move || ce.clone()),
        reporting: None,
        max_packet: Arc::new(|| 1200),
        stream_window: 0,
        conn_window: 512 * 1024, // tight conn window to exercise fairness guard
        send_buffer: 0,
        max_ack_delay: Duration::from_millis(5),
        max_streams: 128,
        reserve: None,
        tail_repair: true,
        idle_timeout: Duration::from_secs(30),
        keepalive: Duration::from_secs(10),
        resume: None,
    });
    let _ = client_cell.set(client.clone());

    let s2c_tx = s2c.tx.clone();
    let se = server_est.clone();
    let server = StreamConn::new(StreamConfig {
        client: false,
        send: Arc::new(move |pkt, _| {
            let _ = s2c_tx.send((Instant::now(), pkt.to_vec()));
            Ok(())
        }),
        overhead: 40,
        path: Arc::new(move || se.clone()),
        reporting: None,
        max_packet: Arc::new(|| 1200),
        stream_window: 0,
        conn_window: 512 * 1024,
        send_buffer: 0,
        max_ack_delay: Duration::from_millis(5),
        max_streams: 128,
        reserve: None,
        tail_repair: true,
        idle_timeout: Duration::from_secs(30),
        keepalive: Duration::from_secs(10),
        resume: None,
    });
    let _ = server_cell.set(server.clone());

    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i & 0xFF) as u8).collect();
    let expected = payload.clone();
    let server_task = tokio::spawn(async move {
        // Under loss, OPEN("active.local:80") can arrive before OPEN("paused.local:80").
        let mut paused = Vec::new();
        let mut active_done = false;
        while !active_done {
            let mut s = server.accept().await.expect("accept stream");
            if s.addr() == "active.local:80" {
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).await.expect("read active");
                assert_eq!(buf, expected);
                active_done = true;
            } else {
                paused.push(s);
            }
        }
        drop(paused);
    });

    let mut paused = client.open("paused.local:80".into()).await.expect("open paused");
    let _ = paused.write_all(&vec![0xAA; 128 * 1024]).await;
    let mut active = client.open("active.local:80".into()).await.expect("open active");
    active.write_all(&payload).await.expect("write active");
    active.shutdown().await.expect("shutdown active");

    tokio::time::timeout(Duration::from_secs(15), server_task)
        .await
        .expect("active stream starved by paused stream")
        .expect("server task panicked");
    client.close();
}

struct LoopbackHandler {
    udp_echo_addr: SocketAddr,
}

#[async_trait]
impl Handler for LoopbackHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = format!("{}:{}", flow.host, flow.port);
        let stream = tokio::net::TcpStream::connect(&addr).await?;
        Ok(Box::new(stream))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        sock.connect(self.udp_echo_addr).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(sock))))
    }
}

async fn run_udp_loopback(obfs: bool) {
    // Local TCP echo server with half-close support.
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_echo.local_addr().unwrap();
    let tcp_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp_echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });

    // Local UDP echo server.
    let udp_echo = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_addr = udp_echo.local_addr().unwrap();
    let udp_srv = {
        let sock = udp_echo.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        })
    };

    // Pick a free UDP port outside the ephemeral range for tsubasa server.
    let listen_addr = pick_udp_port();

    let inbound = Inbound {
        password: Some("test-secret-password".into()),
        users: Vec::new(),
        obfs,
        tail_repair: true,
        enable_udp: true,
        max_rate: None,
        conn_window: None,
        stream_window: None,
        idle_timeout: Some(30),
    };
    let handler: Arc<dyn Handler> = Arc::new(LoopbackHandler {
        udp_echo_addr: udp_addr,
    });
    let srv_fut = prepare_with_interface(listen_addr, "tsubasa-in".into(), inbound, None, handler)
        .expect("server prepare");
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "test-secret-password".into(),
        obfs,
        tail_repair: true,
        enable_udp: true,
        max_rate: None,
        conn_window: None,
        stream_window: None,
        idle_timeout: Some(30),
    };
    let outbound = Arc::new(Outbound::new(proxy).expect("outbound new"));

    // 1. Concurrent TCP echo streams with half-close.
    let mut joins = Vec::new();
    for i in 0..4usize {
        let out = outbound.clone();
        joins.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..(128 * 1024))
                .map(|j| ((j + i * 37) & 0xFF) as u8)
                .collect();
            let flow = Flow {
                user: None,
                inbound: "test".into(),
                source: "127.0.0.1:12345".parse().unwrap(),
                host: tcp_addr.ip().to_string(),
                port: tcp_addr.port(),
                ingress: Default::default(),
            };
            let mut s = out.connect(flow).await.expect("connect");
            s.write_all(&payload).await.expect("write");
            s.shutdown().await.expect("half-close");
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.expect("read_to_end");
            assert_eq!(resp, payload, "stream {i} echo mismatch (obfs={obfs})");
        }));
    }
    for j in joins {
        tokio::time::timeout(Duration::from_secs(15), j)
            .await
            .expect("tcp echo timed out")
            .expect("tcp echo task failed");
    }

    // 2. UDP datagram echo.
    let udp_flow = Flow {
        user: None,
        inbound: "test".into(),
        source: "127.0.0.1:12346".parse().unwrap(),
        host: udp_addr.ip().to_string(),
        port: udp_addr.port(),
        ingress: Default::default(),
    };
    let mut assoc = outbound
        .associate(udp_flow)
        .await
        .expect("associate")
        .expect("udp enabled");
    let msg = b"hello-tsubasa-udp-datagram".to_vec();
    assoc.send(msg.clone()).await.expect("udp send");
    let echoed = tokio::time::timeout(Duration::from_secs(5), assoc.recv())
        .await
        .expect("udp recv timed out")
        .expect("udp recv ok");
    assert_eq!(echoed, msg, "udp echo mismatch (obfs={obfs})");

    // 3. Ensure handler rejects bogus flow cleanly via reset (no hang).
    let bad_flow = Flow {
        user: None,
        inbound: "test".into(),
        source: "127.0.0.1:12347".parse().unwrap(),
        host: "127.0.0.1".into(),
        port: 1, // likely closed
        ingress: Default::default(),
    };
    let bad_res = tokio::time::timeout(Duration::from_secs(5), async {
        let mut s = outbound.connect(bad_flow).await?;
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await?;
        if n == 0 {
            bail!("eof");
        }
        Ok(())
    })
    .await;
    assert!(bad_res.is_ok(), "bad target flow should fail promptly");

    srv_task.abort();
    tcp_srv.abort();
    udp_srv.abort();
}

#[tokio::test]
async fn udp_loopback_plain_and_obfs() {
    run_udp_loopback(false).await;
    run_udp_loopback(true).await;
}
