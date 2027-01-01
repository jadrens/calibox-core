// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! End-to-end tests covering every user-space `tsubasa` setting in `calibox-tsubasa`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::udp::Association;
use calibox_transport::{Flow, Handler, Origin, Stream};
use calibox_tsubasa::{
    Inbound, LookMode, ObfsPrefix, Outbound, Proxy, Transport, prepare_with_interface, sizing,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn pick_udp_port() -> SocketAddr {
    static NEXT: std::sync::LazyLock<AtomicU64> = std::sync::LazyLock::new(|| {
        AtomicU64::new((std::process::id() as u64).wrapping_mul(173) + 500)
    });
    loop {
        let port = 10_000 + (NEXT.fetch_add(1, Ordering::Relaxed) % 22_000) as u16;
        if let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return sock.local_addr().unwrap();
        }
    }
}

fn pick_udp_port_range(len: usize) -> (SocketAddr, String) {
    static NEXT: std::sync::LazyLock<AtomicU64> = std::sync::LazyLock::new(|| {
        AtomicU64::new((std::process::id() as u64).wrapping_mul(211) + 1200)
    });
    'outer: loop {
        let start = 10_000 + (NEXT.fetch_add(len as u64, Ordering::Relaxed) % 20_000) as u16;
        let mut socks = Vec::with_capacity(len);
        for offset in 0..len as u16 {
            match std::net::UdpSocket::bind(("127.0.0.1", start + offset)) {
                Ok(s) => socks.push(s),
                Err(_) => continue 'outer,
            }
        }
        let first = socks[0].local_addr().unwrap();
        let range = format!("{}-{}", start + 1, start + (len as u16 - 1));
        return (first, range);
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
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
    (addr, task)
}

async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, task)
}

struct EchoHandler {
    udp_echo: Option<SocketAddr>,
}

#[async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let s = tokio::net::TcpStream::connect(flow.target.to_string()).await?;
        Ok(Box::new(s))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        let Some(target) = self.udp_echo else {
            return Ok(None);
        };
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        sock.connect(target).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(sock))))
    }
}

fn make_flow(addr: SocketAddr) -> Flow {
    Flow::new(
        addr,
        Origin::new("feat-test", "127.0.0.1:22222".parse().unwrap()),
    )
}

async fn echo_check(outbound: &Outbound, tcp_addr: SocketAddr, size: usize) {
    let payload: Vec<u8> = (0..size)
        .map(|i| ((i * 97 + i / 13) & 0xFF) as u8)
        .collect();
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        let mut s = outbound
            .connect(make_flow(tcp_addr))
            .await
            .expect("connect");
        s.write_all(&payload).await.expect("write_all");
        s.shutdown().await.expect("shutdown");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read_to_end");
        buf
    })
    .await
    .expect("echo timed out");
    assert_eq!(got.len(), payload.len(), "length mismatch");
    assert!(got == payload, "payload mismatch");
}

#[tokio::test]
async fn pq_two_step_loopback_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    for obfs in [false, true] {
        let listen_addr = pick_udp_port();
        let inbound = Inbound {
            password: Some("pq-test-pw".into()),
            obfs,
            pq: true,
            idle_timeout: Some(30),
            ..Default::default()
        };
        let srv_fut = prepare_with_interface(
            listen_addr,
            "pq-in".into(),
            inbound,
            None,
            Arc::new(EchoHandler { udp_echo: None }),
        )
        .unwrap();
        let srv_task = tokio::spawn(srv_fut);

        let proxy = Proxy {
            server: "127.0.0.1".into(),
            port: listen_addr.port(),
            password: "pq-test-pw".into(),
            obfs,
            pq: true,
            idle_timeout: Some(30),
            ..Default::default()
        };
        let outbound = Outbound::new(proxy).unwrap();
        echo_check(&outbound, tcp_addr, 128 * 1024).await;
        assert!(
            outbound.is_pq_upgraded(),
            "expected PQ upgrade (obfs={obfs})"
        );
        srv_task.abort();
    }
    tcp_task.abort();
}

#[tokio::test]
async fn look_quic_loopback_and_probe_fallback_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let (udp_addr, udp_task) = spawn_udp_echo().await;
    let (site_addr, site_task) = spawn_udp_echo().await;
    let listen_addr = pick_udp_port();

    let inbound = Inbound {
        password: Some("quic-mimic-pw".into()),
        look: LookMode::Quic,
        look_site: Some(site_addr.to_string()),
        allow_udp: true,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "mimic-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler {
            udp_echo: Some(udp_addr),
        }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    // Stranger probe must be relayed to look_site and answered back.
    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let probe_msg = b"hello-stranger-probe-payload-1234567890";
    stranger.send_to(probe_msg, listen_addr).await.unwrap();
    let mut rbuf = [0u8; 256];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(3), stranger.recv_from(&mut rbuf))
        .await
        .expect("probe relay timed out")
        .expect("probe recv");
    assert_eq!(&rbuf[..rn], probe_msg);

    // Valid mimic client completes 1-RTT hybrid handshake + TCP & UDP echo.
    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "quic-mimic-pw".into(),
        look: LookMode::Quic,
        look_name: Some("www.example.com".into()),
        allow_udp: true,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Outbound::new(proxy).unwrap();
    echo_check(&outbound, tcp_addr, 192 * 1024).await;
    assert!(
        outbound.is_pq_upgraded(),
        "look: quic must start PQ upgraded"
    );

    let mut assoc = outbound
        .associate(make_flow(udp_addr))
        .await
        .unwrap()
        .unwrap();
    let msg = b"quic-mimic-udp-echo".to_vec();
    assoc.send(msg.clone()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), assoc.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, msg);

    srv_task.abort();
    site_task.abort();
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn look_none_without_site_stays_silent_and_look_site_relays_short_probe_e2e() {
    let (_, tcp_task) = spawn_tcp_echo().await;
    let (site_addr, site_task) = spawn_udp_echo().await;

    // 1. `look: none` with no `look-site` stays completely silent on stranger short & long packets.
    let silent_listen = pick_udp_port();
    let silent_inbound = Inbound {
        password: Some("silent-pw".into()),
        look: LookMode::None,
        look_site: None,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let silent_srv = tokio::spawn(
        prepare_with_interface(
            silent_listen,
            "silent-in".into(),
            silent_inbound,
            None,
            Arc::new(EchoHandler { udp_echo: None }),
        )
        .unwrap(),
    );

    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger
        .send_to(b"\x45stranger-short-header-probe-12345678", silent_listen)
        .await
        .unwrap();
    stranger
        .send_to(
            &[0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0],
            silent_listen,
        )
        .await
        .unwrap();
    let mut rbuf = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(120), stranger.recv_from(&mut rbuf))
            .await
            .is_err(),
        "look: none without look-site must remain silent to strangers"
    );
    silent_srv.abort();

    // 2. Explicit `look-site` (even under `look: none`) forwards stranger short-header packets and relays replies.
    let site_listen = pick_udp_port();
    let site_inbound = Inbound {
        password: Some("site-pw".into()),
        look: LookMode::None,
        look_site: Some(site_addr.to_string()),
        idle_timeout: Some(30),
        ..Default::default()
    };
    let site_srv = tokio::spawn(
        prepare_with_interface(
            site_listen,
            "site-in".into(),
            site_inbound,
            None,
            Arc::new(EchoHandler { udp_echo: None }),
        )
        .unwrap(),
    );

    let short_probe = b"\x42short-header-stateless-reset-probe-payload";
    stranger.send_to(short_probe, site_listen).await.unwrap();
    let (rn, from_addr) =
        tokio::time::timeout(Duration::from_secs(3), stranger.recv_from(&mut rbuf))
            .await
            .expect("explicit look-site short-header relay timed out")
            .expect("short-header probe recv");
    assert_eq!(from_addr, site_listen);
    assert_eq!(&rbuf[..rn], short_probe);

    site_srv.abort();
    site_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn obfs_tls_prefix_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let listen_addr = pick_udp_port();
    let inbound = Inbound {
        password: Some("tls-prefix-pw".into()),
        obfs: true,
        obfs_prefix: ObfsPrefix::Tls,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "tls-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler { udp_echo: None }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "tls-prefix-pw".into(),
        obfs: true,
        obfs_prefix: ObfsPrefix::Tls,
        autotune: Some(60),
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Outbound::new(proxy).unwrap();
    echo_check(&outbound, tcp_addr, 128 * 1024).await;

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn seamless_session_hop_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let listen_addr = pick_udp_port();
    let inbound = Inbound {
        password: Some("hop-test-pw".into()),
        pq: true,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "hop-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler { udp_echo: None }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "hop-test-pw".into(),
        pq: true,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Arc::new(Outbound::new(proxy).unwrap());

    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 53) & 0xFF) as u8).collect();
    let mut s = outbound.connect(make_flow(tcp_addr)).await.unwrap();
    // Write first half, force a seamless session rotation, then write second half.
    let mid = payload.len() / 2;
    s.write_all(&payload[..mid]).await.unwrap();
    s.flush().await.unwrap();
    outbound.force_hop().await.expect("force_hop");
    s.write_all(&payload[mid..]).await.unwrap();
    s.shutdown().await.unwrap();

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut got))
        .await
        .expect("hop stream timed out")
        .expect("hop stream read");
    assert_eq!(got, payload);

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn multi_port_and_multi_path_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let (listen_addr, extra_ports) = pick_udp_port_range(3);
    let inbound = Inbound {
        password: Some("mp-test-pw".into()),
        ports: Some(extra_ports),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "mp-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler { udp_echo: None }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "mp-test-pw".into(),
        paths: Some(2),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Outbound::new(proxy).unwrap();
    echo_check(&outbound, tcp_addr, 128 * 1024).await;

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn calibration_and_sizing_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let listen_addr = pick_udp_port();
    let inbound = Inbound {
        password: Some("size-test-pw".into()),
        window: Some("340-560".into()),
        policy: sizing::Policy::PadUp,
        mtu: Some(1380),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "size-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler { udp_echo: None }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "size-test-pw".into(),
        calibrate: true,
        pmtu: true,
        window: Some("340-560".into()),
        policy: sizing::Policy::PadUp,
        mtu: Some(1380),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Outbound::new(proxy).unwrap();
    echo_check(&outbound, tcp_addr, 128 * 1024).await;

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn carry_relay_chain_e2e() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let listen_addr = pick_udp_port();
    let carry_addr = pick_udp_port();
    let inbound = Inbound {
        password: Some("inner-pw".into()),
        carry_listen: Some(carry_addr.to_string()),
        carry_password: Some("outer-carry-pw".into()),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let srv_fut = prepare_with_interface(
        listen_addr,
        "carry-in".into(),
        inbound,
        None,
        Arc::new(EchoHandler { udp_echo: None }),
    )
    .unwrap();
    let srv_task = tokio::spawn(srv_fut);

    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "inner-pw".into(),
        via: Some(carry_addr.to_string()),
        via_password: Some("outer-carry-pw".into()),
        pq: false,
        idle_timeout: Some(30),
        ..Default::default()
    };
    let outbound = Outbound::new(proxy).unwrap();
    echo_check(&outbound, tcp_addr, 128 * 1024).await;

    srv_task.abort();
    tcp_task.abort();
}

/// A path to `server` on which every flow that is there can be cut for good, as some
/// networks do; new flows go through.
struct Path {
    addr: SocketAddr,
    cut: Arc<parking_lot::Mutex<HashSet<SocketAddr>>>,
    seen: Arc<parking_lot::Mutex<HashSet<SocketAddr>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Path {
    async fn to(server: SocketAddr) -> Self {
        type Flows = HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>;
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = front.local_addr().unwrap();
        let cut = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        let seen = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        let (is_cut, saw) = (Arc::clone(&cut), Arc::clone(&seen));
        let task = tokio::spawn(async move {
            let mut flows = Flows::new();
            let mut back = tokio::task::JoinSet::new();
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, client)) = front.recv_from(&mut buf).await {
                if is_cut.lock().contains(&client) {
                    continue;
                }
                if let Entry::Vacant(place) = flows.entry(client) {
                    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    sock.connect(server).await.unwrap();
                    saw.lock().insert(client);
                    place.insert(Arc::clone(&sock));
                    let (front, is_cut) = (Arc::clone(&front), Arc::clone(&is_cut));
                    back.spawn(async move {
                        let mut buf = vec![0u8; 65_536];
                        loop {
                            match sock.recv(&mut buf).await {
                                Ok(n) if !is_cut.lock().contains(&client) => {
                                    let _ = front.send_to(&buf[..n], client).await;
                                }
                                Ok(_) => {}
                                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                            }
                        }
                    });
                }
                let _ = flows[&client].send(&buf[..n]).await;
            }
        });
        Self {
            addr,
            cut,
            seen,
            task,
        }
    }

    fn cut_all(&self) {
        let seen = self.seen.lock();
        self.cut.lock().extend(seen.iter().copied());
    }
}

/// An open stream goes on, with nothing lost, though its flow is cut: once while it is
/// idle and once in the middle of a transfer.
async fn goes_on_after_cuts(server: SocketAddr, look: LookMode, password: &str) {
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let path = Path::to(server).await;
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: path.addr.port(),
        password: password.into(),
        look,
        idle_timeout: Some(30),
        ..Default::default()
    })
    .unwrap();
    let mut s = outbound.connect(make_flow(tcp_addr)).await.unwrap();
    let mut buf = vec![0u8; 4];
    s.write_all(b"ping").await.unwrap();
    s.read_exact(&mut buf).await.unwrap();

    path.cut_all();
    let began = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(12), async {
        s.write_all(b"pong").await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
    })
    .await
    .expect("an idle stream did not go on after the cut");
    assert_eq!(&buf, b"pong");
    println!("idle stream went on after {:?}", began.elapsed());

    let payload: Vec<u8> = (0..8 << 20)
        .map(|i: usize| (i * 97 + i / 13) as u8)
        .collect();
    let (mut r, mut w) = tokio::io::split(s);
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = vec![0u8; 1 << 20];
    r.read_exact(&mut got).await.unwrap();
    path.cut_all();
    let began = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(20), r.read_to_end(&mut got))
        .await
        .expect("a transfer did not go on after the cut")
        .unwrap();
    println!("transfer went on and ended after {:?}", began.elapsed());
    writer.await.unwrap();
    assert!(got == payload, "payload mismatch");
    assert!(path.seen.lock().len() >= 3, "each cut takes a new flow");
    path.task.abort();
    tcp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_streams_go_on_after_their_flow_is_cut_e2e() {
    let one = |look: LookMode| async move {
        let listen = pick_udp_port();
        let inbound = Inbound {
            password: Some("cut-test-pw".into()),
            look,
            idle_timeout: Some(30),
            ..Default::default()
        };
        let server = tokio::spawn(
            prepare_with_interface(
                listen,
                "cut-in".into(),
                inbound,
                None,
                Arc::new(EchoHandler { udp_echo: None }),
            )
            .unwrap(),
        );
        goes_on_after_cuts(listen, look, "cut-test-pw").await;
        server.abort();
    };
    one(LookMode::None).await;
    one(LookMode::Quic).await;
}

/// A server whose path takes `DELAY` each way.
const DELAY: Duration = Duration::from_millis(100);

async fn far(server: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut flows: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> = HashMap::new();
        let mut later = tokio::task::JoinSet::new();
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, client)) = front.recv_from(&mut buf).await {
            if let Entry::Vacant(place) = flows.entry(client) {
                let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                sock.connect(server).await.unwrap();
                place.insert(Arc::clone(&sock));
                let front = Arc::clone(&front);
                later.spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        let Ok(n) = sock.recv(&mut buf).await else {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        };
                        let (front, data) = (Arc::clone(&front), buf[..n].to_vec());
                        tokio::spawn(async move {
                            tokio::time::sleep(DELAY).await;
                            let _ = front.send_to(&data, client).await;
                        });
                    }
                });
            }
            let (sock, data) = (Arc::clone(&flows[&client]), buf[..n].to_vec());
            later.spawn(async move {
                tokio::time::sleep(DELAY).await;
                let _ = sock.send(&data).await;
            });
        }
    });
    (addr, task)
}

/// How long a new stream takes to its first answer, and that its data arrives once.
async fn first_answer(outbound: &Outbound, echo: SocketAddr) -> Duration {
    let began = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut s = outbound.connect(make_flow(echo)).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        let took = began.elapsed();
        assert_eq!(&buf, b"ping");
        s.shutdown().await.unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "the data came more than once");
        took
    })
    .await
    .expect("no answer")
}

/// The next connection, once the client has a ticket. A slow machine takes longer to get it.
async fn next_answer(outbound: &Outbound, echo: SocketAddr, by_ticket: bool) -> Duration {
    for tries in 1.. {
        tokio::time::sleep(DELAY * 5 * tries).await;
        outbound.on_network_changed();
        let next = first_answer(outbound, echo).await;
        if next < DELAY * 3 || !by_ticket || tries == 5 {
            return next;
        }
    }
    unreachable!()
}

async fn early_data(listen: SocketAddr, server: Inbound, client: Proxy, by_ticket: bool) {
    let what = format!(
        "{:?}, obfs {}, server {:?}",
        client.look, client.obfs, server.ext
    );
    let (echo, echo_task) = spawn_tcp_echo().await;
    let serve = || {
        let handler = Arc::new(EchoHandler { udp_echo: None });
        let name = "early-in".to_owned();
        tokio::spawn(prepare_with_interface(listen, name, server.clone(), None, handler).unwrap())
    };
    let task = serve();
    let (addr, relay) = far(listen).await;
    let outbound = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: addr.port(),
        ..client
    })
    .unwrap();

    let first = first_answer(&outbound, echo).await;
    assert!(first >= DELAY * 4, "{what}: {first:?} without a ticket");
    for _ in 0..2 {
        let next = next_answer(&outbound, echo, by_ticket).await;
        println!("{what}: {first:?}, then {next:?}");
        assert_eq!(next < DELAY * 3, by_ticket, "{what}: {next:?}");
    }

    // The server forgets its tickets.
    tokio::time::sleep(DELAY * 5).await;
    outbound.on_network_changed();
    task.abort();
    let _ = task.await;
    let task = serve();
    let after = first_answer(&outbound, echo).await;
    println!("{what}: {after:?} after a restart");
    assert!(
        after >= DELAY * 4 && after < DELAY * 20,
        "{what}: {after:?}"
    );
    let next = next_answer(&outbound, echo, by_ticket).await;
    assert_eq!(next < DELAY * 3, by_ticket, "{what}: {next:?}");

    task.abort();
    relay.abort();
    echo_task.abort();
}

async fn early_data_with(look: LookMode, obfs: bool, server_ext: bool) {
    let password = "early-test-pw".to_owned();
    let ext = |send_earlydata| calibox_tsubasa::Ext { send_earlydata };
    let server = Inbound {
        password: Some(password.clone()),
        look,
        obfs,
        ext: ext(server_ext),
        ..Default::default()
    };
    let client = Proxy {
        password,
        look,
        obfs,
        ext: ext(true),
        ..Default::default()
    };
    early_data(pick_udp_port(), server, client, server_ext).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_needs_no_handshake_e2e() {
    early_data_with(LookMode::None, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_with_obfs_e2e() {
    early_data_with(LookMode::None, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_with_look_quic_e2e() {
    early_data_with(LookMode::Quic, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_the_server_does_not_want_e2e() {
    early_data_with(LookMode::Quic, false, false).await;
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_go_client(
    probe: &str,
    server_addr: SocketAddr,
    target_addr: SocketAddr,
    password: &str,
    transport: &str,
    obfs: bool,
    obfs_prefix: &str,
    look: &str,
    look_name: &str,
    size: usize,
) {
    use tokio::process::Command;
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new(probe)
            .args([
                "-mode",
                "client",
                "-addr",
                &server_addr.to_string(),
                "-password",
                password,
                "-transport",
                transport,
                &format!("-obfs={obfs}"),
                "-obfs-prefix",
                obfs_prefix,
                "-look",
                look,
                "-look-name",
                look_name,
                "-target",
                &target_addr.to_string(),
                "-size",
                &size.to_string(),
            ])
            .output(),
    )
    .await
    .expect("go client timed out")
    .expect("failed to spawn go client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains(&format!("OK {size}")),
        "go client failed (transport={transport} look={look} obfs={obfs} prefix={obfs_prefix}): status={} stdout={stdout:?} stderr={stderr:?}",
        out.status
    );
}

fn spawn_go_server(
    probe: &str,
    listen_addr: SocketAddr,
    password: &str,
    transport: &str,
    obfs: bool,
    obfs_prefix: &str,
    look: &str,
) -> KillOnDrop {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let mut child = Command::new(probe)
        .args([
            "-mode",
            "server",
            "-addr",
            &listen_addr.to_string(),
            "-password",
            password,
            "-transport",
            transport,
            &format!("-obfs={obfs}"),
            "-obfs-prefix",
            obfs_prefix,
            "-look",
            look,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn go server");
    let stdout = child.stdout.take().expect("stdout piped");
    let mut line = String::new();
    let n = BufReader::new(stdout)
        .read_line(&mut line)
        .expect("failed reading READY line");
    assert!(
        n > 0 && line.starts_with("READY "),
        "go server did not print READY (transport={transport} look={look} obfs={obfs} prefix={obfs_prefix}): {line:?}"
    );
    KillOnDrop(child)
}

#[ignore]
#[tokio::test]
async fn go_interop_all_modes() {
    let probe = std::env::var("TSUBASA_GO_PROBE")
        .expect("TSUBASA_GO_PROBE must point to compiled Go interop-probe binary");
    let (tcp_addr, tcp_task) = spawn_tcp_echo().await;
    let pw = "interop-pw";
    let size = 64 * 1024;

    struct Case {
        name: &'static str,
        transport: Transport,
        go_transport: &'static str,
        pq: bool,
        obfs: bool,
        obfs_prefix: ObfsPrefix,
        go_prefix: &'static str,
        look: LookMode,
        go_look: &'static str,
        look_name: &'static str,
    }

    let cases = [
        Case {
            name: "plain_pq",
            transport: Transport::Udp,
            go_transport: "udp",
            pq: true,
            obfs: false,
            obfs_prefix: ObfsPrefix::None,
            go_prefix: "none",
            look: LookMode::None,
            go_look: "",
            look_name: "",
        },
        Case {
            name: "obfs_tls_pq",
            transport: Transport::Udp,
            go_transport: "udp",
            pq: true,
            obfs: true,
            obfs_prefix: ObfsPrefix::Tls,
            go_prefix: "tls",
            look: LookMode::None,
            go_look: "",
            look_name: "",
        },
        Case {
            name: "look_quic",
            transport: Transport::Udp,
            go_transport: "udp",
            pq: true,
            obfs: false,
            obfs_prefix: ObfsPrefix::None,
            go_prefix: "none",
            look: LookMode::Quic,
            go_look: "quic",
            look_name: "www.example.com",
        },
        Case {
            name: "faketcp_obfs_pq",
            transport: Transport::Faketcp,
            go_transport: "faketcp",
            pq: true,
            obfs: true,
            obfs_prefix: ObfsPrefix::Auto,
            go_prefix: "",
            look: LookMode::None,
            go_look: "",
            look_name: "",
        },
        Case {
            name: "faketcp_look_tls",
            transport: Transport::Faketcp,
            go_transport: "faketcp",
            pq: true,
            obfs: false,
            obfs_prefix: ObfsPrefix::Auto,
            go_prefix: "",
            look: LookMode::Tls,
            go_look: "tls",
            look_name: "www.example.com",
        },
    ];

    for c in &cases {
        // 1. Go server <-> Rust Outbound
        let go_addr = pick_udp_port();
        let go_srv = spawn_go_server(
            &probe,
            go_addr,
            pw,
            c.go_transport,
            c.obfs,
            c.go_prefix,
            c.go_look,
        );
        let proxy = Proxy {
            server: "127.0.0.1".into(),
            port: go_addr.port(),
            password: pw.into(),
            transport: c.transport,
            pq: c.pq,
            obfs: c.obfs,
            obfs_prefix: c.obfs_prefix,
            look: c.look,
            look_name: if c.look_name.is_empty() {
                None
            } else {
                Some(c.look_name.into())
            },
            idle_timeout: Some(30),
            ..Default::default()
        };
        let outbound = Outbound::new(proxy).unwrap();
        println!("INTEROP [{}] Go server <-> Rust client ...", c.name);
        echo_check(&outbound, tcp_addr, size).await;
        if c.transport == Transport::Udp && !c.obfs {
            goes_on_after_cuts(go_addr, c.look, pw).await;
        }
        println!("INTEROP [{}] Go server <-> Rust client OK", c.name);
        drop(go_srv);

        // 2. Rust server <-> Go client
        let rs_addr = pick_udp_port();
        let inbound = Inbound {
            password: Some(pw.into()),
            transport: c.transport,
            pq: c.pq,
            obfs: c.obfs,
            obfs_prefix: c.obfs_prefix,
            look: c.look,
            idle_timeout: Some(30),
            ..Default::default()
        };
        let srv_fut = prepare_with_interface(
            rs_addr,
            format!("interop-{}", c.name),
            inbound,
            None,
            Arc::new(EchoHandler { udp_echo: None }),
        )
        .unwrap();
        let srv_task = tokio::spawn(srv_fut);
        tokio::time::sleep(Duration::from_millis(50)).await;
        println!("INTEROP [{}] Rust server <-> Go client ...", c.name);
        run_go_client(
            &probe,
            rs_addr,
            tcp_addr,
            pw,
            c.go_transport,
            c.obfs,
            c.go_prefix,
            c.go_look,
            c.look_name,
            size,
        )
        .await;
        println!("INTEROP [{}] Rust server <-> Go client OK", c.name);
        srv_task.abort();
    }

    tcp_task.abort();
}
