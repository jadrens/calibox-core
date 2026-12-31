use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use calibox_adtp::carrier::udp::UdpCarrier;
use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::crypto::{
    ADTP_VERSION, EarlyKeys, derive_handshake_mac_keys, derive_psk_id, generate_x25519_keypair,
    now_unix_ms,
};
use calibox_adtp::gf256::select_mul_add_fn;
use calibox_adtp::wire::{
    Capabilities, ClientHello, Frame, PacketHeader, PacketType, VersionNegotiation,
    open_version_negotiation, seal_client_hello, seal_short_packet, seal_version_negotiation,
};
use calibox_adtp::{
    AdtpClientPool, AdtpListener, AdtpMode, CarrierKind, CcAlgo, CipherSuite, ClientConfig,
    FecPolicy, ServerConfig, SimdMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[path = "adtp_e2e/multipath.rs"]
mod multipath;
#[path = "adtp_e2e/quic.rs"]
mod quic;

const TEST_PSK: [u8; 32] = [0x42; 32];

fn base_server_config(addr: SocketAddr) -> ServerConfig {
    ServerConfig {
        listen_addr: addr,
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::ChaCha20Poly1305,
        ..Default::default()
    }
}

fn base_client_config(server_addr: SocketAddr) -> ClientConfig {
    ClientConfig {
        server_addr,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::ChaCha20Poly1305,
        handshake_timeout_ms: 5_000,
        ..Default::default()
    }
}

#[tokio::test]
async fn startup_is_sender_local_in_both_modes() {
    use calibox_adtp::Startup;
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let mut server = base_server_config("127.0.0.1:0".parse().unwrap());
        server.mode = mode;
        server.startup = Startup::Conservative;
        let listener = AdtpListener::bind(server).await.unwrap();
        let mut client = base_client_config(listener.local_addr());
        client.mode = mode;
        client.startup = Startup::Insane;
        let pool = AdtpClientPool::new(client).unwrap();
        let local = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();
        let (insane, conservative) = match mode {
            AdtpMode::Fec => (256, 16),
            AdtpMode::Retransmit => (96, 12),
        };
        assert_eq!(local.stats().cwnd_bytes, insane * 1024);
        assert_eq!(remote.stats().cwnd_bytes, conservative * 1024);
        local.close(0, "done");
    }
}

#[tokio::test]
async fn startup_overrides_are_sender_local_in_both_modes() {
    use calibox_adtp::{Startup, StartupOverrides};
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let mut server = base_server_config("127.0.0.1:0".parse().unwrap());
        server.mode = mode;
        server.startup = Startup::Conservative;
        server.startup_overrides = StartupOverrides {
            initial_cwnd_kib: Some(20),
            initial_pacing_mib_s: Some(40),
            ..StartupOverrides::default()
        };
        let listener = AdtpListener::bind(server).await.unwrap();
        let mut client = base_client_config(listener.local_addr());
        client.mode = mode;
        client.startup = Startup::Normal;
        client.startup_overrides = StartupOverrides {
            initial_cwnd_kib: Some(64),
            initial_pacing_mib_s: Some(128),
            ..StartupOverrides::default()
        };
        let pool = AdtpClientPool::new(client).unwrap();
        let local = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();
        assert_eq!(local.stats().cwnd_bytes, 64 * 1024);
        assert_eq!(remote.stats().cwnd_bytes, 20 * 1024);

        let mut send = local.open_stream().await.unwrap();
        let recv_task = tokio::spawn(async move {
            let mut recv = remote.accept_stream().await.unwrap();
            let mut buf = Vec::new();
            recv.read_to_end(&mut buf).await.unwrap();
            buf
        });
        send.write_all(b"override-check").await.unwrap();
        send.shutdown().await.unwrap();
        assert_eq!(recv_task.await.unwrap(), b"override-check");
        local.close(0, "done");
    }
}

/// The ceiling holds for all connections of a pool together, in both modes, even on loopback
/// where the controllers would otherwise send at gigabits.
#[tokio::test]
async fn max_rate_bounds_the_whole_pool() {
    const BYTES: usize = 1_000_000;
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let mut server = base_server_config("127.0.0.1:0".parse().unwrap());
        server.mode = mode;
        let listener = AdtpListener::bind(server).await.unwrap();
        let mut client = base_client_config(listener.local_addr());
        client.mode = mode;
        client.max_rate_bps = 2_500_000;
        let pool = AdtpClientPool::new(client).unwrap();
        let started = std::time::Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let local = pool.connect().await.unwrap();
            let remote = listener.accept().await.unwrap();
            assert!(local.stats().pacing_rate_bps <= 2_500_000);
            tasks.push(tokio::spawn(async move {
                let mut send = local.open_stream().await.unwrap();
                let writer = async {
                    send.write_all(&vec![7u8; BYTES]).await.unwrap();
                    send.shutdown().await.unwrap();
                };
                let reader = async {
                    let mut recv = remote.accept_stream().await.unwrap();
                    let mut buf = Vec::new();
                    recv.read_to_end(&mut buf).await.unwrap();
                    assert_eq!(buf.len(), BYTES);
                };
                tokio::join!(writer, reader);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let took = started.elapsed().as_secs_f64();
        assert!((0.75..4.0).contains(&took), "{mode:?} took {took}");
    }
}

/// Deterministic XorShift64 PRNG for reproducible loss/burst/reordering tests.
struct FastRng(u64);

impl FastRng {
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
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

/// In-memory simulated impaired network carrier (random loss, Gilbert-Elliott burst loss,
/// and packet reordering).
struct SimEndpoint {
    local_addr: SocketAddr,
    tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    impair: Arc<Mutex<SimImpairment>>,
    dropped_packets: Arc<AtomicU64>,
    reordered_packets: Arc<AtomicU64>,
}

struct SimImpairment {
    rng: FastRng,
    random_loss_prob: f64,
    burst_start_prob: f64,
    burst_len: u32,
    burst_remaining: u32,
    reorder_prob: f64,
    held_packet: Option<(Vec<u8>, SocketAddr)>,
    exempt_handshake: bool,
}

impl SimEndpoint {
    fn pair(
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        random_loss_prob: f64,
        burst_start_prob: f64,
        burst_len: u32,
        reorder_prob: f64,
    ) -> (Arc<Self>, Arc<Self>) {
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let reordered = Arc::new(AtomicU64::new(0));

        let client = Arc::new(Self {
            local_addr: client_addr,
            tx: c2s_tx,
            rx: tokio::sync::Mutex::new(s2c_rx),
            impair: Arc::new(Mutex::new(SimImpairment {
                rng: FastRng::new(0x00C0_FFEE_1234),
                random_loss_prob,
                burst_start_prob,
                burst_len,
                burst_remaining: 0,
                reorder_prob,
                held_packet: None,
                exempt_handshake: true,
            })),
            dropped_packets: dropped.clone(),
            reordered_packets: reordered.clone(),
        });

        let server = Arc::new(Self {
            local_addr: server_addr,
            tx: s2c_tx,
            rx: tokio::sync::Mutex::new(c2s_rx),
            impair: Arc::new(Mutex::new(SimImpairment {
                rng: FastRng::new(0xBEEF_5678),
                random_loss_prob,
                burst_start_prob,
                burst_len,
                burst_remaining: 0,
                reorder_prob,
                held_packet: None,
                exempt_handshake: true,
            })),
            dropped_packets: dropped,
            reordered_packets: reordered,
        });

        (client, server)
    }
}

impl PacketCarrier for SimEndpoint {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let hdr = if is_ipv6 { 48 } else { 28 };
        link_mtu.saturating_sub(hdr).max(128)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn send_inner<'a>(&'a self, _dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        let pkt = packet.to_vec();
        Box::pin(async move {
            // 10B unified header: Byte 0 bits 3..1 = pkt_type (0 = Short, 1..4 = Handshake/Control)
            let is_handshake = pkt.first().is_some_and(|b| ((b >> 1) & 0x07) != 0);
            let mut to_send: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
            {
                let mut imp = self.impair.lock().unwrap();
                if !(is_handshake && imp.exempt_handshake) {
                    if imp.burst_remaining > 0 {
                        imp.burst_remaining -= 1;
                        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    if imp.burst_start_prob > 0.0 && imp.rng.next_f64() < imp.burst_start_prob {
                        imp.burst_remaining = imp.burst_len.saturating_sub(1);
                        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    if imp.random_loss_prob > 0.0 && imp.rng.next_f64() < imp.random_loss_prob {
                        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    if imp.reorder_prob > 0.0
                        && imp.held_packet.is_none()
                        && imp.rng.next_f64() < imp.reorder_prob
                    {
                        imp.held_packet = Some((pkt, self.local_addr));
                        self.reordered_packets.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                }
                to_send.push((pkt, self.local_addr));
                if let Some(held) = imp.held_packet.take() {
                    to_send.push(held);
                }
            }
            for item in to_send {
                let _ = self.tx.send(item);
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (pkt, src) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "sim closed"))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }
}

#[tokio::test]
async fn a_client_of_an_older_version_is_told_so() {
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .expect("bind listener");
    let old = ADTP_VERSION - 1;
    let client_nonce = [0xA1; 16];
    let keys = EarlyKeys::derive(&TEST_PSK, &client_nonce, old);
    let hello = ClientHello {
        psk_id: derive_psk_id(&TEST_PSK),
        client_nonce,
        timestamp_ms: now_unix_ms(),
        client_ephemeral_pk: generate_x25519_keypair().1,
        client_version: old,
        mode: AdtpMode::Fec,
        capabilities: Capabilities::default(),
        retry_token: Vec::new(),
        check_only: false,
        early_frames: vec![],
    };
    let pkt = seal_client_hello(0x2000, &hello, Some(&keys.c2s_early), None).unwrap();
    let sock = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    sock.send_inner(listener.local_addr(), &pkt).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_inner(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (_, answer) = open_version_negotiation(&buf[..n]).unwrap();
    assert_eq!(answer.echoed_version, old);
    assert_eq!(answer.supported_versions, [ADTP_VERSION]);
}

#[tokio::test]
async fn a_server_of_an_older_version_is_reported() {
    let server = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let pool = AdtpClientPool::new(base_client_config(server.local_addr().unwrap())).unwrap();
    let answer = async {
        let mut buf = vec![0u8; 2048];
        let (n, src) = server.recv_inner(&mut buf).await.unwrap();
        let offer = VersionNegotiation {
            echoed_version: ADTP_VERSION,
            supported_versions: vec![ADTP_VERSION - 1],
        };
        let cid = PacketHeader::decode(&buf[..n]).unwrap().cid;
        let pkt = seal_version_negotiation(cid, &offer).unwrap();
        server.send_inner(src, &pkt).await.unwrap();
    };
    let (connected, ()) = tokio::join!(pool.connect(), answer);
    let error = connected.err().expect("must fail").to_string();
    assert!(error.contains("ADTP version [2]"), "{error}");
}

#[tokio::test]
async fn e2e_default_fec_mode() {
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .expect("bind listener");
    let srv_addr = listener.local_addr();

    let server_task = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept conn");
        let mut s = conn.accept_stream().await.expect("accept stream");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read");
        s.write_all(&buf).await.expect("write");
        s.shutdown().await.expect("shutdown");
        conn.stats()
    });

    let pool = AdtpClientPool::new(base_client_config(srv_addr)).expect("client pool");
    let conn = pool.connect().await.expect("connect");
    let st = conn.stats();
    assert_eq!(st.negotiated_version, ADTP_VERSION);
    assert_eq!(st.mode, AdtpMode::Fec);
    assert_eq!(st.cid & 1, 0, "FEC mode must have cid & 1 == 0");
    assert!(st.fec_allocated);
    assert!(st.cc_algo.is_none(), "FEC mode must completely drop BBR");

    let mut stream = conn.open_stream().await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello");

    let srv_stats = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_stats.negotiated_version, ADTP_VERSION);
    assert_eq!(srv_stats.mode, AdtpMode::Fec);
    conn.close(0, "done");
}

#[tokio::test]
async fn e2e_retransmit_mode_zero_fec_and_rejects_fec_frames() {
    let mut srv_cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Retransmit,
        ..Default::default()
    };
    srv_cfg.congestion.algo = CcAlgo::Bbr3;

    let listener = AdtpListener::bind(srv_cfg)
        .await
        .expect("bind retx listener");
    let srv_addr = listener.local_addr();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept retx conn");
        let mut s = conn.accept_stream().await.expect("accept stream");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        let _ = done_rx.await;
        conn.stats()
    });

    let mut cli_cfg = ClientConfig {
        server_addr: srv_addr,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Retransmit,
        handshake_timeout_ms: 5_000,
        ..Default::default()
    };
    cli_cfg.congestion.algo = CcAlgo::Bbr3;

    let pool = AdtpClientPool::new(cli_cfg).unwrap();
    let conn = pool.connect().await.expect("connect retx mode");
    let cli_st = conn.stats();
    assert_eq!(cli_st.mode, AdtpMode::Retransmit);
    assert_eq!(cli_st.cid & 1, 1, "Retransmit mode must have cid & 1 == 1");
    assert!(
        !cli_st.fec_allocated,
        "Retransmit mode must allocate zero FEC structures"
    );
    assert_eq!(cli_st.cc_algo, Some(CcAlgo::Bbr3));

    // Inject a forged FEC_REPAIR packet (cipher=none) to the server on this Retransmit CID
    // and verify the server rejects it without crashing or corrupting the stream.
    let rogue_sock = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut fec_plain = Vec::new();
    Frame::FecRepair(calibox_adtp::fec::FecRepair {
        first_sn: 1,
        len: 8,
        seed: 7,
        payload: vec![0xAA; 16].into(),
    })
    .encode(&mut fec_plain);
    let dummy_keys = calibox_adtp::crypto::DirectionKeys::none();
    let forged = seal_short_packet(&dummy_keys, cli_st.cid, 9999, 0, &fec_plain).unwrap();
    rogue_sock.send_inner(srv_addr, &forged).await.unwrap();

    // Also inject a malformed packet with bad chk2 -> must be dropped silently at ingress.
    let mut bad_chk = forged.clone();
    bad_chk[0] ^= 0x01;
    rogue_sock.send_inner(srv_addr, &bad_chk).await.unwrap();

    let mut stream = conn.open_stream().await.unwrap();
    stream
        .write_all(b"retransmit-mode-zero-fec-ok")
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"retransmit-mode-zero-fec-ok");

    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = done_tx.send(());
    let srv_st = tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_st.mode, AdtpMode::Retransmit);
    assert!(!srv_st.fec_allocated);
    assert!(
        srv_st.fec_frames_rejected >= 1,
        "expected server in Retransmit mode to reject injected FEC frame"
    );
    conn.close(0, "done");
}

#[tokio::test]
async fn e2e_runtime_dial_update_and_zero_loss_suppression() {
    let srv_cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        dial: 0,
        ..Default::default()
    };
    let listener = AdtpListener::bind(srv_cfg).await.unwrap();
    let srv_addr = listener.local_addr();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let mut s = conn.accept_stream().await.unwrap();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            s.write_all(&buf[..n]).await.unwrap();
            s.flush().await.unwrap();
        }
        s.shutdown().await.unwrap();
        let _ = done_rx.await;
        conn.stats()
    });

    let cli_cfg = ClientConfig {
        server_addr: srv_addr,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        dial: 0,
        handshake_timeout_ms: 5_000,
        ..Default::default()
    };
    let pool = AdtpClientPool::new(cli_cfg).unwrap();
    let conn = pool.connect().await.unwrap();
    let mut s = conn.open_stream().await.unwrap();

    // Update dial to -100 at runtime over a clean 0%-loss loopback link.
    conn.set_dial(-100).unwrap();

    for i in 0..5u8 {
        let msg = [i + 1; 512];
        s.write_all(&msg).await.unwrap();
        s.flush().await.unwrap();
        let mut echo = [0u8; 512];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, msg);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    s.shutdown().await.unwrap();
    let _ = done_tx.send(());

    let srv_st = tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .unwrap()
        .unwrap();
    let cli_st = conn.stats();
    assert_eq!(cli_st.dial, -100);
    assert_eq!(srv_st.dial, -100, "peer must receive DIAL_UPDATE");
    assert_eq!(
        cli_st.fec_redundancy_bps, 0,
        "zero-loss suppression must keep redundancy at 0% on clean link even at dial=-100"
    );
    conn.close(0, "done");
}

#[tokio::test]
async fn e2e_antireplay_retry_cipher_none_and_aead() {
    // 1) AEAD anti-replay test
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .expect("bind listener");
    let srv_addr = listener.local_addr();

    let raw_sock = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client_nonce = [0xAAu8; 16];
    let (_sk, pk) = generate_x25519_keypair();
    let early_keys = EarlyKeys::derive(&TEST_PSK, &client_nonce, ADTP_VERSION);
    let ch = ClientHello {
        psk_id: derive_psk_id(&TEST_PSK),
        client_nonce,
        timestamp_ms: now_unix_ms(),
        client_ephemeral_pk: pk,
        client_version: ADTP_VERSION,
        mode: AdtpMode::Fec,
        capabilities: Capabilities {
            cipher_suites: CipherSuite::ChaCha20Poly1305.preferred_list(),
            ..Capabilities::default()
        },
        retry_token: Vec::new(),
        check_only: false,
        early_frames: vec![],
    };
    let ch_pkt = seal_client_hello(0x2000, &ch, Some(&early_keys.c2s_early), None).unwrap();

    // First send -> ServerHello (PacketType::Init with FLAG_SERVER_HELLO)
    raw_sock.send_inner(srv_addr, &ch_pkt).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_inner(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    let hdr1 = PacketHeader::decode(&rx_buf[..n1]).unwrap();
    assert!(hdr1.is_server_hello());

    // The same packet again, as if the answer was lost -> the same answer
    let first = rx_buf[..n1].to_vec();
    raw_sock.send_inner(srv_addr, &ch_pkt).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_inner(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_buf[..n], first);

    // The same client_nonce for another connection -> Retry!
    let again = seal_client_hello(0x2002, &ch, Some(&early_keys.c2s_early), None).unwrap();
    raw_sock.send_inner(srv_addr, &again).await.unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_inner(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    let hdr2 = PacketHeader::decode(&rx_buf[..n2]).unwrap();
    assert_eq!(hdr2.pkt_type, PacketType::Retry);

    // 2) cipher=none + PSK MAC anti-replay test
    let srv_none = AdtpListener::bind(ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        ..Default::default()
    })
    .await
    .unwrap();
    let none_addr = srv_none.local_addr();
    let nonce2 = [0xBBu8; 16];
    let (c2s_mac, _) = derive_handshake_mac_keys(&TEST_PSK, &nonce2, ADTP_VERSION);
    let ch2 = ClientHello {
        psk_id: derive_psk_id(&TEST_PSK),
        client_nonce: nonce2,
        timestamp_ms: now_unix_ms(),
        client_ephemeral_pk: [0u8; 32],
        client_version: ADTP_VERSION,
        mode: AdtpMode::Fec,
        capabilities: Capabilities::default(),
        retry_token: Vec::new(),
        check_only: false,
        early_frames: vec![],
    };
    let ch2_pkt = seal_client_hello(0x3000, &ch2, None, Some(&c2s_mac)).unwrap();

    raw_sock.send_inner(none_addr, &ch2_pkt).await.unwrap();
    let (m1, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_inner(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        PacketHeader::decode(&rx_buf[..m1])
            .unwrap()
            .is_server_hello()
    );

    let again = seal_client_hello(0x3002, &ch2, None, Some(&c2s_mac)).unwrap();
    raw_sock.send_inner(none_addr, &again).await.unwrap();
    let (m2, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_inner(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        PacketHeader::decode(&rx_buf[..m2]).unwrap().pkt_type,
        PacketType::Retry
    );
}

#[test]
fn e2e_gf256_simd_scalar_equivalence() {
    let scalar = select_mul_add_fn(SimdMode::Scalar);
    let simd = select_mul_add_fn(SimdMode::Simd);

    for len in [
        0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 257, 1200, 1500,
    ] {
        let src: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let base: Vec<u8> = (0..len).map(|i| ((i * 29 + 5) & 0xFF) as u8).collect();
        for coeff in 0u8..=255 {
            let mut a = base.clone();
            let mut b = base.clone();
            scalar(&mut a, &src, coeff);
            simd(&mut b, &src, coeff);
            assert_eq!(a, b, "mismatch at len={len}, coeff={coeff}");
        }
    }
}

#[tokio::test]
async fn e2e_lossy_burst_reordered_multistream_fec_recovery() {
    let client_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let (client_carrier, server_carrier) =
        SimEndpoint::pair(client_addr, server_addr, 0.10, 0.03, 3, 0.15);

    let mut srv_cfg = base_server_config(server_addr);
    srv_cfg.fec.policy = FecPolicy::Fixed;
    srv_cfg.fec.fixed_redundancy_bps = 3500;
    srv_cfg.fec.max_window = 16;

    let mut cli_cfg = base_client_config(server_addr);
    cli_cfg.fec.policy = FecPolicy::Fixed;
    cli_cfg.fec.fixed_redundancy_bps = 3500;
    cli_cfg.fec.max_window = 16;

    let listener = AdtpListener::with_carrier(srv_cfg, server_carrier.clone()).unwrap();

    const NUM_STREAMS: usize = 6;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let mut handles = Vec::new();
        for _ in 0..NUM_STREAMS {
            let mut stream = conn.accept_stream().await.unwrap();
            handles.push(tokio::spawn(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
                data.len()
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let _ = done_rx.await;
        conn.stats()
    });

    let pool = AdtpClientPool::with_carrier(cli_cfg, client_carrier.clone()).unwrap();
    let conn = pool.connect().await.unwrap();

    let mut client_handles = Vec::new();
    for idx in 0..NUM_STREAMS {
        let mut stream = conn.open_stream().await.unwrap();
        let payload_len: usize = if idx % 2 == 0 { 1024 } else { 16 * 1024 };
        let payload: Vec<u8> = (0..payload_len)
            .map(|i: usize| ((i.wrapping_mul(31) ^ (idx * 97)) & 0xFF) as u8)
            .collect();
        client_handles.push(tokio::spawn(async move {
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed.len(), payload.len(), "stream {idx} length mismatch");
            assert_eq!(echoed, payload, "stream {idx} content mismatch");
        }));
    }

    for h in client_handles {
        tokio::time::timeout(Duration::from_secs(15), h)
            .await
            .expect("multistream transfer timed out under loss")
            .unwrap();
    }
    let _ = done_tx.send(());

    let srv_stats = tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .unwrap()
        .unwrap();
    let cli_stats = conn.stats();

    assert!(client_carrier.dropped_packets.load(Ordering::Relaxed) > 0);
    assert!(client_carrier.reordered_packets.load(Ordering::Relaxed) > 0);
    assert!(
        srv_stats.fec_recovered + cli_stats.fec_recovered > 0,
        "expected FEC to recover at least one dropped packet"
    );
    conn.close(0, "done");
}

#[tokio::test]
async fn e2e_half_close_and_datagram() {
    let listener = AdtpListener::bind(ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        ..Default::default()
    })
    .await
    .unwrap();
    let srv_addr = listener.local_addr();

    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let dg = conn.recv_datagram().await.unwrap();
        assert_eq!(dg, Bytes::from_static(b"hello-dgram"));
        conn.send_datagram(Bytes::from_static(b"echo-dgram"))
            .unwrap();

        let mut s = conn.accept_stream().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"half-close-request");
        s.write_all(b"part-one-").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(b"part-two").await.unwrap();
        s.shutdown().await.unwrap();
    });

    let pool = AdtpClientPool::new(ClientConfig {
        server_addr: srv_addr,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 5_000,
        ..Default::default()
    })
    .unwrap();
    let conn = pool.connect().await.unwrap();

    conn.send_datagram(Bytes::from_static(b"hello-dgram"))
        .unwrap();
    let dg_resp = tokio::time::timeout(Duration::from_secs(3), conn.recv_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dg_resp, Bytes::from_static(b"echo-dgram"));

    let mut s = conn.open_stream().await.unwrap();
    s.write_all(b"half-close-request").await.unwrap();
    s.flush().await.unwrap();
    s.shutdown().await.unwrap();

    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"part-one-part-two");

    srv_task.await.unwrap();
    conn.close(0, "done");
}

#[tokio::test]
async fn e2e_cipher_none_psk_rejection() {
    let srv_cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        ..Default::default()
    };
    let _listener = AdtpListener::bind(srv_cfg).await.unwrap();
    let srv_addr = _listener.local_addr();

    // Unauthenticated client (psk = None) must be rejected.
    let pool_unauth = AdtpClientPool::new(ClientConfig {
        server_addr: srv_addr,
        psk: None,
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 450,
        ..Default::default()
    })
    .unwrap();
    assert!(pool_unauth.connect().await.is_err());

    // Wrong PSK client must be rejected.
    let pool_wrong = AdtpClientPool::new(ClientConfig {
        server_addr: srv_addr,
        psk: Some([0x99u8; 32]),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 450,
        ..Default::default()
    })
    .unwrap();
    assert!(pool_wrong.connect().await.is_err());
}

#[tokio::test]
async fn e2e_path_profile_cache_warm_starts_second_connection() {
    let srv_cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        path_cache_capacity: 16,
        path_cache_ttl_secs: 300,
        ..Default::default()
    };
    let listener = AdtpListener::bind(srv_cfg).await.unwrap();
    let srv_addr = listener.local_addr();
    let srv_cache = listener.path_cache();

    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            let conn = listener.accept().await.unwrap();
            let mut s = conn.accept_stream().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0usize;
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n;
            }
            s.write_all(&total.to_be_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
        }
    });

    let pool = AdtpClientPool::new(ClientConfig {
        server_addr: srv_addr,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        path_cache_capacity: 16,
        path_cache_ttl_secs: 300,
        ..Default::default()
    })
    .unwrap();
    let cli_cache = pool.path_cache();
    assert!(cli_cache.is_empty());

    // Connection #1: cold start (cache miss), transfers 256 KiB across multiple chunks to populate cache
    let conn1 = pool.connect().await.unwrap();
    assert!(
        !conn1.stats().path_cache_hit,
        "first connection must be a cold start"
    );
    let mut s1 = conn1.open_stream().await.unwrap();
    let chunk = vec![0x5Au8; 16 * 1024];
    for _ in 0..16 {
        s1.write_all(&chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
    s1.shutdown().await.unwrap();
    let mut ack1 = [0u8; 8];
    s1.read_exact(&mut ack1).await.unwrap();
    assert_eq!(usize::from_be_bytes(ack1), 256 * 1024);
    conn1.close(0, "done-1");
    tokio::time::sleep(Duration::from_millis(60)).await;

    assert!(
        cli_cache.get(srv_addr.ip()).is_some(),
        "client path_cache must record learned profile after conn1 closes"
    );

    // Connection #2 to same IP (different ephemeral local port): must hit cache!
    let conn2 = pool.connect().await.unwrap();
    assert!(
        conn2.stats().path_cache_hit,
        "second connection to same IP must warm-start from path_cache"
    );
    let mut s2 = conn2.open_stream().await.unwrap();
    s2.write_all(b"warm-start-check").await.unwrap();
    s2.shutdown().await.unwrap();
    let mut ack2 = [0u8; 8];
    s2.read_exact(&mut ack2).await.unwrap();
    assert_eq!(usize::from_be_bytes(ack2), 16);
    conn2.close(0, "done-2");

    srv_task.await.unwrap();
    assert!(srv_cache.capacity() == 16);
}

#[tokio::test]
async fn e2e_close_frame_propagates_promptly_to_peer() {
    let mut srv_cfg = base_server_config("127.0.0.1:0".parse().unwrap());
    srv_cfg.idle_timeout_sec = 60;
    let listener = AdtpListener::bind(srv_cfg).await.expect("bind listener");
    let srv_addr = listener.local_addr();

    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept");
        let mut s = conn.accept_stream().await.expect("accept stream");
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // Must receive peer's Frame::Close promptly instead of waiting 60s idle_timeout.
        tokio::time::timeout(Duration::from_secs(2), conn.closed())
            .await
            .expect("server must observe client Close frame promptly");
    });

    let pool = AdtpClientPool::new(base_client_config(srv_addr)).expect("pool");
    let conn = pool.connect().await.expect("connect");
    let mut s = conn.open_stream().await.expect("open stream");
    s.write_all(b"ping").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    conn.close(0, "graceful-shutdown");

    srv_task.await.unwrap();
}

#[tokio::test]
async fn e2e_unofficial_fast_ciphers_and_autofast_negotiation() {
    for (cli_suite, srv_suite, expected) in [
        (
            CipherSuite::ChaCha8Poly1305,
            CipherSuite::ChaCha8Poly1305,
            CipherSuite::ChaCha8Poly1305,
        ),
        (
            CipherSuite::ChaCha12Poly1305,
            CipherSuite::ChaCha12Poly1305,
            CipherSuite::ChaCha12Poly1305,
        ),
        (
            CipherSuite::ChaCha8Lite,
            CipherSuite::ChaCha8Lite,
            CipherSuite::ChaCha8Lite,
        ),
        // AutoFast client talking to weak-CPU server explicitly pinned to ChaCha8Lite / ChaCha8Poly1305
        (
            CipherSuite::AutoFast,
            CipherSuite::ChaCha8Lite,
            CipherSuite::ChaCha8Lite,
        ),
        (
            CipherSuite::AutoFast,
            CipherSuite::ChaCha8Poly1305,
            CipherSuite::ChaCha8Poly1305,
        ),
    ] {
        let mut srv_cfg = base_server_config("127.0.0.1:0".parse().unwrap());
        srv_cfg.cipher = srv_suite;
        let listener = AdtpListener::bind(srv_cfg).await.expect("bind listener");
        let srv_addr = listener.local_addr();

        let srv_task = tokio::spawn(async move {
            let conn = listener.accept().await.expect("accept");
            assert_eq!(conn.stats().cipher_suite, expected);
            let mut s = conn.accept_stream().await.expect("accept stream");
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&got).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut cli_cfg = base_client_config(srv_addr);
        cli_cfg.cipher = cli_suite;
        let pool = AdtpClientPool::new(cli_cfg).expect("pool");
        let conn = pool.connect().await.expect("connect");
        assert_eq!(conn.stats().cipher_suite, expected);

        let mut s = conn.open_stream().await.expect("open stream");
        let payload = vec![0xA5u8; 48 * 1024];
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
        conn.close(0, "done");
        srv_task.await.unwrap();
    }
}

// ---------------------------------------------------------------------------
// Error-path regressions (send/recv failures, limits, abnormal close, PMTU)
// ---------------------------------------------------------------------------

/// Wraps a carrier and injects faults on demand.
struct FaultCarrier {
    batch_attempts: AtomicU64,
    inner: Arc<SimEndpoint>,
    /// Fail every `fail_every`-th short-header send (0 = off) while `fail_budget` lasts.
    fail_every: AtomicU64,
    fail_budget: AtomicU64,
    short_sends: AtomicU64,
    failed_sends: AtomicU64,
    /// Pending injected receive errors.
    recv_errors: AtomicU64,
    /// Silently drop packets longer than this (0 = off).
    blackhole_above: AtomicU64,
}

impl FaultCarrier {
    fn new(inner: Arc<SimEndpoint>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            batch_attempts: AtomicU64::new(0),
            fail_every: AtomicU64::new(0),
            fail_budget: AtomicU64::new(0),
            short_sends: AtomicU64::new(0),
            failed_sends: AtomicU64::new(0),
            recv_errors: AtomicU64::new(0),
            blackhole_above: AtomicU64::new(0),
        })
    }
}

impl PacketCarrier for FaultCarrier {
    fn supports_segments(&self) -> bool {
        self.fail_every.load(Ordering::Relaxed) != 0
    }

    fn try_send_segments(&self, _: SocketAddr, _: &[u8], _: u16) -> io::Result<()> {
        self.batch_attempts.fetch_add(1, Ordering::Relaxed);
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.inner.max_inner_payload(link_mtu, is_ipv6)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let is_short = packet.first().is_some_and(|b| ((b >> 1) & 0x07) == 0);
            if is_short {
                let n = self.short_sends.fetch_add(1, Ordering::Relaxed) + 1;
                let every = self.fail_every.load(Ordering::Relaxed);
                if every > 0
                    && n.is_multiple_of(every)
                    && self
                        .fail_budget
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| b.checked_sub(1))
                        .is_ok()
                {
                    self.failed_sends.fetch_add(1, Ordering::Relaxed);
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "injected send failure",
                    ));
                }
            }
            let limit = self.blackhole_above.load(Ordering::Relaxed);
            if limit > 0 && packet.len() as u64 > limit {
                return Ok(());
            }
            self.inner.send_inner(dst, packet).await
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            if self
                .recv_errors
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "injected recv failure",
                ));
            }
            self.inner.recv_inner(buf).await
        })
    }
}

fn fault_pair(port: u16) -> (Arc<FaultCarrier>, Arc<FaultCarrier>, SocketAddr) {
    let client_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", port + 1).parse().unwrap();
    let (c, s) = SimEndpoint::pair(client_addr, server_addr, 0.0, 0.0, 0, 0.0);
    (FaultCarrier::new(c), FaultCarrier::new(s), server_addr)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

/// Echo server: every accepted stream is read to EOF and written back.
fn spawn_echo_server(listener: AdtpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(conn) = listener.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = conn.accept_stream().await {
                    tokio::spawn(async move {
                        let mut data = Vec::new();
                        if stream.read_to_end(&mut data).await.is_ok() {
                            let _ = stream.write_all(&data).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }
            });
        }
    })
}

async fn echo_roundtrip(conn: &calibox_adtp::AdtpConnection, len: usize) {
    let payload = pattern(len);
    let mut s = conn.open_stream().await.unwrap();
    s.write_all(&payload).await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), payload.len());
    assert!(got == payload, "echoed payload differs");
}

/// H2 / L4: a carrier send failure must not lose the frames of that packet.
#[tokio::test]
async fn e2e_send_failures_do_not_lose_stream_data() {
    for mode in [AdtpMode::Retransmit, AdtpMode::Fec] {
        let port = if mode == AdtpMode::Retransmit {
            42001
        } else {
            42011
        };
        let (client_carrier, server_carrier, server_addr) = fault_pair(port);
        let mut srv_cfg = base_server_config(server_addr);
        srv_cfg.mode = mode;
        let mut cli_cfg = base_client_config(server_addr);
        cli_cfg.mode = mode;

        let listener = AdtpListener::with_carrier(srv_cfg, server_carrier.clone()).unwrap();
        let srv = spawn_echo_server(listener);
        let pool = AdtpClientPool::with_carrier(cli_cfg, client_carrier.clone()).unwrap();
        let conn = pool.connect().await.unwrap();

        // Both directions fail every 4th data packet for a while.
        for c in [&client_carrier, &server_carrier] {
            c.fail_budget.store(60, Ordering::Relaxed);
            c.fail_every.store(4, Ordering::Relaxed);
        }
        tokio::time::timeout(Duration::from_secs(30), echo_roundtrip(&conn, 400_000))
            .await
            .unwrap_or_else(|_| panic!("{mode:?}: transfer stalled after carrier send failures"));
        assert!(client_carrier.failed_sends.load(Ordering::Relaxed) > 0);
        assert!(server_carrier.failed_sends.load(Ordering::Relaxed) > 0);

        conn.close(0, "done");
        srv.abort();
    }
}

/// M1: transient receive errors must not kill the listener or an established connection.
#[tokio::test]
async fn e2e_transient_recv_errors_do_not_stop_listener_or_connection() {
    let (client_carrier, server_carrier, server_addr) = fault_pair(42021);
    // The very first server receive fails (before any handshake arrives).
    server_carrier.recv_errors.store(3, Ordering::Relaxed);

    let listener =
        AdtpListener::with_carrier(base_server_config(server_addr), server_carrier.clone())
            .unwrap();
    let srv = spawn_echo_server(listener);
    let pool =
        AdtpClientPool::with_carrier(base_client_config(server_addr), client_carrier.clone())
            .unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(5), pool.connect())
        .await
        .expect("listener must survive recv errors")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), echo_roundtrip(&conn, 20_000))
        .await
        .unwrap();

    // Errors on an established connection, both sides.
    client_carrier.recv_errors.store(5, Ordering::Relaxed);
    server_carrier.recv_errors.store(5, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(10), echo_roundtrip(&conn, 50_000))
        .await
        .expect("connection must survive recv errors");
    assert!(!conn.is_closed());
    assert_eq!(client_carrier.recv_errors.load(Ordering::Relaxed), 0);
    assert_eq!(server_carrier.recv_errors.load(Ordering::Relaxed), 0);

    conn.close(0, "done");
    srv.abort();
}

/// M3 / L1: closing the connection before FIN surfaces as an error, and `closed()` resolves
/// even when it is called after the connection is already gone.
#[tokio::test]
async fn e2e_abrupt_close_is_an_error_and_closed_is_not_missed() {
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let srv_addr = listener.local_addr();

    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let mut s = conn.accept_stream().await.unwrap();
        let mut data = Vec::new();
        let res = s.read_to_end(&mut data).await;
        (res.map_err(|e| e.kind()), data, conn)
    });

    let pool = AdtpClientPool::new(base_client_config(srv_addr)).unwrap();
    let conn = pool.connect().await.unwrap();
    let mut s = conn.open_stream().await.unwrap();
    s.write_all(b"truncated-body").await.unwrap();
    s.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // No FIN: the connection goes away mid-stream.
    conn.close(7, "abort");

    let (res, data, srv_conn) = tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"truncated-body");
    assert_eq!(
        res,
        Err(io::ErrorKind::ConnectionAborted),
        "truncation must not look like EOF"
    );

    // Both connections are long closed by now; `closed()` must still resolve.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(conn.is_closed() && srv_conn.is_closed());
    tokio::time::timeout(Duration::from_secs(1), conn.closed())
        .await
        .expect("closed() after close must not hang");
    tokio::time::timeout(Duration::from_secs(1), srv_conn.closed())
        .await
        .expect("closed() after close must not hang");

    // The local stream reports the loss as well.
    let mut buf = Vec::new();
    assert!(s.read_to_end(&mut buf).await.is_err());
}

/// H1: dropping handles of streams the peer is still sending on must not eat the
/// connection-level receive window.
#[tokio::test]
async fn e2e_dropped_streams_do_not_leak_connection_window() {
    let mut srv_cfg = base_server_config("127.0.0.1:0".parse().unwrap());
    srv_cfg.perf.conn_window = 256 * 1024;
    srv_cfg.perf.stream_window = 64 * 1024;
    let listener = AdtpListener::bind(srv_cfg).await.unwrap();
    let srv_addr = listener.local_addr();

    const DROPPED: usize = 24;
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        // Drop the first streams unread, as an application error path would.
        for _ in 0..DROPPED {
            let mut s = conn.accept_stream().await.unwrap();
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await.unwrap();
            drop(s);
        }
        // The last stream must still get the whole connection window to work with.
        let mut s = conn.accept_stream().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(&(data.len() as u64).to_be_bytes())
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        conn.closed().await;
    });

    let pool = AdtpClientPool::new(base_client_config(srv_addr)).unwrap();
    let conn = pool.connect().await.unwrap();
    // 24 streams x 64 KiB stream window = 6x the 256 KiB connection window.
    let mut writers = Vec::new();
    for _ in 0..DROPPED {
        let mut s = conn.open_stream().await.unwrap();
        writers.push(tokio::spawn(async move {
            // Ends with an error once the peer's STOP_SENDING arrives; never hangs.
            let _ = s.write_all(&pattern(200_000)).await;
            let _ = s.shutdown().await;
        }));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for w in writers {
        tokio::time::timeout(Duration::from_secs(20), w)
            .await
            .expect("writer on a stream the peer dropped must not hang")
            .unwrap();
    }

    let mut s = conn.open_stream().await.unwrap();
    let fut = async {
        s.write_all(&pattern(1_000_000)).await.unwrap();
        s.shutdown().await.unwrap();
        let mut len = [0u8; 8];
        s.read_exact(&mut len).await.unwrap();
        u64::from_be_bytes(len)
    };
    let got = tokio::time::timeout(Duration::from_secs(30), fut)
        .await
        .expect("connection window leaked by dropped streams");
    assert_eq!(got, 1_000_000);
    conn.close(0, "done");
    srv_task.await.unwrap();
}

/// M2: `max_streams` is enforced on the opener, and unread datagrams are bounded.
#[tokio::test(start_paused = true)]
async fn e2e_max_streams_and_datagram_queue_are_bounded() {
    let client_addr: SocketAddr = "127.0.0.1:42031".parse().unwrap();
    let srv_addr: SocketAddr = "127.0.0.1:42032".parse().unwrap();
    let (client_carrier, server_carrier) =
        SimEndpoint::pair(client_addr, srv_addr, 0.0, 0.0, 0, 0.0);

    let mut srv_cfg = base_server_config(srv_addr);
    srv_cfg.max_streams = 4;
    let listener = AdtpListener::with_carrier(srv_cfg, server_carrier).unwrap();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        // Never reads datagrams until the flood is over.
        let mut s = conn.accept_stream().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        let mut n = 0usize;
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(300), conn.recv_datagram()).await
        {
            n += 1;
        }
        n
    });

    let pool = AdtpClientPool::with_carrier(base_client_config(srv_addr), client_carrier).unwrap();
    let conn = pool.connect().await.unwrap();

    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(conn.open_stream().await.unwrap());
    }
    assert!(
        matches!(
            conn.open_stream().await,
            Err(calibox_adtp::AdtpError::StreamLimit)
        ),
        "5th concurrent stream must be refused locally"
    );

    for batch in 0..100u32 {
        for j in 0..25u32 {
            let i = batch * 25 + j;
            conn.send_datagram(Bytes::from(i.to_be_bytes().to_vec()))
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    held[0].write_all(b"done").await.unwrap();
    held[0].flush().await.unwrap();

    let buffered = tokio::time::timeout(Duration::from_secs(10), srv_task)
        .await
        .unwrap()
        .unwrap();
    assert!(buffered > 0);
    assert!(
        buffered <= 1024,
        "unread datagrams must be bounded, got {buffered}"
    );

    // A finished stream frees its slot.
    let mut first = held.remove(0);
    first.shutdown().await.unwrap();
    drop(first);
    let reopened = async {
        loop {
            if let Ok(s) = conn.open_stream().await {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), reopened)
        .await
        .expect("stream slot must be released");
    conn.close(0, "done");
}

/// M4: callers of a pool whose server is unreachable fail together, not one handshake
/// timeout after another.
#[tokio::test]
async fn e2e_pool_does_not_serialize_callers_behind_a_failing_handshake() {
    // Nobody reads the server end: every handshake times out.
    let (client_carrier, _server_carrier, server_addr) = fault_pair(42031);
    let mut cfg = base_client_config(server_addr);
    cfg.handshake_timeout_ms = 1_000;
    // Otherwise the first caller gets a stream at once.
    cfg.send_earlydata = Some(false);
    let pool = Arc::new(AdtpClientPool::with_carrier(cfg, client_carrier).unwrap());

    let t0 = std::time::Instant::now();
    assert!(pool.open_stream().await.is_err());
    let single = t0.elapsed();

    let t1 = std::time::Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let pool = Arc::clone(&pool);
        tasks.push(tokio::spawn(
            async move { pool.open_stream().await.is_err() },
        ));
    }
    for t in tasks {
        assert!(t.await.unwrap());
    }
    let concurrent = t1.elapsed();
    assert!(
        concurrent < single * 2,
        "4 concurrent callers took {concurrent:?}, one handshake failure takes {single:?}"
    );
}

/// M5: when the path stops carrying the discovered MTU, the connection falls back to the
/// base MTU instead of blackholing every full-size packet.
#[tokio::test]
async fn e2e_pmtu_blackhole_falls_back_to_initial_mtu() {
    let (client_carrier, server_carrier, server_addr) = fault_pair(42041);
    let mut srv_cfg = base_server_config(server_addr);
    srv_cfg.mode = AdtpMode::Retransmit;
    srv_cfg.mtu.initial = 1200;
    srv_cfg.mtu.max = 1240;
    let mut cli_cfg = base_client_config(server_addr);
    cli_cfg.mode = AdtpMode::Retransmit;
    cli_cfg.mtu.initial = 1200;
    cli_cfg.mtu.max = 1240;

    let listener = AdtpListener::with_carrier(srv_cfg, server_carrier.clone()).unwrap();
    let srv = spawn_echo_server(listener);
    let pool = AdtpClientPool::with_carrier(cli_cfg, client_carrier.clone()).unwrap();
    let conn = pool.connect().await.unwrap();
    echo_roundtrip(&conn, 10_000).await;

    // Wait for PMTUD to raise the MTU (first probe fires 10 s after connect).
    let raised = async {
        loop {
            if conn.stats().current_mtu > 1200 {
                break;
            }
            // Keep the connection busy so probes get acknowledged.
            echo_roundtrip(&conn, 2_000).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(25), raised)
        .await
        .expect("PMTUD should have raised the MTU");

    // The path shrinks: anything above the base MTU now vanishes silently.
    client_carrier
        .blackhole_above
        .store(1200, Ordering::Relaxed);
    server_carrier
        .blackhole_above
        .store(1200, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(30), echo_roundtrip(&conn, 300_000))
        .await
        .expect("transfer must recover from a PMTU blackhole");
    assert_eq!(conn.stats().current_mtu, 1200);

    conn.close(0, "done");
    srv.abort();
}

#[tokio::test]
async fn encrypted_parallel_streams_preserve_short_tails() {
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let pool = AdtpClientPool::new(base_client_config(listener.local_addr())).unwrap();
    let srv = spawn_echo_server(listener);
    let conn = pool.connect().await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            echo_roundtrip(&conn, 512 * 1024 + 7),
            echo_roundtrip(&conn, 193_031),
            echo_roundtrip(&conn, 413),
        );
    })
    .await
    .unwrap();
    conn.close(0, "done");
    srv.abort();
}

#[tokio::test]
async fn segmented_fallback_requeues_partial_send() {
    let (client, server, addr) = fault_pair(42201);
    client.fail_every.store(4, Ordering::Relaxed);
    let listener = AdtpListener::with_carrier(base_server_config(addr), server).unwrap();
    let srv = spawn_echo_server(listener);
    let mut cli_cfg = base_client_config(addr);
    cli_cfg.startup_overrides.initial_pacing_mib_s = Some(1024);
    let pool = AdtpClientPool::with_carrier(cli_cfg, client.clone()).unwrap();
    let conn = pool.connect().await.unwrap();
    client.fail_budget.store(8, Ordering::Relaxed);
    tokio::time::timeout(
        Duration::from_secs(20),
        echo_roundtrip(&conn, 1024 * 1024 + 3),
    )
    .await
    .unwrap();
    assert!(client.batch_attempts.load(Ordering::Relaxed) > 0);
    assert!(client.failed_sends.load(Ordering::Relaxed) > 0);
    conn.close(0, "done");
    srv.abort();
}

type Timed = (tokio::time::Instant, Vec<u8>);

/// One end of an in-memory link of 8 MB/s and 20 ms each way. With a paused clock the speed of
/// the computer does not matter.
struct LinkEnd {
    local: SocketAddr,
    peer: SocketAddr,
    busy_until: Mutex<tokio::time::Instant>,
    tx: mpsc::UnboundedSender<Timed>,
    rx: tokio::sync::Mutex<(mpsc::UnboundedReceiver<Timed>, Option<Timed>)>,
}

impl LinkEnd {
    fn pair(a: SocketAddr, b: SocketAddr) -> (Arc<Self>, Arc<Self>) {
        let (to_b, from_a) = mpsc::unbounded_channel();
        let (to_a, from_b) = mpsc::unbounded_channel();
        let end = |local, peer, tx, rx| {
            Arc::new(Self {
                local,
                peer,
                busy_until: Mutex::new(tokio::time::Instant::now()),
                tx,
                rx: tokio::sync::Mutex::new((rx, None)),
            })
        };
        (end(a, b, to_b, from_b), end(b, a, to_a, from_a))
    }
}

impl PacketCarrier for LinkEnd {
    fn max_inner_payload(&self, link_mtu: usize, _is_ipv6: bool) -> usize {
        link_mtu - 28
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn send_inner<'a>(&'a self, _dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        let mut busy_until = self.busy_until.lock().unwrap();
        *busy_until = tokio::time::Instant::now().max(*busy_until)
            + Duration::from_nanos(packet.len() as u64 * 125);
        let _ = self
            .tx
            .send((*busy_until + Duration::from_millis(20), packet.to_vec()));
        Box::pin(async { Ok(()) })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            let (rx, next) = &mut *guard;
            if next.is_none() {
                *next = Some(rx.recv().await.ok_or(io::ErrorKind::BrokenPipe)?);
            }
            // The packet stays in `next` if this future is dropped while waiting.
            tokio::time::sleep_until(next.as_ref().unwrap().0).await;
            let (_, packet) = next.take().unwrap();
            buf[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), self.peer))
        })
    }
}

/// The receiver of a request learns its rate and starts the reply with it.
#[tokio::test(start_paused = true)]
async fn e2e_retransmit_rx_hint_on_reply_and_reconnect() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (client_addr, addr) = (
            "10.0.0.1:1000".parse().unwrap(),
            "10.0.0.2:2000".parse().unwrap(),
        );
        let (client_link, server_link) = LinkEnd::pair(client_addr, addr);
        let mut server = base_server_config(addr);
        server.mode = AdtpMode::Retransmit;
        let listener = AdtpListener::with_carrier(server, server_link).unwrap();
        let mut client = base_client_config(addr);
        client.mode = AdtpMode::Retransmit;
        client.congestion.rx_warm_start = false;
        let pool = AdtpClientPool::with_carrier(client, client_link).unwrap();
        let conn = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();
        assert!(!remote.stats().rx_warm_started);
        let mut request = conn.open_stream().await.unwrap();
        let response = tokio::spawn(async move {
            let mut stream = remote.accept_stream().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data.len(), 2 * 1024 * 1024);
            stream.write_all(b"OK").await.unwrap();
            stream.shutdown().await.unwrap();
            remote
        });
        request
            .write_all(&vec![0x42; 2 * 1024 * 1024])
            .await
            .unwrap();
        request.shutdown().await.unwrap();
        let mut reply = Vec::new();
        request.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"OK");
        let remote = response.await.unwrap();
        assert!(remote.stats().rx_warm_started, "{:?}", remote.stats());
        assert!(!remote.stats().path_cache_hit);
        assert!(!conn.stats().rx_warm_started);
        remote.close(0, "done");
        remote.closed().await;
        conn.closed().await;
        let again = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();
        assert!(remote.stats().path_cache_hit && remote.stats().rx_warm_started);
        assert!(!again.stats().rx_warm_started);
        again.close(0, "done");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn multi_socket_stripes_across_distinct_client_ports_in_fec_and_retransmit() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let mut srv_cfg = base_server_config("127.0.0.1:0".parse().unwrap());
        srv_cfg.mode = mode;
        srv_cfg.max_paths = 8;
        let listener = AdtpListener::bind(srv_cfg).await.unwrap();
        let srv_addr = listener.local_addr();

        let mut cli_cfg = base_client_config(srv_addr);
        cli_cfg.mode = mode;
        cli_cfg.sockets = 4;
        let pool = AdtpClientPool::new(cli_cfg).unwrap();

        let conn = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();
        let echo_task = tokio::spawn(async move {
            let mut s = remote.accept_stream().await.unwrap();
            let mut data = Vec::new();
            s.read_to_end(&mut data).await.unwrap();
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
            remote
        });

        // A path that stalls for a moment does not count, which happens on a busy machine.
        let all_paths = async |side: &calibox_adtp::AdtpConnection| {
            while side.stats().active_paths != 4 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, all_paths(&conn))
            .await
            .expect("client must validate all 4 sockets");

        let payload = pattern(512 * 1024 + 13);
        let mut s = conn.open_stream().await.unwrap();
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload, "mode={mode:?} payload mismatch");

        let remote = echo_task.await.unwrap();
        for side in [&conn, &remote] {
            tokio::time::timeout(limit, all_paths(side))
                .await
                .expect("all 4 paths must stay up");
        }
        assert!(conn.stats().path_switches >= 3);
        conn.close(0, "done");
        remote.closed().await;
    }
}

/// Wrapper simulating a Fake-TCP 3-way handshake delay before forwarding inner ADTP packets.
struct GatedCarrier {
    inner: Arc<UdpCarrier>,
    ready: std::sync::atomic::AtomicBool,
    gate_delay: Duration,
}

impl GatedCarrier {
    fn new(inner: Arc<UdpCarrier>, gate_delay: Duration) -> Self {
        Self {
            inner,
            ready: std::sync::atomic::AtomicBool::new(false),
            gate_delay,
        }
    }
}

impl PacketCarrier for GatedCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.inner.max_inner_payload(link_mtu, is_ipv6)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            if !self.ready.load(Ordering::Relaxed) {
                tokio::time::sleep(self.gate_delay).await;
                self.ready.store(true, Ordering::Relaxed);
            }
            self.inner.send_inner(dst, packet).await
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        self.inner.recv_inner(buf)
    }
}

#[tokio::test]
async fn port_hopping_prevalidates_faketcp_and_udp_paths_with_zero_loss() {
    let listener = AdtpListener::bind(base_server_config("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let srv_addr = listener.local_addr();
    let created_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
    let ports_clone = Arc::clone(&created_ports);
    let factory: calibox_adtp::CarrierFactory = Arc::new(move |_dst: SocketAddr| {
        let ports_clone = Arc::clone(&ports_clone);
        Box::pin(async move {
            let udp = Arc::new(UdpCarrier::bind("127.0.0.1:0".parse().unwrap()).await?);
            let port = udp.local_addr()?.port();
            ports_clone.lock().unwrap().push(port);
            Ok(Arc::new(GatedCarrier::new(udp, Duration::from_millis(60)))
                as Arc<dyn PacketCarrier>)
        })
    });

    let mut cli_cfg = base_client_config(srv_addr);
    cli_cfg.sockets = 1;
    cli_cfg.hop_interval_sec = 5;
    let pool = AdtpClientPool::with_carrier_factory(cli_cfg, factory).unwrap();
    let conn = pool.connect().await.unwrap();
    let remote = listener.accept().await.unwrap();
    let srv = tokio::spawn(async move {
        let mut s = remote.accept_stream().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
        remote
    });

    // Stream continuously across the 5s port-hop rotation window.
    let mut s = conn.open_stream().await.unwrap();
    let mut total = Vec::new();
    let chunk = pattern(8192);
    for _ in 0..64 {
        s.write_all(&chunk).await.unwrap();
        total.extend_from_slice(&chunk);
        tokio::time::sleep(Duration::from_millis(90)).await;
    }
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, total);

    let remote = srv.await.unwrap();
    let ports = created_ports.lock().unwrap().clone();
    assert!(
        ports.len() >= 2,
        "expected at least one hopped carrier, got {ports:?}"
    );
    assert_ne!(
        ports[0], ports[1],
        "hopped carrier must bind a fresh local port"
    );
    assert!(
        conn.stats().path_switches >= 1,
        "expected path_switches >= 1, got {:?}",
        conn.stats()
    );
    conn.close(0, "done");
    remote.closed().await;
}

#[tokio::test(start_paused = true)]
async fn e2e_carrier_send_error_requeue_keeps_datagram_queue_bounded() {
    use bytes::{BufMut, BytesMut};

    let max_queue_bytes = calibox_adtp::AdtpPerf::default().conn_window;
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let port = if mode == AdtpMode::Fec { 42301 } else { 42311 };
        let (client_carrier, server_carrier, server_addr) = fault_pair(port);
        let mut srv_cfg = base_server_config(server_addr);
        srv_cfg.mode = mode;
        let mut cli_cfg = base_client_config(server_addr);
        cli_cfg.mode = mode;

        let listener = AdtpListener::with_carrier(srv_cfg, server_carrier).unwrap();
        let pool = AdtpClientPool::with_carrier(cli_cfg, client_carrier.clone()).unwrap();
        let conn = pool.connect().await.unwrap();
        let remote = listener.accept().await.unwrap();

        let rx = tokio::spawn(async move {
            let mut seqs = Vec::new();
            let mut bytes = 0usize;
            while let Ok(Ok(dg)) =
                tokio::time::timeout(Duration::from_millis(500), remote.recv_datagram()).await
            {
                let seq = u64::from_be_bytes(dg[0..8].try_into().unwrap());
                bytes += dg.len();
                seqs.push(seq);
            }
            (seqs, bytes, remote)
        });

        client_carrier.fail_every.store(1, Ordering::Relaxed);
        client_carrier.fail_budget.store(4, Ordering::Relaxed);

        for seq in 0..5500u64 {
            let mut b = BytesMut::with_capacity(1000);
            b.put_u64(seq);
            b.put_bytes(0x6c, 992);
            conn.send_datagram(b.freeze()).unwrap();
        }

        let (seqs, received_bytes, remote) = rx.await.unwrap();
        assert_eq!(client_carrier.failed_sends.load(Ordering::Relaxed), 4);
        assert!(
            received_bytes <= max_queue_bytes,
            "{mode:?}: requeue_unsent delivered {received_bytes} B > {max_queue_bytes} B"
        );
        assert!(
            received_bytes >= (max_queue_bytes * 3) / 4,
            "{mode:?}: delivered too few bytes: {received_bytes}"
        );
        let min_seq = *seqs.iter().min().unwrap();
        let max_seq = *seqs.iter().max().unwrap();
        assert!(
            min_seq >= 1200,
            "{mode:?}: oldest datagrams should not survive requeue_unsent overflow, got min_seq={min_seq}"
        );
        assert_eq!(
            max_seq, 5499,
            "{mode:?}: newest datagram must arrive, got max_seq={max_seq}"
        );
        conn.close(0, "done");
        remote.closed().await;
    }
}
