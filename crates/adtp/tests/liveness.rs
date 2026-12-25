//! What happens to a connection whose server restarted, slept, or cannot be reached.

mod net;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use calibox_adtp::carrier::PacketCarrier;
use calibox_adtp::crypto::{
    ADTP_VERSION, DirectionKeys, derive_handshake_mac_keys, derive_psk_id, generate_x25519_keypair,
    now_unix_ms,
};
use calibox_adtp::wire::{
    Capabilities, ClientHello, Frame, PacketHeader, seal_client_hello, seal_short_packet,
};
use calibox_adtp::{AdtpClientPool, AdtpMode, AdtpStream, CipherSuite, ClientConfig, ServerConfig};
use net::{Net, SERVER};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};

const PSK: [u8; 32] = [0x42; 32];
const RTT: Duration = Duration::from_millis(200);
const SEC: Duration = Duration::from_secs(1);

fn configs(mode: AdtpMode, cipher: CipherSuite, psk: bool) -> (ServerConfig, ClientConfig) {
    let server = ServerConfig {
        psks: if psk { vec![PSK] } else { Vec::new() },
        cipher,
        mode,
        ..Default::default()
    };
    let client = ClientConfig {
        server_addr: SERVER.parse().unwrap(),
        psk: psk.then_some(PSK),
        cipher,
        mode,
        ..Default::default()
    };
    (server, client)
}

fn plain() -> (ServerConfig, ClientConfig) {
    configs(AdtpMode::Fec, CipherSuite::None, false)
}

async fn echo(stream: &mut AdtpStream) -> io::Result<()> {
    stream.write_all(b"hello").await?;
    stream.flush().await?;
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"hello");
    Ok(())
}

/// Open a stream and use it once.
async fn visit(pool: &AdtpClientPool) -> AdtpStream {
    let mut stream = pool.open_stream().await.unwrap();
    echo(&mut stream).await.unwrap();
    stream
}

#[tokio::test(start_paused = true)]
async fn a_restarted_server_costs_about_a_second() {
    for (mode, cipher, psk) in [
        (AdtpMode::Fec, CipherSuite::None, false),
        (AdtpMode::Fec, CipherSuite::None, true),
        (AdtpMode::Retransmit, CipherSuite::ChaCha20Poly1305, true),
    ] {
        let net = Net::new(RTT / 2);
        let (server, client) = configs(mode, cipher, psk);
        net.serve(server.clone());
        let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
        let mut old = visit(&pool).await;
        sleep(SEC * 3).await;

        let accepted = net.serve(server);
        let restarted = Instant::now();
        let error = timeout(SEC * 5, echo(&mut old)).await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(error.to_string().contains("does not know"), "{error}");
        visit(&pool).await;
        let took = restarted.elapsed();
        println!("{mode:?} {cipher:?}: working again after {took:?}");
        assert!(took < Duration::from_millis(2200), "{took:?}");
        assert_eq!(accepted.load(Ordering::Relaxed), 1, "asking opens nothing");
    }
}

#[tokio::test(start_paused = true)]
async fn a_restarted_server_is_noticed_with_several_sockets() {
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let net = Net::new(RTT / 2);
        let (server, mut client) = configs(mode, CipherSuite::None, false);
        client.sockets = 4;
        net.serve(server.clone());
        let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
        let mut old = visit(&pool).await;
        sleep(SEC * 3).await;
        net.serve(server);
        let error = timeout(SEC * 5, echo(&mut old)).await.unwrap().unwrap_err();
        assert!(error.to_string().contains("does not know"), "{error}");
        visit(&pool).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_flow_does_not_wait_for_the_verdict() {
    let net = Net::new(RTT / 2);
    let (server, client) = plain();
    net.serve(server.clone());
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut old = visit(&pool).await;
    // The server never answers the question about the old connection, as if it still knew it.
    net.serve(server);
    net.set_rule(|src, _, packet| {
        let header = PacketHeader::decode(packet).unwrap();
        let asked = src.port() == 1001 && header.is_client_hello();
        (!asked).then_some(Duration::ZERO)
    });
    old.write_all(b"lost").await.unwrap();
    // The doubt comes 1.2 seconds after the last packet of the old server.
    sleep(SEC * 3 / 2).await;
    let start = Instant::now();
    visit(&pool).await;
    assert!(start.elapsed() < RTT * 5 / 2, "{:?}", start.elapsed());
}

/// Nobody uses the connection when the server restarts. The next flow must not notice.
#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_replaced_in_time() {
    for tell in [false, true] {
        let net = Net::new(RTT / 2);
        let (server, client) = plain();
        net.serve(server.clone());
        let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
        drop(visit(&pool).await);
        sleep(SEC * 2).await;
        net.serve(server);
        if tell {
            pool.on_network_changed();
            sleep(SEC * 2).await;
        } else {
            sleep(SEC * 17).await;
        }
        visit(&pool).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_outage_of_seconds_ends_nothing() {
    for cipher in [CipherSuite::None, CipherSuite::ChaCha20Poly1305] {
        let net = Net::new(RTT / 2);
        let (server, client) = configs(AdtpMode::Fec, cipher, true);
        let accepted = net.serve(server);
        let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
        let mut stream = visit(&pool).await;
        let cid = pool.get_connection().await.unwrap().cid();
        for outage in [2, 4, 8] {
            net.set_rule(|_, _, _| None);
            let open = async { echo(&mut stream).await.unwrap() };
            let new = async {
                sleep(SEC * 3 / 2).await;
                drop(visit(&pool).await);
            };
            let network = async {
                sleep(SEC * outage).await;
                net.lossless();
            };
            tokio::join!(open, new, network);
            sleep(SEC * 5).await;
            assert_eq!(pool.get_connection().await.unwrap().cid(), cid);
        }
        echo(&mut stream).await.unwrap();
        // When the network is back, the CLIENT_HELLO of the new flow can arrive before the old
        // connection is heard. The client drops it then, but the server has answered it.
        assert!(accepted.load(Ordering::Relaxed) <= 4);
    }
}

#[tokio::test(start_paused = true)]
async fn heavy_loss_ends_nothing() {
    let net = Net::new(RTT / 2);
    let (server, client) = plain();
    net.serve(server);
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut stream = visit(&pool).await;
    let mut n = 0u32;
    // 40 % in each direction.
    net.set_rule(move |_, _, _| {
        n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        ((n >> 16) % 10 >= 4).then_some(Duration::ZERO)
    });
    for _ in 0..200 {
        echo(&mut stream).await.unwrap();
    }
}

/// Between 0.2 and 1.8 seconds for every round trip, in any order.
#[tokio::test(start_paused = true)]
async fn jitter_ends_nothing() {
    let net = Net::new(RTT / 2);
    let (server, client) = plain();
    net.serve(server);
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut stream = visit(&pool).await;
    let mut n = 0u32;
    net.set_rule(move |_, _, _| {
        n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        Some(Duration::from_millis(u64::from((n >> 16) % 800)))
    });
    for i in 0..200 {
        echo(&mut stream).await.unwrap();
        sleep(SEC * (i % 4)).await;
    }
}

/// Every answer takes longer than the usual patience.
#[tokio::test(start_paused = true)]
async fn a_very_slow_path_keeps_its_connection() {
    let net = Net::new(SEC);
    let (server, client) = plain();
    let accepted = net.serve(server);
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut stream = visit(&pool).await;
    let cid = pool.get_connection().await.unwrap().cid();
    let before = accepted.load(Ordering::Relaxed);
    for i in 0..20 {
        echo(&mut stream).await.unwrap();
        sleep(SEC * (i % 4)).await;
        assert_eq!(pool.get_connection().await.unwrap().cid(), cid);
    }
    assert_eq!(accepted.load(Ordering::Relaxed), before);
}

/// The server lives and knows the connection, but its 5-tuple is blocked.
#[tokio::test(start_paused = true)]
async fn a_blocked_path_is_left_behind() {
    let net = Net::new(RTT / 2);
    let (server, client) = plain();
    net.serve(server);
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut old = visit(&pool).await;
    net.set_rule(|src, dst, _| {
        (src.port() != 1000 && dst.port() != 1000).then_some(Duration::ZERO)
    });
    let start = Instant::now();
    let error = timeout(SEC * 10, echo(&mut old))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error.to_string().contains("new connections only"),
        "{error}"
    );
    println!("gave up a blocked path after {:?}", start.elapsed());
    visit(&pool).await;
}

/// One socket for everything: there is no second connection to compare with.
#[tokio::test(start_paused = true)]
async fn a_fixed_carrier_recovers_after_ten_seconds() {
    let net = Net::new(RTT / 2);
    let (server, client) = plain();
    net.serve(server.clone());
    let socket = net.bind("10.0.0.1:7".parse().unwrap());
    let pool = AdtpClientPool::with_carrier(client, socket).unwrap();
    let mut old = visit(&pool).await;
    net.serve(server);
    let start = Instant::now();
    timeout(SEC * 12, echo(&mut old))
        .await
        .unwrap()
        .unwrap_err();
    assert!(start.elapsed() > SEC * 9);
    visit(&pool).await;
}

fn question(cid: u32, psk: [u8; 32]) -> Vec<u8> {
    let nonce: [u8; 16] = rand::random();
    let hello = ClientHello {
        psk_id: derive_psk_id(&psk),
        client_nonce: nonce,
        timestamp_ms: now_unix_ms(),
        client_ephemeral_pk: generate_x25519_keypair().1,
        client_version: ADTP_VERSION,
        supported_versions: vec![ADTP_VERSION],
        mode: AdtpMode::Fec,
        capabilities: Capabilities::default(),
        retry_token: Vec::new(),
        check_only: true,
        early_frames: Vec::new(),
    };
    let (mac, _) = derive_handshake_mac_keys(&psk, &nonce, ADTP_VERSION);
    seal_client_hello(cid, &hello, None, Some(&mac)).unwrap()
}

/// A stranger learns nothing, and nobody can end a connection by asking.
#[tokio::test(start_paused = true)]
async fn only_an_authenticated_question_about_an_unknown_connection_is_answered() {
    let net = Net::new(RTT / 2);
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::None, true);
    let accepted = net.serve(server);
    let pool = AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap();
    let mut stream = visit(&pool).await;
    let known = pool.get_connection().await.unwrap().cid();

    let mut ping = Vec::new();
    Frame::Ping.encode(&mut ping);
    let short = seal_short_packet(&DirectionKeys::none(), 0x7777_0000, 9, 0, &ping).unwrap();
    let genuine = question(0x7777_0000, PSK);
    let mut buf = [0; 2048];
    for (port, packet, answered) in [
        (1, short, false),
        (2, question(0x7777_0000, [9; 32]), false),
        (3, question(known, PSK), false),
        (4, genuine.clone(), true),
    ] {
        let end = net.bind(SocketAddr::from(([10, 0, 0, 9], port)));
        let to = SERVER.parse().unwrap();
        end.send_inner(to, &packet).await.unwrap();
        let answer = timeout(SEC * 5, end.recv_inner(&mut buf)).await;
        assert_eq!(answer.is_ok(), answered, "case {port}");
        if let Ok(Ok((len, _))) = answer {
            assert!(len <= packet.len(), "{len} for {}", packet.len());
            let more = timeout(SEC * 5, end.recv_inner(&mut buf)).await;
            assert!(more.is_err(), "one answer for one question");
        }
    }
    echo(&mut stream).await.unwrap();
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
}
