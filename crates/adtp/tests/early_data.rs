//! Data that a client sends before the server has answered: round trips, loss, refusal, replay.

mod net;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use calibox_adtp::carrier::PacketCarrier;
use calibox_adtp::wire::{PacketHeader, PacketType};
use calibox_adtp::{AdtpClientPool, AdtpMode, CipherSuite, ClientConfig, ServerConfig};
use net::{Net, SERVER, configs};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};

const RTT: Duration = Duration::from_millis(100);
const SEC: Duration = Duration::from_secs(1);
/// A server does not take early data when it has just started.
const WARM_UP: Duration = Duration::from_secs(31);

const KINDS: [(AdtpMode, CipherSuite, bool); 5] = [
    (AdtpMode::Fec, CipherSuite::None, false),
    (AdtpMode::Fec, CipherSuite::None, true),
    (AdtpMode::Fec, CipherSuite::ChaCha20Poly1305, true),
    (AdtpMode::Retransmit, CipherSuite::Aes128Gcm, true),
    (AdtpMode::Retransmit, CipherSuite::None, false),
];

/// As large as that of a browser, so it takes two packets.
fn client_hello() -> Vec<u8> {
    let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
    hello.extend((hello.len()..1792).map(|i| i as u8));
    hello
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, data: &[u8]) -> io::Result<()> {
    stream.write_all(data).await?;
    stream.flush().await?;
    let mut reply = vec![0; data.len()];
    stream.read_exact(&mut reply).await?;
    assert_eq!(reply, data);
    Ok(())
}

async fn visit(pool: &AdtpClientPool, data: &[u8]) -> io::Result<()> {
    let stream = pool.open_stream().await?;
    exchange(stream.early_gate().watch(stream), data).await
}

async fn warm_net(server: ServerConfig) -> Arc<Net> {
    let net = Net::new(RTT / 2);
    net.serve(server);
    sleep(WARM_UP).await;
    net
}

fn pool(net: &Arc<Net>, client: ClientConfig) -> AdtpClientPool {
    AdtpClientPool::with_carrier_factory(client, net.factory()).unwrap()
}

fn round_trips(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() / RTT.as_secs_f64()
}

#[tokio::test(start_paused = true)]
async fn a_cold_client_hello_takes_one_round_trip() {
    for (mode, cipher, psk) in KINDS {
        let (server, client) = configs(mode, cipher, psk);
        let net = warm_net(server).await;
        for (early, data, expected) in [
            (true, client_hello(), 1.0),
            (false, client_hello(), 2.0),
            (true, b"GET / HTTP/1.1\r\n\r\n".to_vec(), 2.0),
        ] {
            let client = ClientConfig {
                enable_zero_rtt: Some(early),
                ..client.clone()
            };
            let pool = pool(&net, client);
            let start = Instant::now();
            visit(&pool, &data).await.unwrap();
            let took = round_trips(start);
            println!(
                "{mode:?} {cipher:?} early={early} {} bytes: {took:.2} RTT",
                data.len()
            );
            assert!(took >= expected && took < expected + 0.15, "{took}");
            // An open connection needs one anyway.
            let start = Instant::now();
            visit(&pool, &data).await.unwrap();
            assert!(round_trips(start) < 1.15);
        }
    }
}

/// A proxy protocol writes its header first, and the application follows a moment later.
#[tokio::test(start_paused = true)]
async fn a_syn_waits_for_the_client_hello_behind_a_header() {
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::ChaCha20Poly1305, true);
    let net = warm_net(server).await;
    *net.syn_room.lock().unwrap() = Some(1380);
    let hello = client_hello()[..517].to_vec();
    let request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
    for (data, pause, sent_after, packets) in [
        (&hello, 0, 0, 2),
        (&hello, 5, 5, 2),
        (&hello, 30, 10, 1),
        (&request, 5, 10, 1),
    ] {
        net.syns.lock().unwrap().clear();
        let pool = pool(&net, client.clone());
        let start = Instant::now();
        let mut stream = pool.open_stream().await.unwrap();
        let gate = stream.early_gate();
        stream.write_all(&[7; 26]).await.unwrap();
        sleep(Duration::from_millis(pause)).await;
        let mut stream = gate.watch(stream);
        stream.write_all(data).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = vec![0; 26 + data.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!((&reply[..26], &reply[26..]), (&[7; 26][..], &data[..]));
        let (at, count) = net.syns.lock().unwrap()[0];
        let what = format!("{} bytes after {pause} ms", data.len());
        assert_eq!(count, packets, "{what}");
        let waited = (at - start).as_millis();
        assert!(
            (sent_after..=sent_after + 2).contains(&waited),
            "{what}: {waited} ms"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_cold_datagram_takes_one_round_trip() {
    for (mode, cipher, psk) in KINDS {
        let (server, client) = configs(mode, cipher, psk);
        let net = warm_net(server).await;
        let pool = pool(&net, client);
        let start = Instant::now();
        let conn = pool.get_connection().await.unwrap();
        for i in 0..4u8 {
            conn.send_datagram(Bytes::from(vec![i; 900])).unwrap();
        }
        for i in 0..4u8 {
            assert_eq!(conn.recv_datagram().await.unwrap(), vec![i; 900]);
        }
        let took = round_trips(start);
        assert!(took < 1.15, "{took}");
    }
}

/// More than the first flight takes is not lost.
#[tokio::test(start_paused = true)]
async fn a_long_first_write_is_complete() {
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::ChaCha20Poly1305, true);
    let net = warm_net(server).await;
    let early = Arc::new(Mutex::new(0));
    let count = early.clone();
    net.set_rule(move |_, _, packet| {
        let header = PacketHeader::decode(packet).unwrap();
        *count.lock().unwrap() += u32::from(header.pkt_type == PacketType::EarlyData);
        Some(Duration::ZERO)
    });
    let mut data = client_hello();
    data.resize(200_000, 7);
    visit(&pool(&net, client), &data).await.unwrap();
    assert_eq!(*early.lock().unwrap(), 10);
}

#[tokio::test(start_paused = true)]
async fn flows_share_the_connection_that_is_being_opened() {
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::None, true);
    let net = Net::new(RTT / 2);
    let accepted = net.serve(server);
    sleep(WARM_UP).await;
    let pool = Arc::new(pool(&net, client));
    let start = Instant::now();
    let flows: Vec<_> = (0..4)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { visit(&pool, &client_hello()).await.unwrap() })
        })
        .collect();
    for flow in flows {
        flow.await.unwrap();
    }
    assert!(round_trips(start) < 1.15, "{}", round_trips(start));
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    assert_eq!(net.flows.load(Ordering::Relaxed), 4);
}

/// Lose or delay every packet of the first flights in turn.
#[tokio::test(start_paused = true)]
async fn loss_and_reordering_lose_and_repeat_nothing() {
    for kind in KINDS {
        lose_or_delay_each_packet(kind, 1).await;
    }
}

#[tokio::test(start_paused = true)]
async fn loss_and_reordering_with_several_sockets() {
    for kind in [KINDS[1], KINDS[3]] {
        lose_or_delay_each_packet(kind, 4).await;
    }
}

async fn lose_or_delay_each_packet(
    (mode, cipher, psk): (AdtpMode, CipherSuite, bool),
    sockets: u8,
) {
    let (server, mut client) = configs(mode, cipher, psk);
    client.sockets = sockets;
    let net = warm_net(server).await;
    for victim in 0..8 {
        for fate in [None, Some(RTT / 4), Some(RTT * 3)] {
            let mut n = 0;
            net.set_rule(move |_, _, _| {
                n += 1;
                if n == victim + 1 {
                    fate
                } else {
                    Some(Duration::ZERO)
                }
            });
            let flows = net.flows.load(Ordering::Relaxed);
            let pool = pool(&net, client.clone());
            let start = Instant::now();
            timeout(SEC * 5, visit(&pool, &client_hello()))
                .await
                .unwrap_or_else(|_| panic!("{mode:?} {cipher:?} {victim} {fate:?}"))
                .unwrap();
            assert!(start.elapsed() < SEC * 2, "{:?}", start.elapsed());
            assert_eq!(net.flows.load(Ordering::Relaxed), flows + 1);
        }
    }
}

/// The first flight leaves before it is known that packet numbers name a path, on path 0. The
/// other sockets join later. A number belongs to one packet per key and direction. Encryption hides
/// it, but does not change how packets are numbered.
#[tokio::test(start_paused = true)]
async fn several_sockets_share_no_packet_number_with_early_data() {
    for (mode, cipher, psk) in KINDS {
        let (server, mut client) = configs(mode, cipher, psk);
        client.sockets = 4;
        let net = warm_net(server).await;
        let sent = Arc::new(Mutex::new(HashMap::new()));
        let ports = Arc::new(Mutex::new(HashSet::new()));
        let (log, used) = (sent.clone(), ports.clone());
        net.set_rule(move |from, to, packet| {
            let header = PacketHeader::decode(packet).unwrap();
            let up = to.port() == 443;
            if up {
                used.lock().unwrap().insert(from.port());
            }
            // The CLIENT_HELLO has the same key as early data.
            let before = header.pkt_type != PacketType::Short;
            let key = (up, before, header.pn);
            if cipher == CipherSuite::None {
                let known = log.lock().unwrap().insert(key, packet.to_vec());
                assert!(known.is_none_or(|k| k == packet), "{mode:?} {header:?}");
            }
            Some(Duration::ZERO)
        });
        let pool = pool(&net, client);
        let start = Instant::now();
        let stream = pool.open_stream().await.unwrap();
        let mut stream = stream.early_gate().watch(stream);
        exchange(&mut stream, &client_hello()).await.unwrap();
        assert!(round_trips(start) < 1.15, "{}", round_trips(start));
        assert!(
            pool.get_connection()
                .await
                .unwrap()
                .stats()
                .zero_rtt_accepted
        );
        exchange(&mut stream, &vec![7; 200_000]).await.unwrap();
        sleep(SEC).await;
        exchange(&mut stream, &vec![8; 200_000]).await.unwrap();

        assert_eq!(ports.lock().unwrap().len(), 4);
        if cipher != CipherSuite::None {
            continue;
        }
        let sent = sent.lock().unwrap();
        let early = |e: bool| sent.keys().filter(move |k| k.0 && k.1 == e).map(|k| k.2);
        assert!(
            early(true).max().unwrap() >= 2,
            "a CLIENT_HELLO and two packets"
        );
        // Both use the number space of path 0.
        assert!(early(false).min().unwrap() > early(true).max().unwrap());
    }
}

/// The server gives a connection, but the data has to come again.
#[tokio::test(start_paused = true)]
async fn refused_data_is_sent_again() {
    for (mode, cipher, psk) in KINDS {
        let (server, client) = configs(mode, cipher, psk);
        let forbids = ServerConfig {
            allow_zero_rtt: false,
            ..server.clone()
        };
        for (server, age) in [(forbids, WARM_UP), (server, SEC)] {
            let net = Net::new(RTT / 2);
            net.serve(server);
            sleep(age).await;
            let pool = pool(&net, client.clone());
            let start = Instant::now();
            let conn = pool.get_connection().await.unwrap();
            conn.send_datagram(Bytes::from_static(b"datagram")).unwrap();
            visit(&pool, &client_hello()).await.unwrap();
            assert_eq!(conn.recv_datagram().await.unwrap(), "datagram");
            let took = round_trips(start);
            assert!((2.0..2.2).contains(&took), "{took}");
            assert_eq!(net.flows.load(Ordering::Relaxed), 2);
            assert!(!conn.stats().zero_rtt_accepted);
        }
    }
}

/// With a full replay cache every CLIENT_HELLO has to come twice, with a token.
#[tokio::test(start_paused = true)]
async fn a_full_replay_cache_only_costs_time() {
    for (mode, cipher, psk) in KINDS {
        let (mut server, client) = configs(mode, cipher, psk);
        server.replay_cache_capacity = 16;
        let net = warm_net(server).await;
        for n in 0..20u64 {
            let start = Instant::now();
            visit(&pool(&net, client.clone()), &client_hello())
                .await
                .unwrap();
            let took = round_trips(start);
            assert!(took < if n < 16 { 1.15 } else { 3.2 }, "{n}: {took}");
            assert_eq!(net.flows.load(Ordering::Relaxed), n + 1);
        }
    }
}

/// Someone sends the first flight of a client again, to the same server and to its successor.
#[tokio::test(start_paused = true)]
async fn a_recorded_first_flight_starts_no_flow() {
    for (mode, cipher, psk) in KINDS {
        let (server, client) = configs(mode, cipher, psk);
        let net = warm_net(server.clone()).await;
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let log = recorded.clone();
        net.set_rule(move |_, to, packet| {
            if to.port() == 443 {
                log.lock().unwrap().push(packet.to_vec());
            }
            Some(Duration::ZERO)
        });
        visit(&pool(&net, client), &client_hello()).await.unwrap();
        net.lossless();
        assert_eq!(net.flows.load(Ordering::Relaxed), 1);
        let recorded = recorded.lock().unwrap().clone();
        for restarted in [false, true] {
            if restarted {
                net.serve(server.clone());
                sleep(SEC).await;
            }
            let attacker = net.bind(SocketAddr::from(([10, 0, 0, 9], 9)));
            for packet in &recorded[..3] {
                let to = SERVER.parse().unwrap();
                attacker.send_inner(to, packet).await.unwrap();
            }
            sleep(SEC).await;
            assert_eq!(net.flows.load(Ordering::Relaxed), 1, "{restarted}");
        }
    }
}

/// The new connection of a growing pool fails, but the one before it survives the outage.
#[tokio::test(start_paused = true)]
async fn an_outage_does_not_end_the_flow_of_a_growing_pool() {
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::None, true);
    let net = warm_net(server).await;
    let client = ClientConfig {
        max_pool_connections: 2,
        ..client
    };
    let pool = pool(&net, client);
    let mut first = pool.open_stream().await.unwrap();
    exchange(&mut first, b"hello").await.unwrap();
    net.set_rule(|_, _, _| None);
    let network = async {
        sleep(SEC * 8).await;
        net.lossless();
    };
    let new = async {
        sleep(SEC / 2).await;
        visit(&pool, &client_hello()).await
    };
    let (old, new, ()) = tokio::join!(exchange(&mut first, b"again"), new, network);
    old.unwrap();
    new.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_server_ends_the_flow() {
    let (server, client) = configs(AdtpMode::Fec, CipherSuite::None, false);
    let net = Net::new(RTT / 2);
    let pool = pool(&net, client);
    let start = Instant::now();
    let error = visit(&pool, &client_hello()).await.unwrap_err();
    assert!(error.to_string().contains("does not answer"), "{error}");
    assert!(start.elapsed() <= SEC * 5);
    // The next one learns it before it starts, until a connection works again.
    assert!(pool.open_stream().await.is_err());
    net.serve(server);
    visit(&pool, &client_hello()).await.unwrap();
}
