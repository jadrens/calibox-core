use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

use super::client::Client;
use super::packet::{INITIAL, InitialKeys, ZERO_RTT, crypto_frame, parse_long};
use super::server::Server;
use super::*;
use crate::wire::decode_varint;

const PSK: [u8; 32] = [0x42; 32];
const OTHER_PSK: [u8; 32] = [0x17; 32];
const SNI: &str = "www.example.com";

fn addr(n: u32) -> SocketAddr {
    SocketAddr::new(
        std::net::Ipv4Addr::from(0x0a00_0000 + n).into(),
        40_000 + (n % 1000) as u16,
    )
}

/// An ADTP handshake packet: type `Init` and readable content.
fn hello(len: usize) -> Vec<u8> {
    let mut packet = vec![0x13; len];
    packet[1..].fill(b'h');
    packet
}

/// An encrypted ADTP data packet: a constant header, then what looks like ciphertext and tag.
fn data(rng: &mut StdRng, len: usize) -> Vec<u8> {
    let mut packet = vec![0; len];
    rng.fill_bytes(&mut packet[10..]);
    packet[..10].copy_from_slice(&[0x10, 0x15, 1, 2, 3, 4, 5, 6, 7, 8]);
    packet
}

fn server_gets(server: &Server, src: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
    let mut buf = datagram.to_vec();
    let packet = server.accept(&mut buf, src)?;
    Some(buf[packet].to_vec())
}

fn client_gets(client: &Client, datagram: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let mut buf = datagram.to_vec();
    let (packet, reply) = client.accept(&mut buf)?;
    Some((buf[packet].to_vec(), reply))
}

fn client_sends(client: &Client, packet: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if client.frame(packet, &mut out) {
        vec![out]
    } else {
        client.open_with(packet, Instant::now())
    }
}

fn server_sends(server: &Server, dst: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if server.frame(dst, packet, &mut out) {
        vec![out]
    } else {
        server.open_with(dst, packet)
    }
}

/// A client and a server after the opening, and the bytes both have sent.
fn opened(server: &Server, src: SocketAddr, psk: &[u8; 32]) -> Client {
    let client = Client::new(psk, SNI);
    for datagram in client_sends(&client, &hello(200)) {
        server_gets(server, src, &datagram);
    }
    for datagram in server_sends(server, src, &hello(150)) {
        if let Some((_, Some(reply))) = client_gets(&client, &datagram) {
            server_gets(server, src, &reply);
        }
    }
    assert!(client.dcid().is_some());
    client
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn initial_protection_matches_rfc9001_appendix_a() {
    let dcid = unhex("8394c8f03e515708");
    let hello = unhex(
        "010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
         04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
         616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
         04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
         baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
         0d0010000e0403050306030203080408 050806002d00020101001c0002400100
         3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
         75300901100f088394c8f03e51570806 048000ffff",
    );
    let mut frames = Vec::new();
    crypto_frame(&mut frames, 0, &hello);
    frames.resize(1162, 0);
    let mut packet = Vec::new();
    InitialKeys::client(&dcid).seal(&mut packet, &dcid, &[], 2, 4, &frames);
    assert_eq!(packet.len(), 1200);
    let start = unhex(
        "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
         d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399",
    );
    assert_eq!(packet[..64], start);
    // The tag covers every byte in between.
    assert_eq!(packet[1184..], unhex("e221af44860018ab0856972e194cd934"));

    let payload = unhex(
        "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
         020304",
    );
    let mut packet = Vec::new();
    let scid = unhex("f067a5502a4262b5");
    InitialKeys::server(&dcid).seal(&mut packet, &[], &scid, 1, 2, &payload);
    let expected = unhex(
        "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
         5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
         dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
         022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
         2158407dd074ee",
    );
    assert_eq!(packet, expected);
}

/// Decrypt an Initial with rustls, which shares no code with the carrier. Returns the header, the
/// packet number and the frames.
fn rustls_opens(datagram: &[u8], dcid: &[u8], from_server: bool) -> (Vec<u8>, u64, Vec<u8>) {
    use rustls::quic::Version;
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .unwrap();
    let side = if from_server {
        rustls::Side::Client
    } else {
        rustls::Side::Server
    };
    let keys = suite.keys(dcid, side, Version::V1).remote;
    let long = parse_long(datagram).unwrap();
    assert_eq!(long.ty, INITIAL);
    let (head, body) = datagram[..long.body.end].split_at(long.body.start);
    let (mut head, mut body) = (head.to_vec(), body.to_vec());
    let (pn, rest) = body.split_at_mut(4);
    keys.header
        .decrypt_in_place(&rest[..16], &mut head[0], pn)
        .unwrap();
    assert_eq!(head[0] & 0x0c, 0, "reserved bits");
    let pn_len = usize::from(head[0] & 3) + 1;
    let pn = body[..pn_len].iter().fold(0, |n, &b| n << 8 | u64::from(b));
    head.extend_from_slice(&body[..pn_len]);
    let frames = keys
        .packet
        .decrypt_in_place(pn, &head, &mut body[pn_len..])
        .unwrap()
        .to_vec();
    (head, pn, frames)
}

/// The acknowledged range and the CRYPTO data at offset zero. Anything else must be PADDING.
fn frames_of(mut frames: &[u8]) -> (Option<std::ops::RangeInclusive<u64>>, Vec<u8>) {
    let (mut acked, mut crypto) = (None, Vec::new());
    while let Some((&ty, rest)) = frames.split_first() {
        frames = rest;
        let mut field = || {
            let (value, n) = decode_varint(frames).unwrap();
            frames = &frames[n..];
            value
        };
        match ty {
            0 => {}
            2 => {
                let (largest, _delay, ranges, first) = (field(), field(), field(), field());
                assert_eq!(ranges, 0);
                acked = Some(largest - first..=largest);
            }
            6 => {
                assert_eq!(field(), 0);
                let len = field() as usize;
                crypto = frames[..len].to_vec();
                frames = &frames[len..];
            }
            _ => panic!("unexpected frame {ty}"),
        }
    }
    (acked, crypto)
}

/// quinn takes the client's opening for a new connection, reads the ClientHello and starts to
/// answer it with a handshake of its own.
#[test]
fn a_real_quic_server_accepts_the_client_hello() {
    use quinn_proto::crypto::rustls::{HandshakeData, QuicServerConfig};
    use quinn_proto::{DatagramEvent, Endpoint, EndpointConfig, ServerConfig};

    let cert = rcgen::generate_simple_self_signed(vec![SNI.to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = Arc::new(ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).unwrap(),
    )));

    for sni in [SNI, "a.example", &"long-label.".repeat(20)[..219]] {
        let mut endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::clone(&config)),
            true,
            None,
        );
        let mut connection = None;
        let mut buf = Vec::new();
        for datagram in Client::new(&PSK, sni).open_with(&hello(200), Instant::now()) {
            let now = std::time::Instant::now();
            let bytes = BytesMut::from(&datagram[..]);
            match endpoint.handle(now, addr(1), None, None, bytes, &mut buf) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    let accepted = endpoint.accept(incoming, now, &mut buf, None);
                    connection = Some(accepted.map_err(|e| e.cause).unwrap());
                }
                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                    let (known, connection) = connection.as_mut().unwrap();
                    assert_eq!(*known, handle);
                    connection.handle_event(event);
                }
                Some(DatagramEvent::Response(_)) => panic!("refused"),
                None => {}
            }
        }
        let (_, mut connection) = connection.unwrap();
        while let Some(event) = connection.poll() {
            assert!(
                matches!(event, quinn_proto::Event::HandshakeDataReady),
                "{event:?}"
            );
        }
        let seen = connection.crypto_session().handshake_data().unwrap();
        let seen = seen.downcast::<HandshakeData>().unwrap();
        assert_eq!(seen.server_name.as_deref(), Some(sni));
        assert_eq!(seen.protocol.as_deref(), Some(&b"h3"[..]));
        buf.clear();
        assert!(
            connection
                .poll_transmit(std::time::Instant::now(), 1, &mut buf)
                .is_some()
        );
        assert!(!connection.is_closed());
    }
}

#[test]
fn the_opening_has_the_layout_of_a_resumed_quic_handshake() {
    let server = Server::new(&[PSK]);
    let client = Client::new(&PSK, SNI);
    let first = client.open_with(&hello(200), Instant::now());
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|d| d.len() == DATAGRAM));
    let dcid = first[0][6..14].to_vec();
    let mut early = None;
    for (n, datagram) in first.iter().enumerate() {
        let (_, pn, _) = rustls_opens(datagram, &dcid, false);
        assert_eq!(pn, n as u64);
        let initial = parse_long(datagram).unwrap();
        assert_eq!(datagram[initial.dcid.clone()], dcid);
        if n == 1 {
            early = parse_long(&datagram[initial.body.end..]);
        }
        let got = server_gets(&server, addr(1), datagram);
        assert_eq!(got, (n == 1).then(|| hello(200)));
    }
    assert_eq!(early.unwrap().ty, ZERO_RTT);

    // The answer is one datagram, and carries the ADTP answer already.
    let answer = server_sends(&server, addr(1), &hello(150));
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].len(), DATAGRAM);
    let (head, pn, frames) = rustls_opens(&answer[0], &dcid, true);
    assert_eq!((pn, head[5]), (0, 0));
    let scid = head[7..15].to_vec();
    let (acked, tls) = frames_of(&frames);
    assert_eq!(acked, Some(0..=1));
    assert_eq!(&tls[..6], &[2, 0, 0, (tls.len() - 4) as u8, 3, 3]);
    assert_eq!(&tls[38..42], &[0, 0x13, 1, 0]);
    let handshake = &answer[0][parse_long(&answer[0]).unwrap().body.end..];
    let long = parse_long(handshake).unwrap();
    assert_eq!(long.ty, packet::HANDSHAKE);
    assert_eq!(&handshake[7..15], &scid[..]);
    assert_eq!(handshake[long.body.end] & 0xc0, 0x40);

    let (packet, reply) = client_gets(&client, &answer[0]).unwrap();
    assert_eq!(packet, hello(150));
    let reply = reply.unwrap();
    assert_eq!(reply.len(), DATAGRAM);
    let (head, pn, frames) = rustls_opens(&reply, &dcid, false);
    assert_eq!((pn, &head[6..14]), (2, &scid[..]));
    assert_eq!(frames_of(&frames), (Some(0..=0), Vec::new()));
    assert_eq!(server_gets(&server, addr(1), &reply), None);

    // Data starts at once, with the connection ID of the server.
    let mut rng = StdRng::seed_from_u64(1);
    let packet = data(&mut rng, 600);
    let sent = client_sends(&client, &packet);
    assert_eq!((sent.len(), sent[0].len()), (1, 609));
    assert_eq!(sent[0][1..9], scid);
    assert_eq!(server_gets(&server, addr(1), &sent[0]), Some(packet));
}

#[test]
fn a_repeated_opening_repeats_the_handshake() {
    let server = Server::new(&[PSK]);
    let client = Client::new(&PSK, SNI);
    let start = Instant::now();
    let first = client.open_with(&hello(200), start);
    // A packet right after the first one does not repeat the Initials.
    let second = client.open_with(&hello(60), start + Duration::from_millis(5));
    assert_eq!(second.len(), 1);
    assert_eq!(parse_long(&second[0]).unwrap().ty, ZERO_RTT);
    let third = client.open_with(&hello(200), start + Duration::from_millis(200));
    assert_eq!(third.len(), 2);

    let dcid = first[0][6..14].to_vec();
    for (a, b) in first.iter().zip(&third) {
        let (_, pn_a, a) = rustls_opens(a, &dcid, false);
        let (_, pn_b, b) = rustls_opens(b, &dcid, false);
        assert_eq!(pn_b, pn_a + 2);
        assert_eq!(a, b);
    }

    let mut hellos = Vec::new();
    for (round, opening) in [&first, &third].into_iter().enumerate() {
        for datagram in opening {
            server_gets(&server, addr(1), datagram);
        }
        let answer = server_sends(&server, addr(1), &hello(150));
        let (head, pn, frames) = rustls_opens(&answer[0], &dcid, true);
        assert_eq!(pn, round as u64);
        hellos.push((head[7..15].to_vec(), frames_of(&frames).1));
    }
    assert_eq!(hellos[0], hellos[1]);
}

/// ADTP sends its handshake again by itself. Whatever happens to the datagrams of the opening, one
/// that arrives with the ADTP packet is enough.
#[test]
fn any_part_of_the_opening_can_be_lost_repeated_or_late() {
    let mut rng = StdRng::seed_from_u64(7);
    for round in 0..400u32 {
        let server = Server::new(&[PSK]);
        let client = Client::new(&PSK, SNI);
        let mut to_server = Vec::new();
        let mut to_client = Vec::new();
        let mut answered = false;
        let start = Instant::now();
        for step in 0..20 {
            if !answered {
                let now = start + Duration::from_millis(100) * step;
                to_server.extend(client.open_with(&hello(200), now));
            }
            for wire in [&mut to_server, &mut to_client] {
                if wire.len() > 1 && rng.gen_bool(0.3) {
                    let (a, b) = (rng.gen_range(0..wire.len()), rng.gen_range(0..wire.len()));
                    wire.swap(a, b);
                }
                if !wire.is_empty() && rng.gen_bool(0.2) {
                    let again = wire[rng.gen_range(0..wire.len())].clone();
                    wire.push(again);
                }
                wire.retain(|_| rng.gen_bool(0.6));
            }
            for datagram in to_server.drain(..) {
                if server_gets(&server, addr(round), &datagram).is_some() {
                    to_client.extend(server_sends(&server, addr(round), &hello(150)));
                }
            }
            for datagram in to_client.drain(..) {
                if let Some((packet, reply)) = client_gets(&client, &datagram) {
                    assert_eq!(packet, hello(150));
                    answered = true;
                    to_server.extend(reply);
                }
            }
        }
        assert!(answered, "round {round}");
        let packet = data(&mut rng, 900);
        let up = client_sends(&client, &packet);
        assert_eq!(
            server_gets(&server, addr(round), &up[0]),
            Some(packet.clone())
        );
        let down = server_sends(&server, addr(round), &packet);
        assert_eq!(down[0].len(), 901);
        assert_eq!(client_gets(&client, &down[0]).unwrap().0, packet);
    }
}

/// The server may send data before the client has shown its address, and the client may need more
/// packets before the first answer. Neither waits.
#[test]
fn data_does_not_wait_for_the_opening() {
    let mut rng = StdRng::seed_from_u64(3);
    let server = Server::new(&[PSK]);
    let client = Client::new(&PSK, SNI);
    let packet = data(&mut rng, 40);
    let up = client_sends(&client, &packet);
    assert_eq!(server_gets(&server, addr(1), &up[1]), Some(packet));
    for len in [26, 300, 1100, 1101, 1400] {
        let packet = data(&mut rng, len);
        let down = server.open_with(addr(1), &packet);
        let Some(last) = down.last() else {
            continue;
        };
        assert_eq!(client_gets(&client, last).unwrap().0, packet);
    }
}

#[test]
fn every_size_survives_with_a_fixed_overhead() {
    let mut rng = StdRng::seed_from_u64(5);
    let server = Server::new(&[PSK]);
    let client = opened(&server, addr(1), &PSK);
    for len in (veil::MIN_DATA..1600).chain([4000, 9000, 60_000]) {
        let packet = data(&mut rng, len);
        let up = client_sends(&client, &packet);
        assert_eq!((up.len(), up[0].len()), (1, len + 1 + CID));
        assert_eq!(server_gets(&server, addr(1), &up[0]), Some(packet.clone()));
        let down = server_sends(&server, addr(1), &packet);
        assert_eq!((down.len(), down[0].len()), (1, len + 1));
        assert_eq!(client_gets(&client, &down[0]).unwrap().0, packet);
    }
    // ADTP handshake packets of any size, also on an open path.
    for len in 1..1600 {
        for datagram in client_sends(&client, &hello(len)) {
            assert_eq!(server_gets(&server, addr(1), &datagram), Some(hello(len)));
        }
        let fresh = Client::new(&PSK, SNI);
        let got: Vec<_> = client_sends(&fresh, &hello(len))
            .iter()
            .filter_map(|d| server_gets(&server, addr(2), d))
            .collect();
        assert_eq!(got, [hello(len)]);
    }
}

/// ADTP headers are constant apart from the packet number. On the wire every protected bit and
/// byte has to vary, and only the fixed bits and the connection ID stay.
#[test]
fn short_headers_show_only_the_fixed_bits_and_the_connection_id() {
    const N: usize = 8192;
    let mut rng = StdRng::seed_from_u64(9);
    let server = Server::new(&[PSK]);
    let client = opened(&server, addr(1), &PSK);
    let mut counts = vec![[0usize; 256]; 40];
    for _ in 0..N {
        let packet = data(&mut rng, 30);
        let up = client_sends(&client, &packet).remove(0);
        let down = server_sends(&server, addr(1), &packet).remove(0);
        for (at, &byte) in up.iter().chain(&down[..1]).enumerate().take(40) {
            counts[at][usize::from(byte)] += 1;
        }
    }
    let first: Vec<_> = (0..256).filter(|&b| counts[0][b] > 0).collect();
    assert_eq!(first, (0x40..0x60).collect::<Vec<_>>());
    assert!(counts[0].iter().all(|&n| n < N / 32 * 2));
    assert_eq!(counts[39][0x40..0x60].iter().sum::<usize>(), N);
    for (at, count) in counts[..39].iter().enumerate().skip(1) {
        let most = *count.iter().max().unwrap();
        if at <= CID {
            assert_eq!(most, N, "connection ID byte {at}");
        } else if at < 1 + CID + 6 || at >= 1 + CID + 10 {
            assert!(most < N / 256 * 4, "byte {at}: {most}");
        }
    }
}

#[test]
fn strangers_get_no_answer_and_no_state() {
    let mut rng = StdRng::seed_from_u64(11);
    let server = Server::new(&[PSK]);
    // Someone else's QUIC, or a client with the wrong key.
    for datagram in Client::new(&OTHER_PSK, SNI).open_with(&hello(200), Instant::now()) {
        assert_eq!(server_gets(&server, addr(1), &datagram), None);
    }
    let client = Client::new(&PSK, SNI);
    for _ in 0..50_000 {
        let len = rng.gen_range(0..200);
        let mut junk = vec![0; len];
        rng.fill_bytes(&mut junk);
        if len > 6 && rng.gen_bool(0.8) {
            junk[0] |= 0xc0;
            junk[1..5].copy_from_slice(&[0, 0, 0, 1]);
            junk[5] %= 24;
        }
        assert_eq!(server_gets(&server, addr(1), &junk), None);
        client_gets(&client, &junk);
    }
    assert_eq!(server.peer_count(), 0);
    assert_eq!(client.dcid(), None);
    assert!(server_sends(&server, addr(1), &hello(150)).is_empty());
}

#[test]
fn damaged_datagrams_are_dropped() {
    let mut rng = StdRng::seed_from_u64(13);
    let server = Server::new(&[PSK]);
    let client = Client::new(&PSK, SNI);
    let up = client.open_with(&hello(200), Instant::now());
    let early = parse_long(&up[1]).unwrap().body.end;
    for end in 0..up[1].len() {
        assert_eq!(server_gets(&server, addr(1), &up[1][..end]), None);
    }
    for at in early..up[1].len() {
        let mut bad = up[1].clone();
        bad[at] ^= 1 << rng.gen_range(0..8);
        let got = server_gets(&server, addr(3), &bad);
        // The protected bits of the header and the connection ID are not authenticated.
        assert!(got.is_none() || at < early + 15, "byte {at}");
    }
    assert!(server_gets(&server, addr(1), &up[1]).is_some());
    let down = server_sends(&server, addr(1), &hello(150)).remove(0);
    for end in 0..down.len() {
        client_gets(&client, &down[..end]);
    }
    assert_eq!(client.dcid(), None);
    assert!(client_gets(&client, &down).is_some());
}

/// A captured opening, replayed from a forged address, must not make the server send more than
/// three times what it received, whatever ADTP wants to send.
#[test]
fn an_unproven_address_gets_at_most_three_times_its_bytes() {
    let mut rng = StdRng::seed_from_u64(15);
    for opening in 0..60u32 {
        let server = Server::new(&[PSK]);
        let client = Client::new(&PSK, SNI);
        let now = Instant::now();
        let mut datagrams = client.open_with(&hello(200), now);
        datagrams.extend(client.open_with(&hello(rng.gen_range(30..400)), now));
        let (mut received, mut sent) = (0, 0);
        for _ in 0..30 {
            let datagram = &datagrams[rng.gen_range(0..datagrams.len())];
            received += datagram.len();
            server_gets(&server, addr(opening), datagram);
            for _ in 0..rng.gen_range(0..8) {
                let packet = if rng.r#gen() {
                    hello(rng.gen_range(1..1500))
                } else {
                    let len = rng.gen_range(26..1500);
                    data(&mut rng, len)
                };
                let out = server_sends(&server, addr(opening), &packet);
                sent += out.iter().map(Vec::len).sum::<usize>();
                assert!(sent <= 3 * received, "{sent} for {received}");
            }
        }
        assert!(sent > 0);
    }
}

#[test]
fn replayed_openings_cannot_fill_the_memory() {
    let server = Server::new(&[PSK]);
    let opening = Client::new(&PSK, SNI).open_with(&hello(200), Instant::now());
    let honest = opened(&server, addr(0), &PSK);
    let mut rng = StdRng::seed_from_u64(17);
    let packet = data(&mut rng, 100);
    server_gets(&server, addr(0), &client_sends(&honest, &packet)[0]);
    for n in 1..6000 {
        assert!(server_gets(&server, addr(n), &opening[1]).is_some());
    }
    assert!(server.peer_count() <= 4097);
    // A client that has proven its address stays.
    assert_eq!(server_sends(&server, addr(0), &packet)[0].len(), 101);
}

#[test]
fn a_client_keeps_its_connection_when_its_address_changes() {
    let mut rng = StdRng::seed_from_u64(19);
    let server = Server::new(&[OTHER_PSK, PSK]);
    let client = opened(&server, addr(1), &PSK);
    let packet = data(&mut rng, 100);
    let up = client_sends(&client, &packet);
    assert_eq!(server_gets(&server, addr(2), &up[0]), Some(packet.clone()));
    assert!(server_sends(&server, addr(2), &packet).is_empty());
    server.confirm(addr(3));
    assert!(server_sends(&server, addr(2), &packet).is_empty());
    server.confirm(addr(2));
    let down = server_sends(&server, addr(2), &packet);
    assert_eq!(client_gets(&client, &down[0]).unwrap().0, packet);

    // A restarted server with the same keys knows the connection ID as well.
    let restarted = Server::new(&[OTHER_PSK, PSK]);
    assert_eq!(server_gets(&restarted, addr(1), &up[0]), Some(packet));
}

#[test]
fn each_client_is_answered_under_its_own_key() {
    let mut rng = StdRng::seed_from_u64(21);
    let server = Server::new(&[PSK, OTHER_PSK]);
    let clients = [
        opened(&server, addr(1), &PSK),
        opened(&server, addr(2), &OTHER_PSK),
    ];
    assert_ne!(clients[0].dcid(), clients[1].dcid());
    for (n, client) in clients.iter().enumerate() {
        let src = addr(n as u32 + 1);
        let packet = data(&mut rng, 100);
        let up = client_sends(client, &packet);
        assert_eq!(server_gets(&server, src, &up[0]), Some(packet.clone()));
        let down = server_sends(&server, src, &packet);
        assert_eq!(client_gets(client, &down[0]).unwrap().0, packet);
        assert!(client_gets(&clients[1 - n], &down[0]).is_none_or(|(got, _)| got != packet));
    }
}

#[tokio::test]
async fn a_batch_keeps_its_packets_apart() {
    async fn udp() -> UdpCarrier {
        UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
    }
    let server = QuicCarrier::server(udp().await, &[PSK]).unwrap();
    let client = QuicCarrier::client(udp().await, &PSK, SNI);
    let to = server.local_addr().unwrap();
    let mut buf = vec![0; 65_535];
    client.send_inner(to, &hello(200)).await.unwrap();
    let (n, from) = server.recv_inner(&mut buf).await.unwrap();
    assert_eq!(buf[..n], hello(200));
    let mut rng = StdRng::seed_from_u64(23);
    let packets: Vec<_> = [1300, 1300, 1300, 1300, 77]
        .map(|len| data(&mut rng, len))
        .into();
    let batch = packets.concat();
    let refused = client.try_send_segments_count(to, &batch, 1300);
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::WouldBlock);

    server.send_inner(from, &hello(150)).await.unwrap();
    let (n, _) = client.recv_inner(&mut buf).await.unwrap();
    assert_eq!(buf[..n], hello(150));
    for (tx, rx, dst) in [(&client, &server, to), (&server, &client, from)] {
        tx.udp.inner_socket().writable().await.unwrap();
        assert_eq!(tx.try_send_segments_count(dst, &batch, 1300).unwrap(), 5);
        for packet in &packets {
            let got = rx.recv_packet_bytes(&mut buf).await.unwrap().0;
            assert_eq!(got, packet);
        }
    }
}

/// Early data that ADTP sends in packets of their own, right behind its CLIENT_HELLO, leaves in
/// the first flight without other Initials, fits an Ethernet path, and raises the reply limit.
#[test]
fn the_first_flight_has_room_for_early_data() {
    let server = Server::new(&[PSK]);
    let client = Client::new(&PSK, SNI);
    let now = Instant::now();
    let early = |n: u8| {
        let mut packet = vec![n; 1380];
        packet[0] = 0x14;
        packet
    };
    let packets = [hello(200), early(1), early(2), early(3)];
    let flight: Vec<_> = packets
        .iter()
        .flat_map(|packet| client.open_with(packet, now))
        .collect();
    assert_eq!(flight.len(), 5);
    assert!(flight.iter().all(|d| d.len() <= 1452));
    let got: Vec<_> = flight
        .iter()
        .filter_map(|d| server_gets(&server, addr(1), d))
        .collect();
    assert_eq!(got, packets);

    let mut rng = StdRng::seed_from_u64(25);
    let mut answers = vec![hello(150)];
    answers.extend((0..8).map(|_| data(&mut rng, 1380)));
    let mut got = Vec::new();
    for packet in &answers {
        for datagram in server_sends(&server, addr(1), packet) {
            got.extend(client_gets(&client, &datagram).map(|(packet, _)| packet));
        }
    }
    assert_eq!(got, answers);
}
