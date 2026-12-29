use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

use super::client::Client;
use super::crypto_stream::CryptoStream;
use super::packet::{INITIAL, InitialKeys, ZERO_RTT, crypto_frame, parse_long};
use super::proof::Ticks;
use super::seen::Time;
use super::server::Server;
use super::shape::{Part, Shape};
use super::*;
use crate::wire::decode_varint;

const PSK: [u8; 32] = [0x42; 32];
const OTHER_PSK: [u8; 32] = [0x17; 32];
const SNI: &str = "www.example.com";
/// Address of the server.
const HOME: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
/// Size of a client's datagram with an Initial packet.
const DATAGRAM: usize = 1250;

/// A client that has been there before if `resumed`, and else makes a full handshake.
fn client(psk: &[u8; 32], resumed: bool) -> Client {
    let client = Client::new(psk, SNI, resumed);
    if resumed {
        client.keep_ticket(HOME);
    }
    client
}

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

/// The ADTP packet in a datagram and what the server sends back at once. `None` for a stranger's,
/// which has to stay as it is.
fn server_reads(
    server: &Server,
    src: SocketAddr,
    datagram: &[u8],
) -> Option<(Option<Vec<u8>>, Vec<Vec<u8>>)> {
    let mut buf = datagram.to_vec();
    match server.accept(&mut buf, src) {
        Arrival::Ours { packet, reply, .. } => Some((packet.map(|at| buf[at].to_vec()), reply)),
        Arrival::Foreign => {
            assert!(buf == datagram);
            None
        }
    }
}

fn server_gets(server: &Server, src: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
    server_reads(server, src, datagram)?.0
}

fn is_foreign(server: &Server, src: SocketAddr, datagram: &[u8]) -> bool {
    server_reads(server, src, datagram).is_none()
}

fn client_reads(client: &Client, datagram: &[u8]) -> Option<(Option<Vec<u8>>, Vec<Vec<u8>>)> {
    let mut buf = datagram.to_vec();
    let (packet, replies) = client.accept(&mut buf, HOME)?;
    Some((packet.map(|at| buf[at].to_vec()), replies))
}

fn client_gets(client: &Client, datagram: &[u8]) -> Option<Vec<u8>> {
    client_reads(client, datagram)?.0
}

fn client_sends(client: &Client, packet: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if client.frame(packet, &mut out) {
        vec![out]
    } else {
        client.open_with(HOME, packet, Instant::now())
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

/// A client after its handshake with the server.
fn opened(server: &Server, src: SocketAddr, psk: &[u8; 32]) -> Client {
    let client = client(psk, src.port() % 2 == 1);
    for datagram in client_sends(&client, &hello(200)) {
        server_gets(server, src, &datagram);
    }
    for datagram in server_sends(server, src, &hello(150)) {
        if let Some((_, replies)) = client_reads(&client, &datagram) {
            for reply in replies {
                server_gets(server, src, &reply);
            }
        }
    }
    assert!(client.dcid().is_some());
    let packet = data(&mut StdRng::seed_from_u64(44), 64);
    assert_eq!(
        server_gets(server, src, &client_sends(&client, &packet)[0]).as_ref(),
        Some(&packet)
    );
    server.confirm(src, &packet);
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
    let body = parse_long(&packet).unwrap().body;
    let opened = InitialKeys::client(&dcid).open(&packet, body.clone());
    assert_eq!(opened, Some((2, frames)));
    packet[600] ^= 1;
    assert_eq!(InitialKeys::client(&dcid).open(&packet, body), None);
    packet[600] ^= 1;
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

/// The acknowledged range at the start of the frames.
fn acked(mut frames: &[u8]) -> Option<std::ops::RangeInclusive<u64>> {
    let mut field = || {
        let (value, n) = decode_varint(frames).unwrap();
        frames = &frames[n..];
        value
    };
    if field() != 2 {
        return None;
    }
    let (largest, _delay, ranges, first) = (field(), field(), field(), field());
    assert_eq!(ranges, 0);
    Some(largest - first..=largest)
}

fn message(payloads: &[Vec<u8>]) -> Vec<u8> {
    let mut stream = CryptoStream::default();
    for payload in payloads {
        stream.add(payload).unwrap();
    }
    stream.message().unwrap()
}

/// The types of the extensions in a ClientHello.
fn extensions(hello: &[u8]) -> Vec<u16> {
    let suites = 4 + 2 + 32 + 1;
    let list = suites + 2 + usize::from(hello[suites + 1]) + 2 + 2;
    let mut rest = &hello[list..];
    let mut types = Vec::new();
    while let [a, b, c, d, tail @ ..] = rest {
        types.push(u16::from_be_bytes([*a, *b]));
        rest = &tail[usize::from(u16::from_be_bytes([*c, *d]))..];
    }
    types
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

    let long = &"long-label.".repeat(20)[..219];
    for (sni, resumed) in [
        (SNI, false),
        (SNI, true),
        ("a.example", false),
        (long, true),
    ] {
        let mut endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::clone(&config)),
            true,
            None,
        );
        let mut connection = None;
        let mut buf = Vec::new();
        let client = Client::new(&PSK, sni, resumed);
        if resumed {
            client.keep_ticket(HOME);
        }
        for datagram in client.open_with(HOME, &hello(200), Instant::now()) {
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
fn a_full_handshake_looks_like_one_and_hides_the_adtp_packet() {
    let server = Server::new(&[PSK]);
    let client = client(&PSK, false);
    let first = client.open_with(HOME, &hello(200), Instant::now());
    assert_eq!(first.len(), 2);
    let dcid = first[0][6..14].to_vec();
    let mut payloads = Vec::new();
    for (n, datagram) in first.iter().enumerate() {
        assert_eq!(datagram.len(), DATAGRAM);
        let (_, pn, payload) = rustls_opens(datagram, &dcid, false);
        assert_eq!(pn, n as u64 + 1);
        assert_eq!(parse_long(datagram).unwrap().body.end, DATAGRAM);
        payloads.push(payload);
        let got = server_gets(&server, addr(1), datagram);
        assert_eq!(got, (n == 1).then(|| hello(200)));
    }
    let types = extensions(&message(&payloads));
    assert_eq!(types.len(), 12);
    assert!(types.contains(&calibox_chrome_quic::EXT_TRUST_ANCHORS));
    assert!(!types.contains(&41) && !types.contains(&42));

    let answer = server_sends(&server, addr(1), &hello(150));
    let total: usize = answer.iter().map(Vec::len).sum();
    assert!(answer.len() >= 3 && (4000..3 * 2 * DATAGRAM).contains(&total));
    let (head, pn, frames) = rustls_opens(&answer[0], &dcid, true);
    assert_eq!((answer[0].len(), pn, head[5]), (1250, 0, 0));
    let scid = head[7..15].to_vec();
    assert_eq!(acked(&frames), Some(1..=2));
    let tls = message(&[frames]);
    assert_eq!((tls[0], &tls[38..42]), (2, &[0, 0x13, 1, 0][..]));
    assert_eq!(tls.len(), 1178);
    // An observer reads the same shape from our answer as from that of a site.
    let shape = Shape::read(&answer, &dcid).unwrap();
    let certificates = shape.datagrams.iter().flatten();
    let certificates: usize = certificates
        .filter(|part| matches!(part, Part::Handshake(_)))
        .map(Part::len)
        .sum();
    assert!((2600..3700).contains(&certificates));

    let (last, others) = answer.split_last().unwrap();
    for datagram in others {
        assert_eq!(client_reads(&client, datagram), None);
    }
    let (packet, replies) = client_reads(&client, last).unwrap();
    assert_eq!(packet, Some(hello(150)));
    assert_eq!(
        (
            replies.len(),
            replies[0].len(),
            replies[1].len(),
            replies[2].len()
        ),
        (3, DATAGRAM, 39, 73)
    );
    assert_eq!(parse_long(&replies[0]).unwrap().body.end, DATAGRAM);
    let (head, pn, frames) = rustls_opens(&replies[0], &dcid, false);
    assert_eq!((pn, &head[6..14]), (3, &scid[..]));
    assert_eq!(acked(&frames), Some(0..=0));
    for hs in &replies[1..3] {
        let long = parse_long(hs).unwrap();
        assert_eq!(
            (long.ty, &hs[long.dcid], long.body.end),
            (packet::HANDSHAKE, &scid[..], hs.len())
        );
    }
    for reply in &replies {
        assert_eq!(server_reads(&server, addr(1), reply), Some((None, vec![])));
    }

    // Data starts at once, with the connection ID of the server.
    let mut rng = StdRng::seed_from_u64(1);
    let packet = data(&mut rng, 600);
    let sent = client_sends(&client, &packet);
    assert_eq!((sent.len(), sent[0].len()), (1, 609));
    assert_eq!(sent[0][1..9], scid);
    assert_eq!(server_gets(&server, addr(1), &sent[0]), Some(packet));
}

#[test]
fn a_resumed_handshake_sends_the_adtp_packet_as_early_data() {
    let server = Server::new(&[PSK]);
    let client = client(&PSK, true);
    let first = client.open_with(HOME, &hello(200), Instant::now());
    assert_eq!(first.len(), 3);
    let dcid = first[0][6..14].to_vec();
    let mut payloads = Vec::new();
    for datagram in &first[..2] {
        assert_eq!(datagram.len(), DATAGRAM);
        payloads.push(rustls_opens(datagram, &dcid, false).2);
        assert_eq!(
            server_reads(&server, addr(1), datagram),
            Some((None, vec![]))
        );
    }
    let types = extensions(&message(&payloads));
    assert_eq!((types.len(), types[13]), (14, 41));
    assert!(types.contains(&calibox_chrome_quic::EXT_TRUST_ANCHORS));
    assert!(types.contains(&42));
    let early = parse_long(&first[2]).unwrap();
    assert_eq!((early.ty, early.body.end), (ZERO_RTT, first[2].len()));
    assert_eq!(first[2][early.dcid], dcid);
    assert_eq!(server_gets(&server, addr(1), &first[2]), Some(hello(200)));

    // No certificate, so the answer is short and accepts the ticket.
    let answer = server_sends(&server, addr(1), &hello(150));
    assert_eq!(answer.len(), 2);
    let (_, _, frames) = rustls_opens(&answer[0], &dcid, true);
    assert_eq!(acked(&frames), Some(1..=2));
    assert_eq!(message(&[frames])[1178..], [0, 41, 0, 2, 0, 0]);
    assert_eq!(client_reads(&client, &answer[0]), None);
    let (packet, replies) = client_reads(&client, &answer[1]).unwrap();
    assert_eq!((packet, replies.len()), (Some(hello(150)), 3));
}

/// Without a ticket or without 0-RTT the handshake is a full one, whatever came before.
#[test]
fn only_a_second_connection_with_zero_rtt_resumes() {
    let server = Server::new(&[PSK]);
    let open = |zero_rtt, n| {
        let client = Client::new(&PSK, "tickets.example", zero_rtt);
        let resumes = client.resumes(HOME);
        let up = client_sends(&client, &hello(200));
        assert_eq!(up.len(), if resumes { 3 } else { 2 });
        for datagram in up {
            server_gets(&server, addr(n), &datagram);
        }
        for datagram in server_sends(&server, addr(n), &hello(150)) {
            client_reads(&client, &datagram);
        }
        assert!(client.dcid().is_some());
        resumes
    };
    assert!(!open(false, 1));
    assert!(!open(true, 2));
    assert!(open(true, 3));
    assert!(!open(false, 4));
}

#[test]
fn a_repeated_opening_repeats_the_handshake() {
    let server = Server::new(&[PSK]);
    let client = client(&PSK, false);
    let start = Instant::now();
    let first = client.open_with(HOME, &hello(200), start);
    assert!(
        client
            .open_with(HOME, &hello(200), start + Duration::from_millis(5))
            .is_empty()
    );
    let second = client.open_with(HOME, &hello(200), start + Duration::from_millis(200));
    let dcid = first[0][6..14].to_vec();
    let hello_of = |flight: &[Vec<u8>], first: u64| {
        let mut payloads = Vec::new();
        for (n, datagram) in flight.iter().enumerate() {
            let (_, pn, payload) = rustls_opens(datagram, &dcid, false);
            assert_eq!(pn, first + n as u64);
            payloads.push(payload);
        }
        message(&payloads)
    };
    assert_eq!(hello_of(&first, 1), hello_of(&second, 3));

    let mut hellos = Vec::new();
    for (round, opening) in [first, second].iter().enumerate() {
        assert_eq!(server_gets(&server, addr(1), &opening[0]), None);
        let (packet, reply) = server_reads(&server, addr(1), &opening[1]).unwrap();
        assert_eq!(packet, Some(hello(200)));
        // The second time the carrier answers by itself, because ADTP may not.
        assert_eq!(reply.is_empty(), round == 0);
        let answer = if round == 0 {
            server_sends(&server, addr(1), &hello(150))
        } else {
            reply
        };
        let (head, pn, frames) = rustls_opens(&answer[0], &dcid, true);
        assert_eq!(pn, round as u64);
        hellos.push((head[7..15].to_vec(), message(&[frames])));
        let got = client_reads(&client, answer.last().unwrap());
        assert_eq!(got.unwrap().0, (round == 0).then(|| hello(150)));
    }
    assert_eq!(hellos[0], hellos[1]);
}

/// ADTP sends its handshake again by itself, and the server gets the packet as soon as one copy of
/// each part it needs has arrived.
#[test]
fn any_part_of_the_opening_can_be_lost_repeated_or_late() {
    let mut rng = StdRng::seed_from_u64(7);
    for round in 0..400u32 {
        let server = Server::new(&[PSK]);
        let client = client(&PSK, round % 2 == 1);
        let mut to_server = Vec::new();
        let mut to_client = Vec::new();
        let mut answered = false;
        let start = Instant::now();
        for step in 0..100 {
            if !answered {
                let now = start + Duration::from_millis(100) * step;
                to_server.extend(client.open_with(HOME, &hello(200), now));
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
                let (packet, reply) = server_reads(&server, addr(round), &datagram).unwrap();
                to_client.extend(reply);
                if packet.is_some() {
                    to_client.extend(server_sends(&server, addr(round), &hello(150)));
                }
            }
            for datagram in to_client.drain(..) {
                if let Some((packet, replies)) = client_reads(&client, &datagram) {
                    assert!(packet.is_none() || packet == Some(hello(150)));
                    answered |= packet.is_some();
                    to_server.extend(replies);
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
        server.confirm(addr(round), &packet);
        let down = server_sends(&server, addr(round), &packet);
        assert_eq!(down[0].len(), 901);
        assert_eq!(client_gets(&client, &down[0]), Some(packet));
    }
}

/// A full handshake has no place for more packets than the hidden one. They leave as soon as the
/// server has answered, even if ADTP has nothing to say.
#[test]
fn packets_wait_for_a_full_handshake() {
    let mut rng = StdRng::seed_from_u64(3);
    for first in [40, 1400] {
        let server = Server::new(&[PSK]);
        let client = client(&PSK, false);
        let packets = [first, 60, 70].map(|len| data(&mut rng, len));
        let now = Instant::now();
        let mut up = Vec::new();
        for packet in &packets {
            up.extend(client.open_with(HOME, packet, now));
        }
        assert_eq!(up.len(), 2);
        let mut got = Vec::new();
        let mut down = Vec::new();
        for round in 0..2 {
            for datagram in &up {
                let (packet, reply) = server_reads(&server, addr(1), datagram).unwrap();
                got.extend(packet.filter(|_| round == 0));
                down.extend(reply);
            }
            // A packet that does not fit is answered at once, any other when it comes again.
            assert_eq!(down.is_empty(), round == 0 && first == 40);
        }
        for datagram in down {
            for reply in client_reads(&client, &datagram).map_or(vec![], |(_, r)| r) {
                got.extend(server_gets(&server, addr(1), &reply));
            }
        }
        assert_eq!(got, packets);
    }
}

/// The server may send data before the client has shown its address, and a resuming client may need
/// more packets before the first answer. Neither waits.
#[test]
fn data_does_not_wait_for_a_resumed_handshake() {
    let mut rng = StdRng::seed_from_u64(4);
    let server = Server::new(&[PSK]);
    let client = client(&PSK, true);
    let packet = data(&mut rng, 40);
    let up = client_sends(&client, &packet);
    for datagram in &up[..2] {
        server_gets(&server, addr(1), datagram);
    }
    assert_eq!(server_gets(&server, addr(1), &up[2]), Some(packet));
    for len in [26, 300, 1100, 1101, 1400] {
        let packet = data(&mut rng, len);
        let down = server.open_with(addr(1), &packet);
        let Some(last) = down.last() else {
            continue;
        };
        assert_eq!(client_gets(&client, last), Some(packet));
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
        assert_eq!(client_gets(&client, &down[0]), Some(packet));
    }
    // ADTP handshake packets of any size, also on an open path.
    for len in 1..1600 {
        for datagram in client_sends(&client, &hello(len)) {
            assert_eq!(server_gets(&server, addr(1), &datagram), Some(hello(len)));
        }
    }
    for len in (1..1600).step_by(7) {
        for resumed in [false, true] {
            if !resumed && len > veil::MAX_HIDDEN {
                continue;
            }
            let fresh = self::client(&PSK, resumed);
            let got: Vec<_> = client_sends(&fresh, &hello(len))
                .iter()
                .filter_map(|d| server_gets(&server, addr(2), d))
                .collect();
            assert_eq!(got, [hello(len)]);
        }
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
fn strangers_are_foreign_and_leave_no_state() {
    let mut rng = StdRng::seed_from_u64(11);
    let server = Server::new(&[PSK]);
    // Someone else's QUIC, or a client with the wrong key.
    for resumed in [false, true] {
        for datagram in client_sends(&client(&OTHER_PSK, resumed), &hello(200)) {
            assert!(is_foreign(&server, addr(1), &datagram));
        }
    }
    let client = client(&PSK, false);
    for _ in 0..50_000 {
        let len = rng.gen_range(0..200);
        let mut junk = vec![0; len];
        rng.fill_bytes(&mut junk);
        if len > 6 && rng.gen_bool(0.8) {
            junk[0] |= 0xc0;
            junk[1..5].copy_from_slice(&[0, 0, 0, 1]);
            junk[5] %= 24;
        }
        assert!(is_foreign(&server, addr(1), &junk));
        client_reads(&client, &junk);
    }
    assert_eq!((server.peer_count(), server.seen_count()), (0, 0));
    assert_eq!(client.dcid(), None);
    assert!(server_sends(&server, addr(1), &hello(150)).is_empty());
}

/// Whoever records an opening and sends it again from elsewhere is a stranger, from the first
/// datagram on.
#[test]
fn a_copy_of_an_opening_is_foreign() {
    let server = Server::new(&[PSK]);
    for (n, resumed) in [(10, false), (20, true)] {
        let client = client(&PSK, resumed);
        let flight = client_sends(&client, &hello(200));
        let got: Vec<_> = flight
            .iter()
            .filter_map(|d| server_gets(&server, addr(n), d))
            .collect();
        assert_eq!(got, [hello(200)]);
        for datagram in &flight {
            assert!(is_foreign(&server, addr(n + 1), datagram));
        }
        // The first datagram is enough to know the copies of the others.
        let early = Server::new(&[PSK]);
        server_gets(&early, addr(n), &flight[0]);
        assert!(is_foreign(&early, addr(n + 1), &flight[0]));
        // The network may also deliver something twice.
        for datagram in &flight {
            assert!(!is_foreign(&server, addr(n), datagram));
        }
    }
    assert_eq!(server.peer_count(), 2);
}

/// The answer was lost and the client now comes from another port. That looks like a copy, until it
/// sends something new: at once in a resumed handshake, and after two seconds in a full one.
#[test]
fn a_client_may_change_its_port_while_it_opens() {
    for resumed in [false, true] {
        let server = Server::new(&[PSK]);
        let client = client(&PSK, resumed);
        let start = Instant::now();
        for datagram in client.open_with(HOME, &hello(200), start) {
            server_gets(&server, addr(1), &datagram);
        }
        let mut taken_at = None;
        for ms in [200, 550, 1150, 2050] {
            let now = start + Duration::from_millis(ms);
            for datagram in client.open_with(HOME, &hello(200), now) {
                if server_gets(&server, addr(2), &datagram).is_some() {
                    taken_at = taken_at.or(Some(ms));
                }
            }
        }
        assert_eq!(taken_at, Some(if resumed { 200 } else { 2050 }));
        let answer = server_sends(&server, addr(2), &hello(150));
        let got = client_gets(&client, answer.last().unwrap());
        assert_eq!(got, Some(hello(150)));
    }
}

#[test]
fn an_opening_from_before_the_start_is_foreign() {
    let server = Server::new(&[PSK]);
    for resumed in [false, true] {
        let flight = client_sends(&client(&PSK, resumed), &hello(200));
        let accept = |now: i64, up: i64| {
            let mut buf = flight[0].clone();
            let time = Time {
                now: Ticks(Ticks::now().0 + now),
                up: Ticks(up),
            };
            server.accept_long(&mut buf, addr(1), time) != Arrival::Foreign
        };
        // One second is 16 ticks.
        assert!(!accept(160, 80));
        assert!(!accept(16 * 301, 16 * 3600));
        assert!(!accept(-16 * 301, 16 * 3600));
        assert!(accept(160, 240));
    }
}

#[test]
fn damaged_datagrams_are_dropped() {
    let mut rng = StdRng::seed_from_u64(13);
    let server = Server::new(&[PSK]);
    let client = client(&PSK, true);
    let up = client.open_with(HOME, &hello(200), Instant::now());
    for end in 0..up[2].len() {
        assert!(is_foreign(&server, addr(1), &up[2][..end]));
    }
    for at in 0..up[2].len() {
        let mut bad = up[2].clone();
        bad[at] ^= 1 << rng.gen_range(0..8);
        let got = server_gets(&server, addr(3), &bad);
        // The protected bits of the header are not authenticated.
        assert!(got.is_none() || at == 0, "byte {at}");
    }
    let server = Server::new(&[PSK]);
    for datagram in &up[..2] {
        for end in 0..datagram.len() {
            assert_eq!(server_gets(&server, addr(1), &datagram[..end]), None);
        }
        server_gets(&server, addr(1), datagram);
    }
    assert!(server_gets(&server, addr(1), &up[2]).is_some());
    let down = server_sends(&server, addr(1), &hello(150));
    let down = down.last().unwrap();
    for end in 0..down.len() {
        client_reads(&client, &down[..end]);
    }
    assert_eq!(client.dcid(), None);
    assert!(client_gets(&client, down).is_some());
}

/// Whatever ADTP wants to send, an address that has not shown that it receives our answers gets no
/// more than three times what it sent.
#[test]
fn an_unproven_address_gets_at_most_three_times_its_bytes() {
    let mut rng = StdRng::seed_from_u64(15);
    let mut most = 0;
    for opening in 0..100u32 {
        let server = Server::new(&[PSK]);
        let client = client(&PSK, opening % 2 == 0);
        let start = Instant::now();
        let (mut received, mut sent) = (0, 0);
        let mut datagrams = Vec::new();
        for step in 0..8 {
            let now = start + Duration::from_millis(200) * step;
            datagrams.extend(client.open_with(HOME, &hello(rng.gen_range(30..400)), now));
        }
        for _ in 0..30 {
            let datagram = &datagrams[rng.gen_range(0..datagrams.len())];
            received += datagram.len();
            let (_, mut out) = server_reads(&server, addr(opening), datagram).unwrap();
            for _ in 0..rng.gen_range(0..8) {
                let packet = if rng.r#gen() {
                    hello(rng.gen_range(1..1500))
                } else {
                    let len = rng.gen_range(26..1500);
                    data(&mut rng, len)
                };
                out.extend(server_sends(&server, addr(opening), &packet));
            }
            sent += out.iter().map(Vec::len).sum::<usize>();
            assert!(sent <= 3 * received, "{sent} for {received}");
        }
        most = most.max(sent);
    }
    assert!(most > 5000);
}

#[test]
fn many_openings_cannot_fill_the_memory() {
    let server = Server::new(&[PSK]);
    let honest = opened(&server, addr(0), &PSK);
    let mut rng = StdRng::seed_from_u64(17);
    let packet = data(&mut rng, 100);
    server_gets(&server, addr(0), &client_sends(&honest, &packet)[0]);
    for n in 1..6000 {
        // Openings that never end, and others that ADTP does not take.
        let flight = client_sends(&client(&PSK, true), &packet);
        server_gets(&server, addr(n), &flight[if n % 2 == 0 { 0 } else { 2 }]);
        assert!(server.peer_count() <= 4097);
        assert!(server.seen_count() <= 1024);
    }
    // A client that has proven its address stays.
    assert_eq!(server_sends(&server, addr(0), &packet)[0].len(), 101);
}

#[test]
fn each_opening_uses_its_own_answer() {
    let server = Server::new(&[PSK]);
    let first = client(&PSK, false);
    let second = client(&PSK, false);
    for (i, c) in [(1, &first), (2, &second)] {
        for d in client_sends(c, &hello(160)) {
            server_gets(&server, addr(i), &d);
        }
    }
    let answer = server_sends(&server, addr(1), &hello(120));
    for d in &answer {
        assert!(client_reads(&second, d).is_none());
    }
    assert!(second.dcid().is_none());
    let mut replies = Vec::new();
    for d in answer {
        if let Some((_, flight)) = client_reads(&first, &d) {
            replies.extend(flight);
        }
    }
    assert!(!replies.is_empty());
    for d in replies {
        server_gets(&server, addr(1), &d);
    }
    assert!(server.with_veil(addr(1), |_| ()).is_none());
    let pkt = data(&mut StdRng::seed_from_u64(42), 64);
    server_gets(&server, addr(1), &client_sends(&first, &pkt)[0]);
    server.confirm(addr(1), &pkt);
    assert!(server.with_veil(addr(1), |_| ()).is_some());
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
    server.confirm(addr(3), &packet);
    assert!(server_sends(&server, addr(2), &packet).is_empty());
    server.confirm(addr(2), &packet);
    let down = server_sends(&server, addr(2), &packet);
    assert_eq!(client_gets(&client, &down[0]), Some(packet.clone()));

    // A restarted server with the same keys knows the connection ID as well.
    let restarted = Server::new(&[OTHER_PSK, PSK]);
    assert_eq!(server_gets(&restarted, addr(1), &up[0]), Some(packet));
}

#[test]
fn a_new_address_uses_the_confirmed_packet() {
    let server = Server::new(&[PSK, OTHER_PSK]);
    let mut rng = StdRng::seed_from_u64(27);
    let a = opened(&server, addr(1), &PSK);
    let b = opened(&server, addr(2), &OTHER_PSK);
    let src = addr(3);
    let first = data(&mut rng, 100);
    let second = data(&mut rng, 101);
    for (c, pkt) in [(&a, &first), (&b, &second)] {
        assert_eq!(
            server_gets(&server, src, &client_sends(c, pkt)[0]).as_ref(),
            Some(pkt)
        );
    }
    server.confirm(src, &first);
    let reply = hello(120);
    let down = server_sends(&server, src, &reply);
    assert_eq!(client_gets(&a, &down[0]), Some(reply));
    let packet = data(&mut rng, 180);
    let down = server_sends(&server, src, &packet);
    assert_eq!(client_gets(&a, &down[0]), Some(packet));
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
        assert_eq!(client_gets(client, &down[0]), Some(packet.clone()));
        assert!(client_gets(&clients[1 - n], &down[0]).is_none_or(|got| got != packet));
    }
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[tokio::test]
async fn a_batch_keeps_its_packets_apart() {
    async fn udp() -> UdpCarrier {
        UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
    }
    let server = QuicCarrier::server(udp().await, &[PSK], None).unwrap();
    let client = QuicCarrier::client(udp().await, &PSK, SNI, false);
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
        tx.udp().inner_socket().writable().await.unwrap();
        assert_eq!(tx.try_send_segments_count(dst, &batch, 1300).unwrap(), 5);
        for packet in &packets {
            let got = rx.recv_packet_bytes(&mut buf).await.unwrap().0;
            assert_eq!(got, packet);
            rx.confirm_data(from, &got);
        }
    }
}

/// Early data that ADTP sends in packets of their own, right behind its CLIENT_HELLO, leaves in
/// the first flight without other Initials, fits an Ethernet path, and raises the reply limit.
#[test]
fn the_first_flight_has_room_for_early_data() {
    let server = Server::new(&[PSK]);
    let client = client(&PSK, true);
    let now = Instant::now();
    let early = |n: u8| {
        let mut packet = vec![n; 1380];
        packet[0] = 0x14;
        packet
    };
    let packets = [hello(200), early(1), early(2), early(3)];
    let flight: Vec<_> = packets
        .iter()
        .flat_map(|packet| client.open_with(HOME, packet, now))
        .collect();
    assert_eq!(flight.len(), 6);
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
            got.extend(client_gets(&client, &datagram));
        }
    }
    assert_eq!(got, answers);
}

/// A packet with early data as ADTP seals it, always with the same content.
fn early_data(pn: u64) -> Vec<u8> {
    let keys = crate::crypto::EarlyKeys::derive(&PSK, &[7; 16], 2).c2s_early;
    let mut wire = Vec::new();
    let kind = crate::wire::PacketType::EarlyData;
    crate::wire::seal_data_packet_into(kind, &keys, 9, pn, 0, &[b'e'; 200], &mut wire).unwrap();
    wire
}

/// The header of early data is readable in ADTP. On the wire no byte of it is, neither in the
/// opening nor behind it, and every copy of a packet looks different.
#[test]
fn early_data_shows_nothing_of_its_header() {
    const N: usize = 2048;
    let packet = early_data(1);
    assert!(!is_data(&packet));
    let spread = |datagrams: &[Vec<u8>], hidden: usize| {
        let len = datagrams[0].len();
        assert!(datagrams.iter().all(|d| d.len() == len));
        for at in hidden..len {
            let mut counts = [0; 256];
            for datagram in datagrams {
                counts[usize::from(datagram[at])] += 1;
            }
            let most = counts.iter().max().unwrap();
            assert!(*most < 40, "byte {at} of {len}: {most} of {N}");
        }
    };

    let server = Server::new(&[PSK]);
    let resuming = client(&PSK, true);
    let now = Instant::now();
    let in_opening: Vec<_> = (0..N)
        .map(|_| resuming.open_with(HOME, &packet, now).pop().unwrap())
        .collect();
    for datagram in &in_opening {
        let long = parse_long(datagram).unwrap();
        assert_eq!((long.ty, long.body.end), (ZERO_RTT, datagram.len()));
    }
    let head = parse_long(&in_opening[0]).unwrap().body.start;
    spread(&in_opening, head);

    let open = opened(&server, addr(1), &PSK);
    let behind: Vec<_> = (0..N)
        .map(|_| client_sends(&open, &packet).remove(0))
        .collect();
    assert!(behind.iter().all(|d| d[0] & 0xe0 == 0x40));
    spread(&behind, 1 + CID);
    assert_eq!(server_gets(&server, addr(1), &behind[0]), Some(packet));
}

/// Every datagram with a 0-RTT packet proves by itself whose it is, so ADTP gets early data in
/// whatever order the network delivers it.
#[test]
fn early_data_may_overtake_the_client_hello() {
    for turn in 0..5u32 {
        let server = Server::new(&[PSK]);
        let client = client(&PSK, true);
        let now = Instant::now();
        let packets = [hello(200), early_data(1), early_data(2)];
        let mut flight: Vec<_> = packets
            .iter()
            .flat_map(|packet| client.open_with(HOME, packet, now))
            .collect();
        assert_eq!(flight.len(), 5);
        flight.reverse();
        flight.rotate_left(turn as usize);
        let mut got: Vec<_> = flight
            .iter()
            .filter_map(|d| server_reads(&server, addr(turn), d).unwrap().0)
            .collect();
        got.sort();
        let mut expected = packets.to_vec();
        expected.sort();
        assert_eq!(got, expected);
        let answer = server_sends(&server, addr(turn), &hello(150));
        assert!(
            answer
                .iter()
                .any(|d| client_gets(&client, d) == Some(hello(150)))
        );
    }
}

#[tokio::test]
async fn early_data_fits_the_link_with_its_longer_header() {
    let bind = || UdpCarrier::bind("127.0.0.1:0".parse().unwrap());
    let server = SocketAddr::new(HOME, 443);
    let full = QuicCarrier::client(bind().await.unwrap(), &PSK, SNI, false);
    assert_eq!(full.max_early_payload(1500, server), None);
    let End::Client { state, .. } = &full.end else {
        unreachable!()
    };
    state.keep_ticket(HOME);
    let resuming = QuicCarrier::client(bind().await.unwrap(), &PSK, SNI, true);
    let room = resuming.max_early_payload(1500, server).unwrap();
    let End::Client { state, .. } = &resuming.end else {
        unreachable!()
    };
    let flight = state.open_with(HOME, &vec![0x14; room], Instant::now());
    assert_eq!(flight.last().unwrap().len(), DATAGRAM);

    let smaller = resuming.max_early_payload(1220, server).unwrap();
    let flight_small = state.open_with(HOME, &vec![0x14; smaller], Instant::now());
    assert_eq!(flight_small.last().unwrap().len(), 1220 - 28);
}

#[test]
fn a_small_coalesced_short_packet_stays_within_the_site_limit() {
    let server = Server::new(&[PSK]);
    let mut shape = Shape::pack(tls::ServerHello::usual(), 0, 20, 2500, 1200);
    shape
        .datagrams
        .push(vec![Part::Handshake(1176), Part::Short(24)]);
    assert!(server.shapes().is_due(SNI, Instant::now()));
    server
        .shapes()
        .put(SNI, shape, &mut StdRng::seed_from_u64(99));
    let client = client(&PSK, false);
    for d in client_sends(&client, &hello(160)) {
        server_gets(&server, addr(1), &d);
    }
    let answer = server_sends(&server, addr(1), &hello(120));
    assert!(answer.iter().all(|d| d.len() <= 1200));
    assert_eq!(
        client_gets(&client, answer.last().unwrap()),
        Some(hello(120))
    );
}

#[test]
fn second_flight_splits_initial_acks_handshake_ack_and_cipher_sized_finished() {
    for (scid_len, datagram, expected_initials) in
        [(4usize, 1250usize, 1usize), (8, 1250, 1), (20, 1200, 2)]
    {
        for (suite, hash_len) in [(0x1301u16, 32usize), (0x1302, 48), (0x1303, 32)] {
            let server = Server::new(&[PSK]);
            let name = format!("s-{scid_len}-{suite:x}.example");
            assert!(server.shapes().is_due(&name, Instant::now()));
            let shape = Shape::pack(
                tls::ServerHello::with_cipher_suite(suite),
                0,
                scid_len,
                2400,
                datagram,
            );
            assert_eq!(shape.initials(), expected_initials);
            server
                .shapes()
                .put(&name, shape, &mut StdRng::seed_from_u64(51));

            let client = Client::new(&PSK, &name, false);
            let first = client.open_with(HOME, &hello(180), Instant::now());
            let dcid = first[0][6..14].to_vec();
            for d in &first {
                server_gets(&server, addr(1), d);
            }
            let answer = server_sends(&server, addr(1), &hello(140));
            let mut replies = Vec::new();
            let mut got = None;
            for d in &answer {
                if let Some((pkt, r)) = client_reads(&client, d) {
                    got = pkt;
                    replies = r;
                }
            }
            assert_eq!(got, Some(hello(140)));
            assert_eq!(replies.len(), expected_initials + 2);
            let scid = client.dcid().unwrap();
            assert_eq!(scid.len(), scid_len);

            for (idx, init_ack) in replies[..expected_initials].iter().enumerate() {
                assert_eq!(init_ack.len(), DATAGRAM);
                let long = parse_long(init_ack).unwrap();
                assert_eq!((long.ty, long.body.end), (INITIAL, DATAGRAM));
                let (head, pn, frames) = rustls_opens(init_ack, &dcid, false);
                assert_eq!(pn, 3 + idx as u64);
                assert_eq!(&head[6..6 + scid_len], scid.as_slice());
                assert_eq!(acked(&frames), Some(0..=idx as u64));
                for frame in packet::frames(&frames) {
                    assert!(matches!(
                        frame.unwrap(),
                        packet::Frame::Ack | packet::Frame::Padding(_)
                    ));
                }
            }

            let hs_ack = &replies[expected_initials];
            let hs_ack_long = parse_long(hs_ack).unwrap();
            assert_eq!(
                (hs_ack_long.ty, hs_ack.len(), &hs_ack[hs_ack_long.dcid]),
                (packet::HANDSHAKE, 31 + scid_len, scid.as_slice())
            );
            assert!(hs_ack[hs_ack_long.body].iter().any(|&b| b != 0));

            let hs_fin = &replies[expected_initials + 1];
            let hs_fin_long = parse_long(hs_fin).unwrap();
            assert_eq!(
                (hs_fin_long.ty, hs_fin.len(), &hs_fin[hs_fin_long.dcid]),
                (packet::HANDSHAKE, 33 + scid_len + hash_len, scid.as_slice())
            );
            assert!(hs_fin[hs_fin.len() - 16..].iter().any(|&b| b != 0));
        }
    }
}

#[tokio::test]
async fn variable_server_cid_lengths_work_across_migration_restart_and_gso() {
    let mut rng = StdRng::seed_from_u64(61);
    let server = Server::new(&[OTHER_PSK, PSK]);
    let mut clients = Vec::new();

    for (idx, scid_len) in [4usize, 8, 13, 20].into_iter().enumerate() {
        let name = format!("cid-{scid_len}.example");
        assert!(server.shapes().is_due(&name, Instant::now()));
        let shape = Shape::pack(tls::ServerHello::usual(), 0, scid_len, 2200, 1200);
        server
            .shapes()
            .put(&name, shape, &mut StdRng::seed_from_u64(62 + idx as u64));

        let psk = if idx % 2 == 0 { &PSK } else { &OTHER_PSK };
        let client = Client::new(psk, &name, false);
        let src = addr(10 + idx as u32);
        for d in client_sends(&client, &hello(160)) {
            server_gets(&server, src, &d);
        }
        for d in server_sends(&server, src, &hello(120)) {
            if let Some((_, replies)) = client_reads(&client, &d) {
                for r in replies {
                    assert_eq!(server_reads(&server, src, &r), Some((None, vec![])));
                }
            }
        }
        assert_eq!(client.dcid().unwrap().len(), scid_len);

        let pkt = data(&mut rng, 320);
        let up = client_sends(&client, &pkt);
        assert_eq!(up[0].len(), 1 + scid_len + pkt.len());
        assert_eq!(server_gets(&server, src, &up[0]), Some(pkt.clone()));

        let migrated = addr(100 + idx as u32);
        let pkt2 = data(&mut rng, 280);
        let up2 = client_sends(&client, &pkt2);
        assert_eq!(server_gets(&server, migrated, &up2[0]), Some(pkt2.clone()));
        server.confirm(migrated, &pkt2);
        let down = server_sends(&server, migrated, &pkt2);
        assert_eq!(down[0].len(), 1 + pkt2.len());
        assert_eq!(client_gets(&client, &down[0]), Some(pkt2));

        clients.push((scid_len, client));
    }

    // Fresh restarted server with empty peer table and unmeasured shapes recognizes every CID length.
    let restarted = Server::new(&[OTHER_PSK, PSK]);
    for (idx, (scid_len, client)) in clients.iter().enumerate() {
        let pkt = data(&mut rng, 240);
        let up = client_sends(client, &pkt);
        assert_eq!(up[0].len(), 1 + *scid_len + pkt.len());
        assert_eq!(
            server_gets(&restarted, addr(500 + idx as u32), &up[0]),
            Some(pkt.clone())
        );
        restarted.confirm(addr(500 + idx as u32), &pkt);
        let down = server_sends(&restarted, addr(500 + idx as u32), &pkt);
        assert_eq!(client_gets(client, &down[0]), Some(pkt));
    }

    // GSO / segmented batches work in both directions for 4, 8 and 20-byte server CIDs.
    for scid_len in [4usize, 8, 20] {
        let bind = || UdpCarrier::bind("127.0.0.1:0".parse().unwrap());
        let srv = QuicCarrier::server(bind().await.unwrap(), &[PSK], None).unwrap();
        let name = format!("gso-{scid_len}.example");
        if let End::Server(state, _) = &srv.end {
            assert!(state.shapes().is_due(&name, Instant::now()));
            let shape = Shape::pack(tls::ServerHello::usual(), 0, scid_len, 2200, 1200);
            state.shapes().put(
                &name,
                shape,
                &mut StdRng::seed_from_u64(70 + scid_len as u64),
            );
        }
        let cli = QuicCarrier::client(bind().await.unwrap(), &PSK, &name, false);
        let to = srv.local_addr().unwrap();
        let mut buf = vec![0; 65_535];
        cli.send_inner(to, &hello(180)).await.unwrap();
        let (_, from) = srv.recv_inner(&mut buf).await.unwrap();
        srv.send_inner(from, &hello(140)).await.unwrap();
        let _ = cli.recv_inner(&mut buf).await.unwrap();
        let warm = data(&mut rng, 64);
        cli.send_inner(to, &warm).await.unwrap();
        assert_eq!(srv.recv_packet_bytes(&mut buf).await.unwrap().0, warm);
        srv.confirm_data(from, &warm);

        let packets: Vec<_> = [900, 900, 900, 81].map(|n| data(&mut rng, n)).into();
        let batch = packets.concat();
        for (tx, rx, dst) in [(&cli, &srv, to), (&srv, &cli, from)] {
            if tx.supports_segments() {
                tx.udp().inner_socket().writable().await.unwrap();
                assert_eq!(tx.try_send_segments_count(dst, &batch, 900).unwrap(), 4);
            } else {
                for expected in &packets {
                    tx.send_inner(dst, expected).await.unwrap();
                }
            }
            for expected in &packets {
                let got = rx.recv_packet_bytes(&mut buf).await.unwrap().0;
                assert_eq!(&got[..], &expected[..]);
            }
        }
    }
}

#[tokio::test]
async fn datagram_caps_hold_for_uplink_downlink_multi_sni_and_smaller_user_mtu() {
    let bind = || UdpCarrier::bind("127.0.0.1:0".parse().unwrap());
    let srv = QuicCarrier::server(bind().await.unwrap(), &[PSK], None).unwrap();
    let to = srv.local_addr().unwrap();

    let cli_cf = QuicCarrier::client(bind().await.unwrap(), &PSK, "cf.example", false);
    let cli_g = QuicCarrier::client(bind().await.unwrap(), &PSK, "g.example", false);
    let mut buf = vec![0; 65_535];

    // Connect cf.example before measurement finishes (starts at fallback 1250B / 8B CID).
    cli_cf.send_inner(to, &hello(160)).await.unwrap();
    let (_, from_cf) = srv.recv_inner(&mut buf).await.unwrap();
    assert_eq!(srv.max_inner_payload_for(1500, from_cf) + 1, 1250);

    // Measure cf.example (1200B, 20B CID) and g.example (1250B, 8B CID).
    if let End::Server(state, _) = &srv.end {
        let _ = state.shapes().is_due("cf.example", Instant::now());
        state.shapes().put(
            "cf.example",
            Shape::pack(tls::ServerHello::usual(), 0, 20, 2200, 1200),
            &mut StdRng::seed_from_u64(81),
        );
        let _ = state.shapes().is_due("g.example", Instant::now());
        state.shapes().put(
            "g.example",
            Shape::pack(tls::ServerHello::usual(), 0, 8, 2200, 1250),
            &mut StdRng::seed_from_u64(82),
        );
    }
    // Pre-existing cf.example peer immediately reflects measured 1200B downlink cap (`1199 + 1 = 1200`).
    assert_eq!(srv.max_inner_payload_for(1500, from_cf) + 1, 1200);

    srv.send_inner(from_cf, &hello(120)).await.unwrap();
    let _ = cli_cf.recv_inner(&mut buf).await.unwrap();

    cli_g.send_inner(to, &hello(160)).await.unwrap();
    let (_, from_g) = srv.recv_inner(&mut buf).await.unwrap();
    assert_eq!(srv.max_inner_payload_for(1500, from_g) + 1, 1250);
    srv.send_inner(from_g, &hello(120)).await.unwrap();
    let _ = cli_g.recv_inner(&mut buf).await.unwrap();

    if let End::Server(state, _) = &srv.end {
        let mut rng = StdRng::seed_from_u64(83);
        for (i, c, cap) in [(1, &cli_cf, 1200), (2, &cli_g, 1250)] {
            let pkt = data(&mut rng, 100);
            let mut up = Vec::new();
            assert!(c.frame(to, &pkt, &mut up));
            assert_eq!(server_gets(state, addr(i), &up).as_ref(), Some(&pkt));
            srv.confirm_data(addr(i), &pkt);
            assert_eq!(srv.max_inner_payload_for(1500, addr(i)) + 1, cap);
        }
    }

    // Uplink cap is always 1250B total UDP payload (`max_inner + 1 + scid_len == 1250`).
    assert_eq!(cli_cf.max_inner_payload_for(1500, to) + 1 + 8, 1250);
    assert_eq!(cli_g.max_inner_payload_for(1500, to) + 1 + 8, 1250);
    // Smaller link MTU is preserved (`1210 - 28 = 1182 < 1250`).
    assert_eq!(cli_g.max_inner_payload_for(1210, to) + 1 + 8, 1210 - 28);
}

#[tokio::test]
async fn client_rotates_source_port_after_two_seconds_unanswered() {
    let bind = || UdpCarrier::bind("127.0.0.1:0".parse().unwrap());
    let srv = QuicCarrier::server(bind().await.unwrap(), &[PSK], None).unwrap();
    let cli = Arc::new(QuicCarrier::client(bind().await.unwrap(), &PSK, SNI, false));
    let to = srv.local_addr().unwrap();
    let port1 = cli.local_addr().unwrap().port();

    let rx_cli = Arc::clone(&cli);
    let reader = tokio::spawn(async move {
        let mut buf = vec![0; 4096];
        rx_cli.recv_packet_bytes(&mut buf).await.unwrap()
    });

    // Initial send on port1; server drops/ignores this opening completely.
    cli.send_inner(to, &hello(160)).await.unwrap();
    assert_eq!(cli.local_addr().unwrap().port(), port1);
    let mut drain = vec![0; 4096];
    let (_, seen_src1) = srv
        .udp()
        .inner_socket()
        .recv_from(&mut drain)
        .await
        .unwrap();
    assert_eq!(seen_src1.port(), port1);
    let (_, seen_src1b) = srv
        .udp()
        .inner_socket()
        .recv_from(&mut drain)
        .await
        .unwrap();
    assert_eq!(seen_src1b.port(), port1);

    // Wait past the 2-second START_OVER window: next send must rotate to a new source port.
    tokio::time::sleep(Duration::from_millis(2050)).await;
    cli.send_inner(to, &hello(160)).await.unwrap();
    let port2 = cli.local_addr().unwrap().port();
    assert_ne!(port2, port1);

    let mut srv_buf = vec![0; 65_535];
    let (n, from2) = srv.recv_inner(&mut srv_buf).await.unwrap();
    assert_eq!(from2.port(), port2);
    assert_eq!(&srv_buf[..n], &hello(160)[..]);

    srv.send_inner(from2, &hello(130)).await.unwrap();
    let (got, _) = tokio::time::timeout(Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got[..], &hello(130)[..]);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_failed_rebind_retries_before_the_next_flight() {
    let bind = || UdpCarrier::bind("127.0.0.1:0".parse().unwrap());
    let server = bind().await.unwrap();
    let dst = server.local_addr().unwrap();
    let mut cli = QuicCarrier::client_with_bind(
        bind().await.unwrap(),
        &PSK,
        SNI,
        false,
        BindOptions::default().with_interface(Some("bad\0name")),
    );
    let original = cli.local_addr().unwrap();
    cli.send_inner(dst, &hello(160)).await.unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(cli.send_inner(dst, &hello(160)).await.is_err());
    assert_eq!(cli.local_addr().unwrap(), original);

    let End::Client { bind_opts, .. } = &mut cli.end else {
        unreachable!()
    };
    bind_opts.interface = None;
    for _ in 0..3 {
        let old = cli.local_addr().unwrap();
        let socket = Arc::downgrade(&cli.udp());
        cli.send_inner(dst, &hello(160)).await.unwrap();
        assert_ne!(cli.local_addr().unwrap().port(), old.port());
        assert!(socket.upgrade().is_none());
        tokio::time::advance(Duration::from_secs(3)).await;
    }
}

#[test]
fn multi_psk_handshake_survives_earlier_proof_collision() {
    let server = Server::new(&[OTHER_PSK, PSK]);
    let other = super::proof::Proof::new(&OTHER_PSK);
    let real = super::proof::Proof::new(&PSK);
    let mut rng = StdRng::seed_from_u64(1);
    for (idx, resumed) in [(1u32, false), (2, true)] {
        let now = Ticks::now();
        let dcid = loop {
            let candidate = real.mint(now, &mut rng);
            if other.read(&candidate, now).is_some() {
                break candidate;
            }
        };
        let client = client(&PSK, resumed);
        let src = addr(idx);
        let mut got = Vec::new();
        for datagram in client.open_with_dcid(HOME, &hello(200), Instant::now(), dcid) {
            if let Some(pkt) = server_gets(&server, src, &datagram) {
                got.push(pkt);
            }
        }
        assert_eq!(got, [hello(200)]);
        let answer = server_sends(&server, src, &hello(150));
        assert!(!answer.is_empty());
        for datagram in answer {
            client_reads(&client, &datagram);
        }
        assert!(client.dcid().is_some());
    }
}

#[test]
fn many_random_handshakes_succeed() {
    let mut rng = StdRng::seed_from_u64(2026);
    for batch in 0..10u32 {
        let mut psks = [[0u8; 32]; 8];
        for psk in &mut psks {
            rng.fill_bytes(psk);
        }
        let server = Server::new(&psks);
        let target_psk = &psks[7];
        for i in 0..100u32 {
            let client = opened(&server, addr(batch * 100 + i), target_psk);
            assert!(client.dcid().is_some());
        }
    }
}
