//! In-place REALITY upgrade between the Rust client and server.
use crate::{
    RealityClientConnection, RealityServerConnection,
    common::CONTENT_TYPE_HANDSHAKE,
    in_place::InPlace,
    reality_tls13_messages::{DEFAULT_ALPN_PROTOCOLS, construct_client_hello, write_record_header},
    reality_util::{extract_server_cipher_suite, extract_server_key_share, x25519},
};
use aws_lc_rs::kem;
use std::io::{Read, Write};

const BASE: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 9;
    point
};

/// A ClientHello record offering `suite` and either key share order.
fn hello(suite: u16, hybrid: bool) -> Vec<u8> {
    let public = x25519(&[7; 32], &BASE).unwrap();
    let mlkem_public = hybrid.then(|| {
        kem::DecapsulationKey::generate(&kem::ML_KEM_768)
            .unwrap()
            .encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
    });
    let client_hello = construct_client_hello(
        &[1; 32],
        &[2; 32],
        &public,
        "cover.example",
        &[suite],
        DEFAULT_ALPN_PROTOCOLS,
        mlkem_public.as_ref().map(|bytes| bytes.as_ref()),
    )
    .unwrap();
    let mut out = write_record_header(CONTENT_TYPE_HANDSHAKE, client_hello.len() as u16);
    out.extend_from_slice(&client_hello);
    out
}

struct Peers {
    client: RealityClientConnection,
    server: RealityServerConnection,
    flight: Vec<u8>,
}

fn peers(masked: &[u8], client_keys: InPlace, server_keys: InPlace) -> std::io::Result<Peers> {
    let private = [0x55; 32];
    let public = x25519(&private, &BASE)?;
    let mut server = RealityServerConnection::in_place(masked, public, server_keys)?;
    let mut flight = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut flight)?;
    }
    let client = RealityClientConnection::in_place(masked, private, client_keys)?;
    Ok(Peers {
        client,
        server,
        flight,
    })
}

fn finish(mut peers: Peers) -> std::io::Result<()> {
    assert!(!peers.client.wants_write());
    // Deliver the flight in two pieces to cover partial records.
    let (head, tail) = peers.flight.split_at(peers.flight.len() / 2);
    for mut part in [head, tail] {
        while !part.is_empty() {
            peers.client.read_tls(&mut part)?;
            peers.client.process_new_packets()?;
        }
    }
    let mut finished = Vec::new();
    while peers.client.wants_write() {
        peers.client.write_tls(&mut finished)?;
    }
    assert!(finished.starts_with(&[20, 3, 3, 0, 1, 1]));
    assert_eq!(finished.get(6), Some(&23));
    peers.server.read_tls(&mut finished.as_slice())?;
    peers.server.process_new_packets()?;
    assert!(!peers.client.is_handshaking() && !peers.server.is_handshaking());
    peers.server.writer().write_all(b"origin")?;
    let mut data = Vec::new();
    while peers.server.wants_write() {
        peers.server.write_tls(&mut data)?;
    }
    peers.client.read_tls(&mut data.as_slice())?;
    peers.client.process_new_packets()?;
    let mut got = [0; 6];
    peers.client.reader().read_exact(&mut got)?;
    assert_eq!(&got, b"origin");
    Ok(())
}

#[test]
fn upgrades_for_every_suite_and_group() {
    for suite in [0x1301, 0x1302, 0x1303] {
        for hybrid in [false, true] {
            let masked = hello(suite, hybrid);
            let keys = InPlace::new(&[1; 32], &[2; 32], &masked).unwrap();
            let peers = peers(&masked, keys.clone(), keys.clone()).unwrap();
            let flight = &peers.flight;
            let hello_len = 5 + u16::from_be_bytes([flight[3], flight[4]]) as usize;
            let (hello, rest) = flight.split_at(hello_len);
            // The ServerHello: tag, echoed session ID, the client's first
            // suite and first key share group.
            assert!(keys.matches(hello));
            assert_eq!(hello[11..27], keys.tag);
            assert_eq!(hello[43], 32);
            assert_eq!(hello[44..76], masked[44..76]);
            assert_eq!(extract_server_cipher_suite(hello).unwrap(), suite);
            let (group, share) = extract_server_key_share(hello).unwrap();
            assert_eq!(group, if hybrid { 0x11ec } else { 0x001d });
            assert_eq!(share.len(), if hybrid { 1088 + 32 } else { 32 });
            // Then a ChangeCipherSpec and one padded handshake record.
            assert_eq!(rest[..6], [20, 3, 3, 0, 1, 1]);
            let len = u16::from_be_bytes([rest[9], rest[10]]) as usize;
            assert_eq!(rest[6], 23);
            assert_eq!(rest.len(), 11 + len);
            assert!((2400..=4300).contains(&len), "{len}");
            finish(peers).unwrap();
        }
    }
}

#[test]
fn derivation_is_bound_to_secret_salt_and_hello() {
    let masked = hello(0x1301, true);
    let keys = InPlace::new(&[1; 32], &[2; 32], &masked).unwrap();
    let mut other = masked.clone();
    *other.last_mut().unwrap() ^= 1;
    for changed in [
        InPlace::new(&[3; 32], &[2; 32], &masked).unwrap(),
        InPlace::new(&[1; 32], &[4; 32], &masked).unwrap(),
        InPlace::new(&[1; 32], &[2; 32], &other).unwrap(),
    ] {
        assert_ne!(changed.tag, keys.tag);
        assert_ne!(changed.vision, keys.vision);
        // A server holding other keys is not recognised, and a client that
        // is forced to continue cannot open the flight.
        let peers = peers(&masked, keys.clone(), changed).unwrap();
        let hello_len = 5 + u16::from_be_bytes([peers.flight[3], peers.flight[4]]) as usize;
        assert!(!keys.matches(&peers.flight[..hello_len]));
        assert!(finish(peers).is_err());
    }
    assert!(InPlace::new(&[1; 32], &[2; 32], &masked[..8]).is_err());
}

#[test]
fn rejects_foreign_or_altered_server_hello() {
    let masked = hello(0x1301, false);
    let keys = InPlace::new(&[1; 32], &[2; 32], &masked).unwrap();
    let fresh = || peers(&masked, keys.clone(), keys.clone()).unwrap();
    let hello_len = |flight: &[u8]| 5 + u16::from_be_bytes([flight[3], flight[4]]) as usize;

    // Truncated, HelloRetryRequest and wrong record type never match.
    let good = fresh().flight;
    let n = hello_len(&good);
    assert!(!keys.matches(&good[..n - 1]));
    let mut retry = good[..n].to_vec();
    retry[11..43].copy_from_slice(&[
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ]);
    assert!(!keys.matches(&retry));
    let mut alert = good[..n].to_vec();
    alert[0] = 21;
    assert!(!keys.matches(&alert));

    // Session ID not echoed.
    let mut peers_ = fresh();
    peers_.flight[44] ^= 1;
    assert!(finish(peers_).is_err());
    // Server key share changed: handshake keys differ.
    let mut peers_ = fresh();
    peers_.flight[n - 1] ^= 1;
    assert!(finish(peers_).is_err());
    // Encrypted flight changed.
    let mut peers_ = fresh();
    let last = peers_.flight.len() - 1;
    peers_.flight[last] ^= 1;
    assert!(finish(peers_).is_err());

    // A client Finished made with other keys is refused by the server.
    let mut peers_ = fresh();
    let mut wrong = peers(&masked, keys.clone(), keys.clone()).unwrap();
    wrong.client.read_tls(&mut wrong.flight.as_slice()).unwrap();
    wrong.client.process_new_packets().unwrap();
    let mut finished = Vec::new();
    wrong.client.write_tls(&mut finished).unwrap();
    peers_.server.read_tls(&mut finished.as_slice()).unwrap();
    assert!(peers_.server.process_new_packets().is_err());

    // Fragmented client CCS + Finished across small reads still completes.
    let mut peers_ = fresh();
    peers_
        .client
        .read_tls(&mut peers_.flight.as_slice())
        .unwrap();
    peers_.client.process_new_packets().unwrap();
    let mut second_flight = Vec::new();
    while peers_.client.wants_write() {
        peers_.client.write_tls(&mut second_flight).unwrap();
    }
    assert!(second_flight.starts_with(&[20, 3, 3, 0, 1, 1]));
    assert_eq!(second_flight.get(6), Some(&23));
    for chunk in [
        &second_flight[..3],
        &second_flight[3..6],
        &second_flight[6..],
    ] {
        let mut slice = chunk;
        peers_.server.read_tls(&mut slice).unwrap();
        peers_.server.process_new_packets().unwrap();
    }
    assert!(!peers_.client.is_handshaking() && !peers_.server.is_handshaking());
}

#[test]
fn server_needs_a_usable_offer() {
    let masked = hello(0x1301, true);
    let keys = InPlace::new(&[1; 32], &[2; 32], &masked).unwrap();
    // No TLS 1.3 suite the upgrade supports.
    let mut suites = masked.clone();
    let at = 76;
    assert_eq!(suites[at..at + 4], [0, 2, 0x13, 0x01]);
    suites[at + 3] = 0x04;
    assert!(RealityServerConnection::in_place(&suites, [9; 32], keys.clone()).is_err());
    // Truncated hello.
    assert!(RealityServerConnection::in_place(&masked[..60], [9; 32], keys.clone()).is_err());
    assert!(RealityClientConnection::in_place(&masked[..40], [9; 32], keys).is_err());
}
