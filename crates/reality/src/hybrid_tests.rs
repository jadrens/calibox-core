//! Key share negotiation between the REALITY client and server.
use crate::{
    RealityClientConfig, RealityClientConnection, RealityServerConfig, RealityServerConnection,
    reality_util::{extract_client_key_shares, extract_server_key_share},
};
use aws_lc_rs::agreement;
use std::io::{Read, Write};

pub(crate) fn configs() -> (RealityClientConfig, RealityServerConfig) {
    let private_key = [7; 32];
    let public = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_key)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
    (
        RealityClientConfig {
            public_key: public.as_ref().try_into().unwrap(),
            short_id,
            server_name: "test.example".into(),
            cipher_suites: vec![],
            mldsa65_verify: None,
            client_version: crate::DEFAULT_CLIENT_VERSION,
        },
        RealityServerConfig {
            private_key,
            short_ids: vec![short_id],
            dest: "test.example".into(),
            max_time_diff: Some(60_000),
            min_client_version: None,
            max_client_version: None,
            cipher_suites: vec![],
            mldsa65_seed: None,
        },
    )
}
pub(crate) fn flush_client(client: &mut RealityClientConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut out).unwrap();
    }
    out
}
pub(crate) fn flush_server(server: &mut RealityServerConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).unwrap();
    }
    out
}
/// Completes a handshake and one echo. `edit` may change the server flight.
fn handshake(hybrid: bool, edit: impl Fn(&mut Vec<u8>)) -> std::io::Result<(Vec<u8>, u16)> {
    let (client_config, server_config) = configs();
    let mut client = RealityClientConnection::with_hybrid(client_config, hybrid)?;
    let hello = flush_client(&mut client);
    let mut server = RealityServerConnection::new(server_config)?;
    server.validate_client_hello(&hello)?;
    server.build_server_response(vec![])?;
    let mut flight = flush_server(&mut server);
    let (group, _) = extract_server_key_share(&flight)?;
    edit(&mut flight);
    client.read_tls(&mut flight.as_slice())?;
    client.process_new_packets()?;
    let finished = flush_client(&mut client);
    assert!(finished.starts_with(&[20, 3, 3, 0, 1, 1]));
    assert_eq!(finished.get(6), Some(&23));
    server.read_tls(&mut finished.as_slice())?;
    server.process_new_packets()?;
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.writer().write_all(b"ping")?;
    let data = flush_client(&mut client);
    server.read_tls(&mut data.as_slice())?;
    server.process_new_packets()?;
    let mut got = [0; 4];
    server.reader().read_exact(&mut got)?;
    assert_eq!(&got, b"ping");
    Ok((hello, group))
}

#[test]
fn hybrid_share_precedes_x25519_and_is_negotiated() {
    let (hello, group) = handshake(true, |_| {}).unwrap();
    assert_eq!(group, 0x11ec);
    let shares = extract_client_key_shares(&hello).unwrap();
    let hybrid = shares.hybrid.as_ref().unwrap();
    assert_eq!(hybrid.len(), 1184 + 32);
    // xtls/reality authenticates with the plain share; both carry one key.
    assert_eq!(shares.auth_key(), shares.x25519);
    assert_eq!(hybrid[1184..], shares.x25519.unwrap());
    // Wire order: the hybrid entry is the first one in key_share and in
    // supported_groups.
    let find = |needle: &[u8]| {
        hello
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    };
    assert!(find(&[0x11, 0xec, 0x04, 0xc0]) < find(&[0x00, 0x1d, 0x00, 0x20]));
    assert!(
        hello
            .windows(8)
            .any(|w| w == [0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18])
    );
}

#[test]
fn x25519_only_client_is_still_accepted() {
    let (hello, group) = handshake(false, |_| {}).unwrap();
    assert_eq!(group, 0x001d);
    assert!(extract_client_key_shares(&hello).unwrap().hybrid.is_none());
}

#[test]
fn corrupted_or_unoffered_server_share_fails() {
    // A flipped ML-KEM ciphertext byte yields another secret: the encrypted
    // flight cannot be opened.
    let key_share = |flight: &[u8]| {
        flight
            .windows(4)
            .position(|w| w == [0x11, 0xec, 0x04, 0x60])
            .unwrap()
    };
    assert!(
        handshake(true, |flight| {
            let at = key_share(flight);
            flight[at + 10] ^= 1;
        })
        .is_err()
    );
    // A hybrid ServerHello for a client that offered only X25519.
    let (client_config, server_config) = configs();
    let mut offered = RealityClientConnection::new(client_config.clone()).unwrap();
    let mut server = RealityServerConnection::new(server_config).unwrap();
    server
        .validate_client_hello(&flush_client(&mut offered))
        .unwrap();
    server.build_server_response(vec![]).unwrap();
    let flight = flush_server(&mut server);
    let mut legacy = RealityClientConnection::with_hybrid(client_config, false).unwrap();
    flush_client(&mut legacy);
    legacy.read_tls(&mut flight.as_slice()).unwrap();
    assert!(legacy.process_new_packets().is_err());
}

#[test]
fn hybrid_only_client_hello_authenticates_with_its_x25519_half() {
    let (client_config, server_config) = configs();
    let mut client = RealityClientConnection::new(client_config).unwrap();
    let hello = flush_client(&mut client);
    let shares = extract_client_key_shares(&hello).unwrap();
    let only = crate::reality_util::ClientShares {
        x25519: None,
        hybrid: shares.hybrid.clone(),
    };
    assert_eq!(only.auth_key(), shares.x25519);
    // Malformed share lists are rejected before any key agreement.
    let mut broken = hello.clone();
    let at = broken
        .windows(4)
        .position(|w| w == [0x11, 0xec, 0x04, 0xc0])
        .unwrap();
    broken[at + 3] = 0xbf;
    let mut server = RealityServerConnection::new(server_config).unwrap();
    assert!(server.validate_client_hello(&broken).is_err());
}
