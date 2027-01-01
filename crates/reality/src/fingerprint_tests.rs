//! Browser ClientHello layouts and their use in a REALITY handshake.
use crate::{
    RealityClientConnection, RealityServerConnection,
    fingerprint::Fingerprint,
    hybrid_tests::{configs, flush_client, flush_server},
    in_place::InPlace,
    reality_util::{extract_client_key_shares, extract_server_key_share},
};
use std::io::{Read, Write};

struct Parsed {
    suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}
impl Parsed {
    fn kinds(&self) -> Vec<u16> {
        self.extensions.iter().map(|(kind, _)| *kind).collect()
    }
    fn body(&self, kind: u16) -> &[u8] {
        &self.extensions.iter().find(|(k, _)| *k == kind).unwrap().1
    }
    /// Groups of the key_share entries with their key lengths.
    fn shares(&self) -> Vec<(u16, usize)> {
        let mut data = &self.body(51)[2..];
        let mut out = Vec::new();
        while !data.is_empty() {
            let len = u16::from_be_bytes([data[2], data[3]]) as usize;
            out.push((u16::from_be_bytes([data[0], data[1]]), len));
            data = &data[4 + len..];
        }
        out
    }
}
fn pairs(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|id| u16::from_be_bytes(*id))
        .collect()
}
fn parse(record: &[u8]) -> Parsed {
    assert_eq!(record[..3], [22, 3, 1]);
    assert_eq!(
        u16::from_be_bytes([record[3], record[4]]) as usize,
        record.len() - 5
    );
    let hello = &record[5..];
    assert_eq!(hello[0], 1);
    assert_eq!(
        u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize,
        hello.len() - 4
    );
    assert_eq!(hello[4..6], [3, 3]);
    assert_eq!(hello[38], 32);
    let mut at = 71;
    let n = u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    let suites = pairs(&hello[at + 2..at + 2 + n]);
    at += 2 + n;
    assert_eq!(hello[at..at + 2], [1, 0]);
    at += 2;
    let n = u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    let mut data = &hello[at + 2..];
    assert_eq!(data.len(), n);
    let mut extensions = Vec::new();
    while !data.is_empty() {
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        extensions.push((
            u16::from_be_bytes([data[0], data[1]]),
            data[4..4 + len].to_vec(),
        ));
        data = &data[4 + len..];
    }
    Parsed { suites, extensions }
}
fn is_grease(id: u16) -> bool {
    id & 0x0f0f == 0x0a0a && id >> 8 == id & 0xff
}
fn hello(fingerprint: Fingerprint, hybrid: bool) -> Vec<u8> {
    let mut client =
        RealityClientConnection::with_fingerprint(configs().0, hybrid, fingerprint).unwrap();
    flush_client(&mut client)
}
fn assert_chrome_layout(record: &[u8], expected_sni: &[u8]) {
    let parsed = parse(record);
    assert!(is_grease(parsed.suites[0]));
    assert_eq!(
        parsed.suites[1..],
        [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035
        ]
    );
    // GREASE first and last, with different values; the rest in any order.
    let kinds = parsed.kinds();
    let (first, last) = (kinds[0], kinds[kinds.len() - 1]);
    assert!(is_grease(first) && is_grease(last) && first != last);
    assert!(parsed.extensions[0].1.is_empty());
    assert_eq!(parsed.extensions[kinds.len() - 1].1, [0]);
    let mut middle = kinds[1..kinds.len() - 1].to_vec();
    middle.sort();
    assert_eq!(
        middle,
        [
            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 0xca34, 0xfe0d, 0xff01
        ]
    );
    let groups = pairs(&parsed.body(10)[2..]);
    assert!(is_grease(groups[0]));
    assert_eq!(groups[1..], [0x11ec, 0x001d, 0x0017, 0x0018]);
    assert_eq!(
        parsed.shares(),
        [(groups[0], 1), (0x11ec, 1184 + 32), (0x001d, 32)]
    );
    // GREASE key share carries a single zero byte.
    assert_eq!(parsed.body(51)[6], 0);
    let versions = parsed.body(43);
    assert!(is_grease(u16::from_be_bytes([versions[1], versions[2]])));
    assert_eq!((versions[0], &versions[3..]), (6, &[3, 4, 3, 3][..]));
    assert_eq!(parsed.body(16), b"\x00\x0c\x02h2\x08http/1.1");
    assert_eq!(parsed.body(0), expected_sni);
    let sigs = pairs(&parsed.body(13)[2..]);
    assert!(is_grease(sigs[0]));
    assert_eq!(
        sigs[1..],
        [
            0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
        ]
    );
    assert_eq!(parsed.body(27), [2, 0, 2]);
    assert_eq!(parsed.body(17613), b"\x00\x03\x02h2");
    assert_eq!(parsed.body(5), [1, 0, 0, 0, 0]);
    assert_eq!(parsed.body(0xff01), [0]);
    assert_eq!(parsed.body(11), [1, 0]);
    assert!(parsed.body(23).is_empty());
    assert!(parsed.body(35).is_empty());
    assert!(parsed.body(18).is_empty());
    assert_eq!(parsed.body(45), [1, 1]);

    let anchors = parsed.body(0xca34);
    assert_eq!(u16::from_be_bytes([anchors[0], anchors[1]]) as usize, 184);
    assert_eq!(anchors.len(), 186);
    let mut rest = &anchors[2..];
    let mut parsed_anchors = Vec::new();
    while !rest.is_empty() {
        let len = rest[0] as usize;
        assert!(len > 0);
        parsed_anchors.push(&rest[1..1 + len]);
        rest = &rest[1 + len..];
    }
    assert_eq!(
        parsed_anchors,
        vec![
            &[0x82, 0xdf, 0x13, 0x02, 0x01][..],
            &[0x82, 0xdf, 0x13, 0x02, 0x06],
            &[0x82, 0xdf, 0x13, 0x02, 0x0d],
            &[0x82, 0xdf, 0x13, 0x02, 0x0e],
            &[0x82, 0xdf, 0x13, 0x02, 0x0f],
            &[0x82, 0xdf, 0x13, 0x02, 0x12],
            &[0x82, 0xdf, 0x13, 0x02, 0x13],
            &[0x82, 0xdf, 0x13, 0x02, 0x14],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
            &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
            &[0xd6, 0x79, 0x09, 0x01],
            &[0xd6, 0x79, 0x09, 0x04],
            &[0xd6, 0x79, 0x09, 0x05],
            &[0xd6, 0x79, 0x09, 0x06],
            &[0xd6, 0x79, 0x09, 0x07],
            &[0xd6, 0x79, 0x09, 0x08],
            &[0xd6, 0x79, 0x09, 0x0a],
            &[0xd6, 0x79, 0x09, 0x0b],
            &[0xd6, 0x79, 0x09, 0x0c],
            &[0xd6, 0x79, 0x09, 0x0d],
            &[0xd6, 0x79, 0x09, 0x0f],
        ]
    );

    let ech = parsed.body(0xfe0d);
    assert_eq!(
        (&ech[..5], &ech[6..8]),
        (&[0, 0, 1, 0, 1][..], &[0, 32][..])
    );
    let payload = u16::from_be_bytes([ech[40], ech[41]]) as usize;
    assert!([144, 176, 208, 240].contains(&payload));
    assert_eq!(ech.len(), 42 + payload);
}

#[test]
fn chrome_layout() {
    assert_chrome_layout(
        &hello(Fingerprint::Chrome, true),
        b"\x00\x0f\x00\x00\x0ctest.example",
    );

    // Matches the captured Chrome 155.0.8059.40 record length for www.example.com.
    let mut cfg = configs().0;
    cfg.server_name = "www.example.com".into();
    let mut client = RealityClientConnection::new(cfg.clone()).unwrap();
    let default_record = flush_client(&mut client);
    assert_chrome_layout(&default_record, b"\x00\x12\x00\x00\x0fwww.example.com");
    let ech = parse(&default_record).body(0xfe0d).to_vec();
    let ech_payload = u16::from_be_bytes([ech[40], ech[41]]) as usize;
    assert_eq!(default_record.len(), 1955 - 176 + ech_payload);

    let mut with_hybrid_client = RealityClientConnection::with_hybrid(cfg, true).unwrap();
    assert_chrome_layout(
        &flush_client(&mut with_hybrid_client),
        b"\x00\x12\x00\x00\x0fwww.example.com",
    );

    // The order changes between connections.
    let orders: std::collections::HashSet<Vec<u16>> = (0..8)
        .map(|_| parse(&hello(Fingerprint::Chrome, true)).kinds()[1..18].to_vec())
        .collect();
    assert!(orders.len() > 1);
}

#[test]
fn without_hybrid_the_group_and_share_are_left_out() {
    let parsed = parse(&hello(Fingerprint::Chrome, false));
    assert!(!pairs(&parsed.body(10)[2..]).contains(&0x11ec));
    assert!(parsed.shares().iter().all(|(group, _)| *group != 0x11ec));
}

#[test]
fn handshakes_with_chrome_fingerprint() {
    for hybrid in [false, true] {
        let (client_config, server_config) = configs();
        let mut client =
            RealityClientConnection::with_fingerprint(client_config, hybrid, Fingerprint::Chrome)
                .unwrap();
        let hello = flush_client(&mut client);
        // Both shares carry one X25519 key, as REALITY auth needs.
        let shares = extract_client_key_shares(&hello).unwrap();
        assert_eq!(shares.hybrid.is_some(), hybrid);
        if let Some(share) = &shares.hybrid {
            assert_eq!(share[1184..], shares.x25519.unwrap());
        }
        let mut server = RealityServerConnection::new(server_config.clone()).unwrap();
        server.validate_client_hello(&hello).unwrap();
        server.build_server_response(vec![]).unwrap();
        let flight = flush_server(&mut server);
        let (group, _) = extract_server_key_share(&flight).unwrap();
        assert_eq!(group, if hybrid { 0x11ec } else { 0x001d });
        client.read_tls(&mut flight.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        let finished = flush_client(&mut client);
        server.read_tls(&mut finished.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        client.writer().write_all(b"ping").unwrap();
        let data = flush_client(&mut client);
        server.read_tls(&mut data.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0; 4];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        // A hello changed after it was made fails REALITY auth.
        let mut changed = hello.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        let mut server = RealityServerConnection::new(server_config).unwrap();
        assert!(server.validate_client_hello(&changed).is_err());

        // The in-place server answers a browser hello with its first
        // suite and first usable group, skipping GREASE.
        let keys = InPlace::new(&[1; 32], &[2; 32], &hello).unwrap();
        let mut server = RealityServerConnection::in_place(&hello, keys).unwrap();
        let flight = flush_server(&mut server);
        let (group, _) = extract_server_key_share(&flight).unwrap();
        assert_eq!(group, if hybrid { 0x11ec } else { 0x001d });
        assert_eq!(
            crate::reality_util::extract_server_cipher_suite(&flight).unwrap(),
            0x1301
        );
    }
}

#[test]
fn only_implemented_names_are_accepted() {
    assert_eq!(Fingerprint::parse("chrome").unwrap(), Fingerprint::Chrome);
    assert_eq!(Fingerprint::default(), Fingerprint::Chrome);
    for name in [
        "",
        "Chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
        "unsafe",
    ] {
        assert!(Fingerprint::parse(name).is_err(), "{name}");
    }
}

#[test]
fn ech_slot_matches_chrome_layout_and_record_sizes() {
    use crate::fingerprint::{CHROME_ECH_PAYLOAD_LENS, chrome_client_hello_ech_slot};

    let random = [0x11; 32];
    let sid = [0x22; 32];
    let x25519 = [0x33; 32];
    let mlkem = vec![0x44; 1184];

    for len in CHROME_ECH_PAYLOAD_LENS {
        let (mut hello, slot) = chrome_client_hello_ech_slot(
            &random,
            &sid,
            &x25519,
            "www.example.com",
            Some(&mlkem),
            len,
        )
        .unwrap();
        assert_eq!(slot.len(), len);
        assert!(hello[slot.clone()].iter().all(|&b| b == 0));
        let fill: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
        hello[slot].copy_from_slice(&fill);

        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        assert_eq!(record.len(), 1955 - 176 + len);
        assert_chrome_layout(&record, b"\x00\x12\x00\x00\x0fwww.example.com");
        let ech = parse(&record).body(0xfe0d).to_vec();
        assert_eq!(&ech[42..], fill.as_slice());
    }

    assert!(
        chrome_client_hello_ech_slot(&random, &sid, &x25519, "www.example.com", Some(&mlkem), 160)
            .is_err()
    );
    assert!(chrome_client_hello_ech_slot(&random, &sid, &x25519, "", Some(&mlkem), 176).is_err());
    assert!(
        chrome_client_hello_ech_slot(
            &random,
            &sid,
            &x25519,
            "www.example.com",
            Some(&[0; 32]),
            176
        )
        .is_err()
    );
}
