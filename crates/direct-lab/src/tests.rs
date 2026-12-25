use crate::{
    ClientHelloLayout, ClientHelloSplitPosition, DirectLabOptions, DirectLabTcpStream,
    HttpHostEvasionMode, HttpHostEvasionOptions, MAX_HTTP_HEADER_LEN, QuicCryptoBogusFrameOptions,
    QuicCryptoSplitOptions, QuicTransformAssociation, QuicTransformConfig, SplitPoint,
    TcpOobOptions, TcpPipelineConfig, TcpSplitOptions, TlsRecordClientHelloSplitOptions,
    TlsRecordSplitStream, apply_http_crlf_prefix, apply_http_host_evasion, decrypt_quic_initial,
    find_http_host_range, resolve_tcp_cut_points, split_client_hello_record,
    transform_http_request, transform_quic_initial_datagram,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn build_synthetic_client_hello(hostname: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // server_name extension (0x0000)
    if !hostname.is_empty() {
        let name = hostname.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let ext_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    // supported_versions (0x002b): TLS 1.3
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&[0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session_id_len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 outer record version
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn parse_records(bytes: &[u8]) -> Vec<([u8; 2], Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 5 <= bytes.len() {
        assert_eq!(bytes[pos], 0x16);
        let ver = [bytes[pos + 1], bytes[pos + 2]];
        let len = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        assert!(pos + 5 + len <= bytes.len(), "truncated record");
        out.push((ver, bytes[pos + 5..pos + 5 + len].to_vec()));
        pos += 5 + len;
    }
    assert_eq!(pos, bytes.len(), "trailing unparsed bytes");
    out
}

#[test]
fn config_parses_all_positions_and_rejects_invalid_values() {
    let def = DirectLabOptions::default();
    assert!(!def.tfo);
    assert!(def.happy_eyeballs.enable);
    assert!(!def.tls_record_clienthello_split.enable);
    assert_eq!(
        def.tls_record_clienthello_split.position,
        ClientHelloSplitPosition::Single(SplitPoint::SniMid)
    );
    assert!(def.tls_record_clienthello_split.split_write);
    assert!(!def.tls_record_clienthello_split.heterogeneous_version);
    assert_eq!(def.tls_record_clienthello_split.write_delay_ms, 0);
    assert!(def.validate().is_ok());

    let cases = [
        (
            r#""sni-mid""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniMid),
        ),
        (
            r#""sni-start""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniStart),
        ),
        (
            r#""sni""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniStart),
        ),
        (
            r#""sub-header""#,
            ClientHelloSplitPosition::Single(SplitPoint::SubHeader),
        ),
        (
            r#""header""#,
            ClientHelloSplitPosition::Single(SplitPoint::SubHeader),
        ),
        (
            r#""extensions""#,
            ClientHelloSplitPosition::Single(SplitPoint::Extensions),
        ),
        (
            r#""before-extensions""#,
            ClientHelloSplitPosition::Single(SplitPoint::Extensions),
        ),
        (
            r#""extensions-len""#,
            ClientHelloSplitPosition::Single(SplitPoint::ExtensionsLen),
        ),
        (
            r#""midsld""#,
            ClientHelloSplitPosition::Single(SplitPoint::MidSld),
        ),
        (
            r#""mid""#,
            ClientHelloSplitPosition::Single(SplitPoint::Mid),
        ),
        (
            r#""half""#,
            ClientHelloSplitPosition::Single(SplitPoint::Mid),
        ),
        (
            r#""random""#,
            ClientHelloSplitPosition::Single(SplitPoint::Random),
        ),
        (
            r#""1+s""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniOffset(1)),
        ),
        (
            r#""-2+s""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniOffset(-2)),
        ),
        (
            r#""sni+2""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniOffset(2)),
        ),
        (
            r#""sni-1""#,
            ClientHelloSplitPosition::Single(SplitPoint::SniOffset(-1)),
        ),
        (
            r#""extensions+1""#,
            ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(1)),
        ),
        (
            r#""extensions-2""#,
            ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(-2)),
        ),
        (
            r#""2+e""#,
            ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(2)),
        ),
        (
            r#"2"#,
            ClientHelloSplitPosition::Single(SplitPoint::Offset(2)),
        ),
        (
            r#"32"#,
            ClientHelloSplitPosition::Single(SplitPoint::Offset(32)),
        ),
        (
            r#"[2, "sni-mid"]"#,
            ClientHelloSplitPosition::Multiple(vec![SplitPoint::Offset(2), SplitPoint::SniMid]),
        ),
    ];

    for (raw, expected) in cases {
        let json =
            format!(r#"{{"tls-record-clienthello-split":{{"enable":true,"position":{raw}}}}}"#);
        let parsed: DirectLabOptions = serde_json::from_str(&json).unwrap_or_else(|e| {
            panic!("failed to parse {json}: {e}");
        });
        parsed.validate().unwrap();
        assert_eq!(
            parsed.tls_record_clienthello_split.position, expected,
            "{raw}"
        );
    }

    let full: DirectLabOptions = serde_json::from_str(
        r#"{
            "enable-tfo": true,
            "happy-eyeballs": { "enable": true, "try-delay-ms": 150, "interleave": 2, "max-concurrent-try": 6 },
            "tcp-congestion": { "algorithm": "system" },
            "tls-record-clienthello-split": {
                "enable": true,
                "position": ["sub-header", "1+s"],
                "heterogeneous-version": true,
                "split-write": false,
                "write-delay-ms": 10
            }
        }"#,
    )
    .unwrap();
    full.validate().unwrap();
    assert!(full.tfo);
    assert!(full.tls_record_clienthello_split.heterogeneous_version);
    assert!(!full.tls_record_clienthello_split.split_write);
    assert_eq!(full.tls_record_clienthello_split.write_delay_ms, 10);

    for bad in [
        r#"{"tls-record-clienthello-split":{"position":0}}"#,
        r#"{"tls-record-clienthello-split":{"position":16384}}"#,
        r#"{"tls-record-clienthello-split":{"position":-1}}"#,
        r#"{"tls-record-clienthello-split":{"position":[]}}"#,
        r#"{"tls-record-clienthello-split":{"position":"unknown"}}"#,
        r#"{"tls-record-clienthello-split":{"unknown-key":true}}"#,
        r#"{"unknown-top":1}"#,
    ] {
        assert!(
            serde_json::from_str::<DirectLabOptions>(bad).is_err(),
            "{bad}"
        );
    }

    let bad_delay: DirectLabOptions = serde_json::from_str(
        r#"{"tls-record-clienthello-split":{"enable":true,"write-delay-ms":1000}}"#,
    )
    .unwrap();
    assert!(bad_delay.validate().is_err());
}

#[test]
fn byte_level_split_positions_and_heterogeneous_versions() {
    let record = build_synthetic_client_hello("www.cloudflare.com");
    let orig_payload = &record[5..];
    let layout = ClientHelloLayout::parse(orig_payload).expect("layout");
    let sni_range = layout.sni_range.clone().expect("sni range");
    assert_eq!(&orig_payload[sni_range.clone()], b"www.cloudflare.com");
    let ext_off = layout.extensions_len_offset.expect("extensions offset");

    let run = |pos: ClientHelloSplitPosition, hetero: bool, split_write: bool| {
        let opts = TlsRecordClientHelloSplitOptions {
            enable: true,
            position: pos,
            heterogeneous_version: hetero,
            split_write,
            write_delay_ms: 0,
        };
        split_client_hello_record(&record, &opts)
    };

    // 1. sub-header: first record payload length == 2
    let segs = run(
        ClientHelloSplitPosition::Single(SplitPoint::SubHeader),
        false,
        true,
    );
    assert_eq!(segs.len(), 2);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs[0].1.len(), 2);
    assert_eq!(
        recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(),
        orig_payload
    );

    // 2. sni-mid: splits right in the middle of hostname
    let segs = run(
        ClientHelloSplitPosition::Single(SplitPoint::SniMid),
        false,
        true,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1.len(), sni_range.start + sni_range.len() / 2);
    assert_eq!(recs[0].1.len() + recs[1].1.len(), orig_payload.len());

    // 3. 1+s: splits 1 byte after SNI start
    let segs = run(
        ClientHelloSplitPosition::Single(SplitPoint::SniOffset(1)),
        false,
        true,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1.len(), sni_range.start + 1);
    assert_eq!(recs[0].1.last().copied(), Some(b'w'));

    // 4. midsld: splits inside "cloudflare"
    let segs = run(
        ClientHelloSplitPosition::Single(SplitPoint::MidSld),
        false,
        true,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    let sld_start = sni_range.start + b"www.".len();
    assert_eq!(recs[0].1.len(), sld_start + b"cloudflare".len() / 2);

    // 5. extensions: splits before extensions_length
    let segs = run(
        ClientHelloSplitPosition::Single(SplitPoint::Extensions),
        false,
        true,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1.len(), ext_off);

    // 6. heterogeneous version + multiple cut points
    let segs = run(
        ClientHelloSplitPosition::Multiple(vec![
            SplitPoint::SubHeader,
            SplitPoint::SniOffset(1),
            SplitPoint::SniMid,
        ]),
        true,
        true,
    );
    assert_eq!(segs.len(), 4);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs[0].0, [0x03, 0x03]);
    assert_eq!(recs[1].0, [0x03, 0x01]);
    assert_eq!(recs[2].0, [0x03, 0x01]);
    assert_eq!(recs[3].0, [0x03, 0x01]);
    assert_eq!(
        recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(),
        orig_payload
    );

    // 7. split_write = false merges all records into a single write buffer
    let merged = run(
        ClientHelloSplitPosition::Single(SplitPoint::SubHeader),
        true,
        false,
    );
    assert_eq!(merged.len(), 1);
    let recs = parse_records(&merged[0]);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].0, [0x03, 0x03]);
    assert_eq!(recs[1].0, [0x03, 0x01]);

    // 8. random & no-SNI fallback
    let no_sni = build_synthetic_client_hello("");
    let opts = TlsRecordClientHelloSplitOptions {
        enable: true,
        position: ClientHelloSplitPosition::Single(SplitPoint::Random),
        ..Default::default()
    };
    let recs = parse_records(&split_client_hello_record(&no_sni, &opts).concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(
        recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(),
        &no_sni[5..]
    );
}

#[tokio::test]
async fn stream_passes_through_non_tls_and_short_eof() {
    let opts = TlsRecordClientHelloSplitOptions {
        enable: true,
        position: ClientHelloSplitPosition::Single(SplitPoint::SniMid),
        ..Default::default()
    };

    // HTTP GET
    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = TlsRecordSplitStream::new(client, opts.clone());
    let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    wrapped.write_all(req).await.unwrap();
    wrapped.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, req);

    // Short TLS-like prefix then EOF
    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = TlsRecordSplitStream::new(client, opts);
    wrapped.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    wrapped.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, [0x16, 0x03, 0x01]);
}

#[tokio::test]
async fn stream_handles_chunked_client_hello_and_delayed_drain_without_flush() {
    let record = build_synthetic_client_hello("example.com");
    let opts = TlsRecordClientHelloSplitOptions {
        enable: true,
        position: ClientHelloSplitPosition::Single(SplitPoint::SniMid),
        heterogeneous_version: true,
        split_write: true,
        write_delay_ms: 15,
    };

    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = TlsRecordSplitStream::new(client, opts);

    // Write ClientHello split across two writes, plus a trailing byte right after.
    let mut payload_with_tail = record.clone();
    payload_with_tail.extend_from_slice(b"TAIL");
    let writer = tokio::spawn(async move {
        wrapped.write_all(&payload_with_tail[..3]).await.unwrap();
        wrapped.write_all(&payload_with_tail[3..]).await.unwrap();
        // Deliberately read without calling flush() first to verify poll_read drives draining.
        let mut ack = [0u8; 2];
        wrapped.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");
    });

    let mut received = Vec::new();
    let expected_extra_headers = 5; // 1 extra TLS record header
    received.resize(record.len() + expected_extra_headers + 4, 0);
    server.read_exact(&mut received).await.unwrap();
    server.write_all(b"OK").await.unwrap();
    writer.await.unwrap();

    let (tls_part, tail) = received.split_at(record.len() + expected_extra_headers);
    assert_eq!(tail, b"TAIL");
    let recs = parse_records(tls_part);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].0, [0x03, 0x03]);
    assert_eq!(recs[1].0, [0x03, 0x01]);
    assert_eq!(
        recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(),
        &record[5..]
    );
}

#[tokio::test]
async fn real_tls13_handshake_succeeds_with_split_records_on_wire() {
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["lab.example.com".to_owned()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let server_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let server_task = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    // Wire-observing TCP relay to count initial TLS handshake records.
    let observer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let observer_addr = observer_listener.local_addr().unwrap();
    let observer_task = tokio::spawn(async move {
        let (mut inbound, _) = observer_listener.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
        let mut captured = Vec::new();
        let (mut ir, mut iw) = inbound.split();
        let (mut ur, mut uw) = upstream.split();
        let c2s = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ir.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if captured.len() < 4096 {
                    let take = n.min(4096 - captured.len());
                    captured.extend_from_slice(&buf[..take]);
                }
                uw.write_all(&buf[..n]).await?;
            }
            uw.shutdown().await
        };
        let s2c = tokio::io::copy(&mut ur, &mut iw);
        let _ = tokio::join!(c2s, s2c);
        captured
    });

    let tcp = tokio::net::TcpStream::connect(observer_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let opts = TlsRecordClientHelloSplitOptions {
        enable: true,
        position: ClientHelloSplitPosition::Multiple(vec![
            SplitPoint::SubHeader,
            SplitPoint::SniMid,
        ]),
        heterogeneous_version: true,
        split_write: true,
        write_delay_ms: 0,
    };
    let wrapped = TlsRecordSplitStream::new(tcp, opts);
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let mut tls = connector
        .connect(ServerName::try_from("lab.example.com").unwrap(), wrapped)
        .await
        .unwrap();
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    tls.shutdown().await.unwrap();

    server_task.await.unwrap();
    let captured = observer_task.await.unwrap();

    // Parse initial TLS handshake records (0x16) from wire capture.
    let mut pos = 0;
    let mut hs_records = Vec::new();
    while pos + 5 <= captured.len() && captured[pos] == 0x16 {
        let ver = [captured[pos + 1], captured[pos + 2]];
        let len = u16::from_be_bytes([captured[pos + 3], captured[pos + 4]]) as usize;
        if pos + 5 + len > captured.len() {
            break;
        }
        hs_records.push((ver, len));
        pos += 5 + len;
    }
    assert!(
        hs_records.len() >= 3,
        "expected >= 3 ClientHello records, got {hs_records:?}"
    );
    assert_eq!(hs_records[0], ([0x03, 0x03], 2));
    assert_eq!(hs_records[1].0, [0x03, 0x01]);
    assert_eq!(hs_records[2].0, [0x03, 0x01]);
}

fn build_synthetic_quic_initial(
    version: u32,
    dcid: &[u8],
    pn: u64,
    plaintext_payload: &[u8],
) -> Vec<u8> {
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    const V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const V2_SALT: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];

    let expand = |h: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]| {
        let mut info = Vec::new();
        info.extend_from_slice(&(out.len() as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0);
        h.expand(&info, out).unwrap();
    };

    let (pkt_type, salt, kl, il, hl) = if version == 0x0000_0001 {
        (
            0x00u8,
            &V1_SALT,
            b"quic key" as &[u8],
            b"quic iv" as &[u8],
            b"quic hp" as &[u8],
        )
    } else {
        (
            0x01u8,
            &V2_SALT,
            b"quicv2 key" as &[u8],
            b"quicv2 iv" as &[u8],
            b"quicv2 hp" as &[u8],
        )
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut secret = [0u8; 32];
    expand(&initial, b"client in", &mut secret);
    let client = Hkdf::<Sha256>::from_prk(&secret).unwrap();
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    expand(&client, kl, &mut key);
    expand(&client, il, &mut iv);
    expand(&client, hl, &mut hp_key);

    let pn_len = 2usize; // pn encoded in 2 bytes
    let first = 0xc0 | (pkt_type << 4) | ((pn_len as u8) - 1);
    let payload_len = pn_len + plaintext_payload.len() + 16;
    assert!(payload_len < 16384);

    let mut header = Vec::new();
    header.push(first);
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // scid_len
    header.push(0); // token_len = 0
    // 2-byte varint length
    header.push(0x40 | ((payload_len >> 8) as u8));
    header.push((payload_len & 0xff) as u8);
    let pn_offset = header.len();
    let pn_be = (pn as u16).to_be_bytes();
    header.extend_from_slice(&pn_be);

    let mut nonce = iv;
    let pn8 = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn8[i];
    }

    let mut buf = plaintext_payload.to_vec();
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut buf)
        .unwrap();

    let mut pkt = Vec::with_capacity(header.len() + buf.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&buf);
    pkt.extend_from_slice(&tag);

    let hp = Aes128::new_from_slice(&hp_key).unwrap();
    let mut mask = GenericArray::clone_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
    hp.encrypt_block(&mut mask);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
    pkt
}

#[tokio::test]
async fn quic_transform_association_rewrites_on_loopback_udp() {
    use calibox_transport::udp::{Connected, Datagram};
    use tokio::net::UdpSocket;

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(peer_addr).await.unwrap();

    let mut assoc = QuicTransformAssociation::with_config(
        Box::new(Connected(client)),
        crypto_split(ClientHelloSplitPosition::Single(SplitPoint::SniMid)),
    );
    let (orig, client_hello) = make_quic_client_hello_initial(0x0000_0001, "lab.example.com");

    assoc.send(orig).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, src) = peer.recv_from(&mut buf).await.unwrap();
    let frames = parse_test_initial_frames(&decrypt_quic_initial(&buf[..n]).unwrap());
    let parts = crypto_frames(&frames);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1].0 as usize, parts[0].1.len());
    assert_eq!([parts[0].1, parts[1].1].concat(), client_hello);
    peer.send_to(b"ACK", src).await.unwrap();
    assert_eq!(assoc.recv().await.unwrap(), b"ACK");
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedFrame {
    Padding(usize),
    Ack { largest: u64 },
    Crypto { offset: u64, data: Vec<u8> },
}

fn read_test_varint(buf: &[u8]) -> (u64, usize) {
    let first = buf[0];
    let len = 1usize << (first >> 6);
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    (val, len)
}

fn parse_test_initial_frames(payload: &[u8]) -> Vec<ParsedFrame> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos < payload.len() {
        let ft = payload[pos];
        pos += 1;
        match ft {
            0x00 => {
                let mut count = 1;
                while pos < payload.len() && payload[pos] == 0x00 {
                    pos += 1;
                    count += 1;
                }
                frames.push(ParsedFrame::Padding(count));
            }
            0x02 => {
                let (largest, n) = read_test_varint(&payload[pos..]);
                pos += n;
                let (_, n) = read_test_varint(&payload[pos..]);
                pos += n;
                let (cnt, n) = read_test_varint(&payload[pos..]);
                pos += n;
                let (_, n) = read_test_varint(&payload[pos..]);
                pos += n;
                for _ in 0..cnt {
                    let (_, n) = read_test_varint(&payload[pos..]);
                    pos += n;
                    let (_, n) = read_test_varint(&payload[pos..]);
                    pos += n;
                }
                frames.push(ParsedFrame::Ack { largest });
            }
            0x06 => {
                let (offset, n) = read_test_varint(&payload[pos..]);
                pos += n;
                let (length, n) = read_test_varint(&payload[pos..]);
                pos += n;
                let end = pos + length as usize;
                frames.push(ParsedFrame::Crypto {
                    offset,
                    data: payload[pos..end].to_vec(),
                });
                pos = end;
            }
            other => panic!("unexpected frame type {other:#x} at {pos}"),
        }
    }
    frames
}

fn make_quic_client_hello_initial(version: u32, hostname: &str) -> (Vec<u8>, Vec<u8>) {
    let ch_rec = build_synthetic_client_hello(hostname);
    let ch = ch_rec[5..].to_vec();
    let mut payload = Vec::with_capacity(1150);
    payload.push(0x06);
    payload.push(0x00); // offset 0
    // ch.len() fits in 2-byte varint
    let l = ch.len() as u16;
    if l < 64 {
        payload.push(l as u8);
    } else {
        payload.extend_from_slice(&(l | 0x4000).to_be_bytes());
    }
    payload.extend_from_slice(&ch);
    // Pad Initial packet to ~1200 bytes total.
    let target_payload = 1170;
    if payload.len() < target_payload {
        payload.resize(target_payload, 0x00);
    }
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let pkt = build_synthetic_quic_initial(version, &dcid, 1, &payload);
    (pkt, ch)
}

#[test]
fn quic_extended_options_config_parsing_and_mutual_exclusion() {
    let parsed: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-bogus-frame": { "offset": 8192, "length": 16, "padding": 8 }
        }"#,
    )
    .unwrap();
    parsed.validate().unwrap();
    assert!(parsed.has_udp_transforms());
    assert!(parsed.quic_crypto_bogus_frame.enable);
    assert_eq!(parsed.quic_crypto_bogus_frame.offset, 8192);
    assert_eq!(parsed.quic_crypto_bogus_frame.length, 16);
    assert_eq!(parsed.quic_crypto_bogus_frame.padding, 8);

    // Object forms and quic-crypto-split.
    let split: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-split": { "enable": true, "position": ["sub-header", "1+s"], "leading-padding": 24 }
        }"#,
    )
    .unwrap();
    split.validate().unwrap();
    assert_eq!(split.quic_crypto_split.leading_padding, 24);

    // Mutual exclusion: quic-crypto-split and quic-crypto-bogus-frame cannot both be enabled.
    let conflict: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-split": { "enable": true, "position": "sni-mid" },
            "quic-crypto-bogus-frame": true
        }"#,
    )
    .unwrap();
    assert!(conflict.validate().is_err());
}

#[test]
fn quic_crypto_split_and_bogus_frame() {
    let (orig_pkt, orig_ch) = make_quic_client_hello_initial(0x0000_0001, "cloudflare.com");
    assert!(orig_pkt.len() >= 1200);

    // 1. quic-crypto-split with multi-cut [sub-header, 1+s]
    let opts: DirectLabOptions = serde_json::from_str(
        r#"{"quic-crypto-split":{"enable":true,"position":["sub-header","1+s"],"leading-padding":8}}"#,
    )
    .unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    assert!(transformed.len() >= orig_pkt.len());
    let pt = decrypt_quic_initial(&transformed).expect("valid AEAD");
    let frames = parse_test_initial_frames(&pt);
    assert_eq!(frames[0], ParsedFrame::Padding(8));
    let cryptos: Vec<_> = frames
        .iter()
        .filter_map(|f| match f {
            ParsedFrame::Crypto { offset, data } => Some((*offset, data.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(cryptos.len(), 3);
    assert_eq!(cryptos[0].0, 0);
    assert_eq!(cryptos[0].1.len(), 2);
    let mut reassembled = Vec::new();
    for (off, data) in &cryptos {
        assert_eq!(*off as usize, reassembled.len());
        reassembled.extend_from_slice(data);
    }
    assert_eq!(reassembled, orig_ch);

    // 2. quic-crypto-bogus-frame
    let opts: DirectLabOptions =
        serde_json::from_str(r#"{"quic-crypto-bogus-frame":true}"#).unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    let pt = decrypt_quic_initial(&transformed).expect("valid AEAD");
    let frames = parse_test_initial_frames(&pt);
    assert_eq!(
        frames[0],
        ParsedFrame::Crypto {
            offset: 4096,
            data: vec![0u8; 32]
        }
    );
    assert_eq!(frames[1], ParsedFrame::Padding(16));
    assert_eq!(
        frames[2],
        ParsedFrame::Crypto {
            offset: 0,
            data: orig_ch.clone()
        }
    );
}

fn crypto_split(position: ClientHelloSplitPosition) -> QuicTransformConfig {
    QuicTransformConfig {
        crypto_split: QuicCryptoSplitOptions {
            enable: true,
            position,
            leading_padding: 0,
        },
        ..Default::default()
    }
}

fn crypto_frames(frames: &[ParsedFrame]) -> Vec<(u64, &[u8])> {
    frames
        .iter()
        .filter_map(|frame| match frame {
            ParsedFrame::Crypto { offset, data } => Some((*offset, data.as_slice())),
            _ => None,
        })
        .collect()
}

/// A ClientHello that needs two packets, in pieces that do not follow each other.
#[test]
fn quic_client_hello_with_gaps_keeps_every_byte() {
    let mut hello = build_synthetic_client_hello("lab.example.com")[5..].to_vec();
    let sni_end = ClientHelloLayout::parse(&hello)
        .unwrap()
        .sni_range
        .unwrap()
        .end;
    let body: Vec<u8> = (0..1500).map(|i| i as u8).collect();
    hello.extend_from_slice(&body);
    let len = (hello.len() - 4) as u32;
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);

    let packet = |pn: u64, pieces: &[std::ops::Range<usize>]| {
        let mut payload = vec![0x01]; // PING
        for piece in pieces {
            payload.push(0x06);
            payload.extend_from_slice(&(piece.start as u16 | 0x4000).to_be_bytes());
            payload.extend_from_slice(&(piece.len() as u16 | 0x4000).to_be_bytes());
            payload.extend_from_slice(&hello[piece.clone()]);
        }
        payload.resize(1160.max(payload.len()), 0);
        build_synthetic_quic_initial(0x0000_0001, &[1, 2, 3, 4, 5, 6, 7, 8], pn, &payload)
    };
    let end = hello.len();
    let first_end = sni_end + 20;
    // Not in order, and with an overlap of 10 bytes.
    let pieces = [
        1300..end,
        0..first_end,
        first_end - 10..first_end + 30,
        400..700,
    ];
    let first = packet(1, &pieces);
    let second = packet(2, &[first_end + 30..400, 700..1300]);

    let bogus = QuicTransformConfig {
        bogus_frame: QuicCryptoBogusFrameOptions {
            enable: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let split = crypto_split(ClientHelloSplitPosition::Single(SplitPoint::SniMid));
    for (name, cfg, starts) in [("split", split, 2), ("bogus", bogus, 1)] {
        let mut stream = vec![None; end];
        for datagram in [&first, &second] {
            let sent = transform_quic_initial_datagram(datagram, &cfg);
            assert!(sent.len() >= datagram.len(), "{name}");
            let payload = decrypt_quic_initial(&sent).unwrap();
            assert_eq!(payload[0], 0x01, "{name}: PING is kept");
            for (offset, data) in crypto_frames(&parse_test_initial_frames(&payload[1..])) {
                if offset == 4096 {
                    continue;
                }
                stream[offset as usize..][..data.len()]
                    .copy_from_slice(&data.iter().copied().map(Some).collect::<Vec<_>>());
            }
        }
        let stream: Option<Vec<u8>> = stream.into_iter().collect();
        assert_eq!(stream.as_deref(), Some(&hello[..]), "{name}");

        let payload = decrypt_quic_initial(&transform_quic_initial_datagram(&first, &cfg)).unwrap();
        let frames = parse_test_initial_frames(&payload[1..]);
        let head = crypto_frames(&frames)
            .iter()
            .filter(|(at, _)| (*at as usize) < 400)
            .count();
        assert_eq!(head, starts, "{name}");
        // Without the start of the ClientHello there is nothing to change.
        assert_eq!(
            transform_quic_initial_datagram(&second, &cfg),
            second,
            "{name}"
        );
    }
}

#[test]
fn quic_transform_leaves_other_datagrams_alone() {
    let cfg = crypto_split(ClientHelloSplitPosition::Single(SplitPoint::SniMid));
    for version in [0x0000_0001, 0x6b33_43cf] {
        let (initial, hello) = make_quic_client_hello_initial(version, "lab.example.com");
        // Another long header packet in the same datagram.
        let mut other = vec![if version == 1 { 0xe0 } else { 0xf0 }];
        other.extend_from_slice(&version.to_be_bytes());
        other.extend_from_slice(&[0x00, 0x00, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let sent = transform_quic_initial_datagram(&[&initial[..], &other].concat(), &cfg);
        assert!(sent.ends_with(&other));
        let frames = parse_test_initial_frames(&decrypt_quic_initial(&sent).unwrap());
        assert_eq!(
            crypto_frames(&frames)
                .iter()
                .flat_map(|f| f.1)
                .copied()
                .collect::<Vec<_>>(),
            hello
        );

        let mut corrupted = initial.clone();
        *corrupted.last_mut().unwrap() ^= 0xff;
        assert_eq!(transform_quic_initial_datagram(&corrupted, &cfg), corrupted);
    }
    let dns = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    assert_eq!(transform_quic_initial_datagram(dns, &cfg), dns);
}

/// TLS and QUIC detect these changes, so no connection could succeed.
#[test]
fn removed_options_and_second_names_are_refused() {
    for option in [
        r#"{"syn-balt":true}"#,
        r#"{"syndata":true}"#,
        r#"{"quic-crypto-bongus-frame":true}"#,
        r#"{"tls-server-name":{"type":"remove"}}"#,
        r#"{"quic-reserved-bits":"11"}"#,
        r#"{"quic-ack-prefix":true}"#,
        r#"{"quic-dualsni":true}"#,
        r#"{"quic-sni-punycode-hex":true}"#,
    ] {
        assert!(
            serde_json::from_str::<DirectLabOptions>(option).is_err(),
            "{option}"
        );
    }
}

#[test]
fn config_parses_tcp_split_oob_and_http_evasion_options() {
    let def = DirectLabOptions::default();
    assert!(!def.tcp_split.enable);
    assert!(!def.tcp_oob.enable);
    assert!(!def.http_crlf_prefix.enable);
    assert!(def.http_host_evasion.is_none());
    assert!(!def.has_tcp_transforms());
    assert!(def.validate().is_ok());

    // Bool shorthands
    let bools: DirectLabOptions = serde_json::from_str(
        r#"{
            "tcp-split": true,
            "tcp-oob": true,
            "http-crlf-prefix": true
        }"#,
    )
    .unwrap();
    bools.validate().unwrap();
    assert!(bools.tcp_split.enable);
    assert_eq!(
        bools.tcp_split.position,
        ClientHelloSplitPosition::Single(SplitPoint::SniMid)
    );
    assert_eq!(bools.tcp_split.write_delay_ms, 0);
    assert!(bools.tcp_oob.enable);
    assert_eq!(bools.tcp_oob.position, SplitPoint::Offset(1));
    assert_eq!(bools.tcp_oob.byte, 0x61);
    assert!(bools.http_crlf_prefix.enable);
    assert!(bools.has_tcp_transforms());

    // Object forms with default enable=true and custom fields
    let maps: DirectLabOptions = serde_json::from_str(
        r#"{
            "tcp-split": { "position": ["host-start", "host-mid"], "write-delay-ms": 25 },
            "tcp-oob": { "position": "sni-mid", "byte": 66 },
            "http-crlf-prefix": {},
            "http-host-evasion": { "mode": "absolute-uri-decoy" }
        }"#,
    )
    .unwrap();
    maps.validate().unwrap();
    assert!(maps.tcp_split.enable);
    assert_eq!(
        maps.tcp_split.position,
        ClientHelloSplitPosition::Multiple(vec![SplitPoint::HostStart, SplitPoint::HostMid])
    );
    assert_eq!(maps.tcp_split.write_delay_ms, 25);
    assert!(maps.tcp_oob.enable);
    assert_eq!(maps.tcp_oob.position, SplitPoint::SniMid);
    assert_eq!(maps.tcp_oob.byte, 66);
    assert!(maps.http_crlf_prefix.enable);
    let http = maps.http_host_evasion.as_ref().unwrap();
    assert!(http.enable);
    assert_eq!(http.mode, Some(HttpHostEvasionMode::AbsoluteUriDecoy));
    assert_eq!(http.decoy_host, "example.com");

    // Disabled http-host-evasion without mode is valid and inactive
    let disabled_http: DirectLabOptions =
        serde_json::from_str(r#"{ "http-host-evasion": { "enable": false } }"#).unwrap();
    disabled_http.validate().unwrap();
    assert!(!disabled_http.has_tcp_transforms());

    // All 5 http-host-evasion modes parse cleanly
    for (name, expected) in [
        ("absolute-uri-decoy", HttpHostEvasionMode::AbsoluteUriDecoy),
        ("absolute-uri-empty", HttpHostEvasionMode::AbsoluteUriEmpty),
        ("http10-absolute", HttpHostEvasionMode::Http10Absolute),
        ("host-tab", HttpHostEvasionMode::HostTab),
        ("lf-only", HttpHostEvasionMode::LfOnly),
    ] {
        let json = format!(r#"{{"http-host-evasion":{{"mode":"{name}"}}}}"#);
        let parsed: DirectLabOptions = serde_json::from_str(&json).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.http_host_evasion.unwrap().mode, Some(expected));
    }

    // Unknown fields & invalid values rejected at deserialize time
    for bad in [
        r#"{"tcp-split":{"unknown":1}}"#,
        r#"{"tcp-split":{"position":0}}"#,
        r#"{"tcp-split":{"position":"bogus"}}"#,
        r#"{"tcp-oob":{"unknown":1}}"#,
        r#"{"tcp-oob":{"position":0}}"#,
        r#"{"tcp-oob":{"position":16384}}"#,
        r#"{"tcp-oob":{"byte":256}}"#,
        r#"{"http-crlf-prefix":{"unknown":true}}"#,
        r#"{"http-host-evasion":{"unknown":true}}"#,
        r#"{"http-host-evasion":{"mode":"bogus"}}"#,
    ] {
        assert!(
            serde_json::from_str::<DirectLabOptions>(bad).is_err(),
            "{bad}"
        );
    }

    // Validation failures
    let bad_delay: DirectLabOptions =
        serde_json::from_str(r#"{"tcp-split":{"write-delay-ms":501}}"#).unwrap();
    assert!(bad_delay.validate().is_err());

    let missing_mode: DirectLabOptions =
        serde_json::from_str(r#"{"http-host-evasion":{"enable":true}}"#).unwrap();
    assert!(missing_mode.validate().is_err());

    let bad_decoy: DirectLabOptions = serde_json::from_str(
        r#"{"http-host-evasion":{"mode":"absolute-uri-decoy","decoy-host":"bad\r\nhost"}}"#,
    )
    .unwrap();
    assert!(bad_decoy.validate().is_err());

    let empty_decoy: DirectLabOptions = serde_json::from_str(
        r#"{"http-host-evasion":{"mode":"absolute-uri-decoy","decoy-host":""}}"#,
    )
    .unwrap();
    assert!(empty_decoy.validate().is_err());
}

#[test]
fn http_evasion_modes_crlf_prefix_priority_and_passthrough() {
    let req = b"GET /path?a=1 HTTP/1.1\r\nHost: blocked.example.org\r\nUser-Agent: test\r\n\r\n";

    // 1. absolute-uri-decoy
    let decoy = HttpHostEvasionOptions {
        enable: true,
        mode: Some(HttpHostEvasionMode::AbsoluteUriDecoy),
        decoy_host: "decoy.example.com".to_owned(),
    };
    assert_eq!(
        apply_http_host_evasion(req, &decoy),
        b"GET http://blocked.example.org/path?a=1 HTTP/1.1\r\nHost: decoy.example.com\r\nUser-Agent: test\r\n\r\n"
    );

    // 2. absolute-uri-empty
    let empty = HttpHostEvasionOptions {
        enable: true,
        mode: Some(HttpHostEvasionMode::AbsoluteUriEmpty),
        ..Default::default()
    };
    assert_eq!(
        apply_http_host_evasion(req, &empty),
        b"GET http://blocked.example.org/path?a=1 HTTP/1.1\r\nHost:\r\nUser-Agent: test\r\n\r\n"
    );

    // 3. http10-absolute
    let http10 = HttpHostEvasionOptions {
        enable: true,
        mode: Some(HttpHostEvasionMode::Http10Absolute),
        ..Default::default()
    };
    assert_eq!(
        apply_http_host_evasion(req, &http10),
        b"GET http://blocked.example.org/path?a=1 HTTP/1.0\r\nUser-Agent: test\r\n\r\n"
    );

    // 4. host-tab
    let tab = HttpHostEvasionOptions {
        enable: true,
        mode: Some(HttpHostEvasionMode::HostTab),
        ..Default::default()
    };
    assert_eq!(
        apply_http_host_evasion(req, &tab),
        b"GET /path?a=1 HTTP/1.1\r\nHost:\tblocked.example.org\t\r\nUser-Agent: test\r\n\r\n"
    );

    // 5. lf-only (also preserves trailing body untouched)
    let mut post_with_body =
        b"POST /submit HTTP/1.1\r\nHost: blocked.example.org\r\nContent-Length: 6\r\n\r\nA\r\nB\r\n"
            .to_vec();
    let lf = HttpHostEvasionOptions {
        enable: true,
        mode: Some(HttpHostEvasionMode::LfOnly),
        ..Default::default()
    };
    assert_eq!(
        apply_http_host_evasion(&post_with_body, &lf),
        b"POST /submit HTTP/1.1\nHost: blocked.example.org\nContent-Length: 6\n\nA\r\nB\r\n"
    );

    // 6. http-crlf-prefix is idempotent
    let prefixed = apply_http_crlf_prefix(req);
    assert!(prefixed.starts_with(b"\r\nGET "));
    assert_eq!(apply_http_crlf_prefix(&prefixed), prefixed);

    // 7. Priority order: http-host-evasion runs BEFORE http-crlf-prefix
    // With lf-only + http-crlf-prefix, leading `\r\n` must stay `\r\n` while header lines use `\n`.
    let combined = transform_http_request(req, Some(&lf), true);
    assert_eq!(
        combined,
        b"\r\nGET /path?a=1 HTTP/1.1\nHost: blocked.example.org\nUser-Agent: test\n\n"
    );
    // find_http_host_range still finds the hostname after combined transforms
    let range = find_http_host_range(&combined).expect("host range");
    assert_eq!(&combined[range], b"blocked.example.org");

    // Fallback host extraction for http10-absolute (Host header removed)
    let http10_wire = transform_http_request(req, Some(&http10), true);
    let range = find_http_host_range(&http10_wire).expect("absolute-uri host range");
    assert_eq!(&http10_wire[range], b"blocked.example.org");

    // 8. Non-HTTP payloads pass through unchanged
    let non_http = b"SSH-2.0-OpenSSH_9.6\r\n";
    assert_eq!(
        transform_http_request(non_http, Some(&decoy), true),
        non_http
    );
    let tls = build_synthetic_client_hello("example.com");
    assert_eq!(transform_http_request(&tls, Some(&lf), true), tls);

    // 9. CONNECT authority-form is left untouched by absolute-uri modes
    let connect = b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n";
    assert_eq!(apply_http_host_evasion(connect, &decoy), connect);

    // Keep post_with_body used
    post_with_body.clear();
}

/// AsyncRead + AsyncWrite wrapper that records the exact slice of every `poll_write` call.
struct WriteRecorder<S> {
    inner: S,
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl<S> WriteRecorder<S> {
    fn new(inner: S) -> (Self, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                inner,
                writes: Arc::clone(&writes),
            },
            writes,
        )
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteRecorder<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteRecorder<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            self.writes.lock().unwrap().push(buf[..*n].to_vec());
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn tcp_split_segments_http_tls_other_and_poll_read_drives_delayed_drain() {
    // 1. HTTP host-mid + write_delay_ms > 0 with write_all + read without flush (no deadlock!)
    let req = b"GET / HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n";
    let cfg = TcpPipelineConfig {
        tcp_split: TcpSplitOptions {
            enable: true,
            position: ClientHelloSplitPosition::Single(SplitPoint::HostMid),
            write_delay_ms: 15,
        },
        ..Default::default()
    };
    let (client, mut server) = tokio::io::duplex(4096);
    let (recorder, writes) = WriteRecorder::new(client);
    let mut wrapped = DirectLabTcpStream::new(recorder, cfg);

    let writer = tokio::spawn(async move {
        // Split across two writes with trailing body bytes to verify no trailing bytes are swallowed
        let mut full = req.to_vec();
        full.extend_from_slice(b"BODY");
        wrapped.write_all(&full[..10]).await.unwrap();
        wrapped.write_all(&full[10..]).await.unwrap();
        // Deliberately read without calling flush()!
        let mut ack = [0u8; 2];
        wrapped.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");
    });

    let mut received = vec![0u8; req.len() + 4];
    server.read_exact(&mut received).await.unwrap();
    server.write_all(b"OK").await.unwrap();
    writer.await.unwrap();

    assert_eq!(&received[..req.len()], req);
    assert_eq!(&received[req.len()..], b"BODY");
    let recorded = writes.lock().unwrap().clone();
    // Chunk 0 ends in the middle of "blocked.example.com", Chunk 1 finishes headers, Chunk 2 is "BODY".
    assert_eq!(
        recorded.len(),
        3,
        "expected 3 write chunks, got {recorded:?}"
    );
    let host_range = find_http_host_range(req).unwrap();
    let expected_cut = host_range.start + host_range.len() / 2;
    assert_eq!(recorded[0], &req[..expected_cut]);
    assert_eq!(recorded[1], &req[expected_cut..]);
    assert_eq!(recorded[2], b"BODY");

    // 2. TLS sni-mid TCP split (single TLS record split across 2 TCP writes, record header intact)
    let record = build_synthetic_client_hello("www.cloudflare.com");
    let cuts = resolve_tcp_cut_points(
        &record,
        &ClientHelloSplitPosition::Single(SplitPoint::SniMid),
    );
    assert_eq!(cuts.len(), 1);
    let layout = ClientHelloLayout::parse(&record[5..]).unwrap();
    let sni = layout.sni_range.unwrap();
    assert_eq!(cuts[0], 5 + sni.start + sni.len() / 2);

    // 3. Other TCP: numeric offset splits, while protocol-specific host-mid passes through unchanged
    let raw_tcp = b"SSH-2.0-OpenSSH_9.6\r\n";
    assert_eq!(
        resolve_tcp_cut_points(
            raw_tcp,
            &ClientHelloSplitPosition::Single(SplitPoint::Offset(4))
        ),
        vec![4]
    );
    assert_eq!(
        resolve_tcp_cut_points(raw_tcp, &ClientHelloSplitPosition::Single(SplitPoint::Mid)),
        vec![raw_tcp.len() / 2]
    );
    assert!(
        resolve_tcp_cut_points(
            raw_tcp,
            &ClientHelloSplitPosition::Single(SplitPoint::HostMid)
        )
        .is_empty()
    );

    // 4. Oversized HTTP header (> 16 KiB) and short EOF flush unchanged
    let mut huge = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    huge.resize(MAX_HTTP_HEADER_LEN + 128, b'A');
    huge.extend_from_slice(b"\r\n\r\n");
    let (client, mut server) = tokio::io::duplex(65536);
    let mut wrapped = DirectLabTcpStream::new(
        client,
        TcpPipelineConfig {
            http_crlf_prefix: true,
            ..Default::default()
        },
    );
    wrapped.write_all(&huge).await.unwrap();
    wrapped.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, huge);

    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = DirectLabTcpStream::new(
        client,
        TcpPipelineConfig {
            http_crlf_prefix: true,
            ..Default::default()
        },
    );
    wrapped.write_all(b"GET /partial").await.unwrap();
    wrapped.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"GET /partial");
}

#[tokio::test]
async fn tcp_split_composes_orthogonally_after_tls_record_split() {
    let record = build_synthetic_client_hello("www.cloudflare.com");
    let cfg = TcpPipelineConfig {
        tls_record_split: TlsRecordClientHelloSplitOptions {
            enable: true,
            position: ClientHelloSplitPosition::Single(SplitPoint::SubHeader),
            heterogeneous_version: true,
            split_write: true,
            write_delay_ms: 0,
        },
        tcp_split: TcpSplitOptions {
            enable: true,
            position: ClientHelloSplitPosition::Multiple(vec![
                SplitPoint::Offset(2),
                SplitPoint::SniMid,
            ]),
            write_delay_ms: 0,
        },
        ..Default::default()
    };

    let (client, mut server) = tokio::io::duplex(8192);
    let (recorder, writes) = WriteRecorder::new(client);
    let mut wrapped = DirectLabTcpStream::new(recorder, cfg);

    wrapped.write_all(&record).await.unwrap();
    wrapped.shutdown().await.unwrap();

    let mut wire = Vec::new();
    server.read_to_end(&mut wire).await.unwrap();

    // Verify wire bytes are valid heterogeneous split TLS records with trailing-dot SNI.
    let recs = parse_records(&wire);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].0, [0x03, 0x03]);
    assert_eq!(recs[0].1.len(), 2);
    assert_eq!(recs[1].0, [0x03, 0x01]);
    let reassembled: Vec<u8> = recs.iter().flat_map(|r| r.1.clone()).collect();
    let layout = ClientHelloLayout::parse(&reassembled).unwrap();
    assert_eq!(
        &reassembled[layout.sni_range.unwrap()],
        b"www.cloudflare.com"
    );

    // Verify write boundaries: offset 2 (inside rec0), rec0/rec1 boundary (7), and sni-mid (inside rec1).
    let recorded = writes.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        4,
        "expected 4 TCP write chunks, got {recorded:?}"
    );
    assert_eq!(recorded[0].len(), 2); // bytes 0..2 of rec0
    assert_eq!(recorded[1].len(), 5); // bytes 2..7 of rec0 (rec0 total is 5+2=7)
    assert_eq!(recorded.concat(), wire);
}

#[tokio::test]
async fn tcp_oob_skips_gracefully_on_duplex_and_invokes_custom_sender_once() {
    let cfg = TcpPipelineConfig {
        tcp_oob: TcpOobOptions {
            enable: true,
            position: SplitPoint::Offset(2),
            byte: 0x61,
        },
        ..Default::default()
    };

    // 1. Default duplex (no oob_sender): skips gracefully without corrupting stream.
    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = DirectLabTcpStream::new(client, cfg.clone());
    wrapped.write_all(b"HELLO WORLD").await.unwrap();
    wrapped.write_all(b"!").await.unwrap();
    wrapped.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"HELLO WORLD!");

    // 2. Custom OOB sender hook verifies exact position and single-fire guarantee.
    use std::sync::atomic::{AtomicUsize, Ordering};
    static OOB_COUNT: AtomicUsize = AtomicUsize::new(0);
    static OOB_BYTE: AtomicUsize = AtomicUsize::new(0);
    fn mock_oob<S>(
        _s: &mut S,
        _cx: &mut std::task::Context<'_>,
        byte: u8,
    ) -> std::task::Poll<std::io::Result<bool>> {
        OOB_COUNT.fetch_add(1, Ordering::SeqCst);
        OOB_BYTE.store(byte as usize, Ordering::SeqCst);
        std::task::Poll::Ready(Ok(true))
    }

    OOB_COUNT.store(0, Ordering::SeqCst);
    let (client, mut server) = tokio::io::duplex(4096);
    let (recorder, writes) = WriteRecorder::new(client);
    let mut wrapped = DirectLabTcpStream::new(recorder, cfg).with_oob_sender(mock_oob);
    wrapped.write_all(b"HELLO WORLD").await.unwrap();
    wrapped.write_all(b" SECOND").await.unwrap();
    wrapped.shutdown().await.unwrap();

    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"HELLO WORLD SECOND");
    assert_eq!(OOB_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(OOB_BYTE.load(Ordering::SeqCst), 0x61);
    let recorded = writes.lock().unwrap().clone();
    assert_eq!(recorded[0], b"HE");
    assert_eq!(recorded[1], b"LLO WORLD");
    assert_eq!(recorded[2], b" SECOND");
}

#[cfg(unix)]
#[tokio::test]
async fn tcp_oob_sends_urgent_byte_on_unix_loopback_without_corrupting_stream() {
    use std::os::fd::AsRawFd;

    let payload = b"GET /oob-test HTTP/1.1\r\nHost: example.org\r\n\r\n";

    // 1. Standard peer (SO_OOBINLINE off, no MSG_OOB handling) receives exact payload intact.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_normal = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut normal = Vec::new();
        sock.read_to_end(&mut normal).await.unwrap();
        normal
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let cfg = TcpPipelineConfig {
        tcp_oob: TcpOobOptions {
            enable: true,
            position: SplitPoint::Offset(1),
            byte: 0x61,
        },
        ..Default::default()
    };
    let mut wrapped = DirectLabTcpStream::for_tcp(tcp, cfg.clone());
    wrapped.write_all(payload).await.unwrap();
    wrapped.shutdown().await.unwrap();
    let normal = server_normal.await.unwrap();
    assert_eq!(
        normal, payload,
        "OOB byte must not corrupt normal TCP byte stream"
    );

    // 2. OOB-aware peer stops at the urgent mark after byte 1 and receives the urgent byte 0x61.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server_oob = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        let mut first = [0u8; 64];
        let n = sock.read(&mut first).await.unwrap();
        let mut oob = None;
        for _ in 0..50 {
            let mut b = 0u8;
            let rc = unsafe {
                libc::recv(
                    sock.as_raw_fd(),
                    (&mut b as *mut u8).cast::<libc::c_void>(),
                    1,
                    libc::MSG_OOB | libc::MSG_DONTWAIT,
                )
            };
            if rc == 1 {
                oob = Some(b);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let mut full = first[..n].to_vec();
        sock.read_to_end(&mut full).await.unwrap();
        (full, oob)
    });

    let tcp2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
    let _ = tcp2.set_nodelay(true);
    let mut wrapped2 = DirectLabTcpStream::for_tcp(tcp2, cfg);
    wrapped2.write_all(payload).await.unwrap();
    wrapped2.shutdown().await.unwrap();

    let (full, oob) = server_oob.await.unwrap();
    assert_eq!(full, payload);
    assert_eq!(
        oob,
        Some(0x61),
        "expected peer to receive MSG_OOB byte 0x61"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn tcp_oob_sends_urgent_byte_on_windows_loopback_without_corrupting_stream() {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        MSG_OOB, SO_OOBINLINE, SOCKET, SOL_SOCKET, recv, setsockopt,
    };

    let payload = b"GET /oob-test HTTP/1.1\r\nHost: example.org\r\n\r\n";
    let cfg = TcpPipelineConfig {
        tcp_oob: TcpOobOptions {
            enable: true,
            position: SplitPoint::Offset(1),
            byte: 0x61,
        },
        ..Default::default()
    };

    // 1. Standard peer (SO_OOBINLINE off) receives exact payload intact without urgent byte inline.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_normal = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut normal = Vec::new();
        sock.read_to_end(&mut normal).await.unwrap();
        normal
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let mut wrapped = DirectLabTcpStream::for_tcp(tcp, cfg.clone());
    wrapped.write_all(payload).await.unwrap();
    wrapped.shutdown().await.unwrap();
    let normal = server_normal.await.unwrap();
    assert_eq!(
        normal, payload,
        "OOB byte must not corrupt normal TCP byte stream"
    );

    // 2. OOB-aware peer reads out-of-band urgent byte 0x61 via recv(..., MSG_OOB).
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server_oob = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        let mut first = [0u8; 64];
        let n = sock.read(&mut first).await.unwrap();
        let mut oob = None;
        for _ in 0..50 {
            let mut b = 0u8;
            let rc = unsafe { recv(sock.as_raw_socket() as SOCKET, &mut b, 1, MSG_OOB) };
            if rc == 1 {
                oob = Some(b);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let mut full = first[..n].to_vec();
        sock.read_to_end(&mut full).await.unwrap();
        (full, oob)
    });

    let tcp2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
    let _ = tcp2.set_nodelay(true);
    let mut wrapped2 = DirectLabTcpStream::for_tcp(tcp2, cfg.clone());
    wrapped2.write_all(payload).await.unwrap();
    wrapped2.shutdown().await.unwrap();

    let (full, oob) = server_oob.await.unwrap();
    assert_eq!(full, payload);
    assert_eq!(
        oob,
        Some(0x61),
        "expected peer to receive MSG_OOB byte 0x61"
    );

    // 3. SO_OOBINLINE peer sees urgent byte 0x61 spliced at offset 1.
    let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let server_inline = tokio::spawn(async move {
        let (mut sock, _) = listener3.accept().await.unwrap();
        let on: i32 = 1;
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_OOBINLINE,
                std::ptr::from_ref(&on).cast(),
                size_of::<i32>() as i32,
            )
        };
        assert_eq!(rc, 0);
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        buf
    });

    let tcp3 = tokio::net::TcpStream::connect(addr3).await.unwrap();
    let _ = tcp3.set_nodelay(true);
    let mut wrapped3 = DirectLabTcpStream::for_tcp(tcp3, cfg);
    wrapped3.write_all(payload).await.unwrap();
    wrapped3.shutdown().await.unwrap();

    let mut expected_inline = Vec::with_capacity(payload.len() + 1);
    expected_inline.push(payload[0]);
    expected_inline.push(0x61);
    expected_inline.extend_from_slice(&payload[1..]);
    assert_eq!(server_inline.await.unwrap(), expected_inline);
}

#[test]
fn syn_bait_config_parsing_and_mutex_with_tfo() {
    use crate::{MAX_SYN_BAIT_LEN, SynBaitPayload};

    let def = DirectLabOptions::default();
    assert!(!def.syn_bait.enable);
    assert_eq!(def.syn_bait.payload, SynBaitPayload::Tls);
    assert_eq!(def.syn_bait.length, 32);
    assert!(!def.syn_bait.fail_open);
    assert!(def.validate().is_ok());

    let bool_on: DirectLabOptions = serde_json::from_str(r#"{"syn-bait":true}"#).unwrap();
    bool_on.validate().unwrap();
    assert!(bool_on.syn_bait.enable);
    assert_eq!(bool_on.syn_bait.length, 32);

    let bool_off: DirectLabOptions = serde_json::from_str(r#"{"syn-bait":false}"#).unwrap();
    bool_off.validate().unwrap();
    assert!(!bool_off.syn_bait.enable);

    let object: DirectLabOptions = serde_json::from_str(
        r#"{"syn-bait":{"ebpf-iface":"eth0","payload":"hex:16030100","length":16,"fail-open":true}}"#,
    )
    .unwrap();
    object.validate().unwrap();
    assert!(object.syn_bait.enable);
    assert_eq!(object.syn_bait.ebpf_iface.as_deref(), Some("eth0"));
    assert_eq!(
        object.syn_bait.payload,
        SynBaitPayload::Hex(vec![0x16, 0x03, 0x01, 0x00])
    );
    assert_eq!(object.syn_bait.length, 16);
    assert!(object.syn_bait.fail_open);

    let random_cfg: DirectLabOptions =
        serde_json::from_str(r#"{"syn-bait":{"payload":"random","length":64}}"#).unwrap();
    random_cfg.validate().unwrap();
    assert_eq!(random_cfg.syn_bait.payload, SynBaitPayload::Random);
    assert_eq!(random_cfg.syn_bait.length, MAX_SYN_BAIT_LEN);

    // Mutually exclusive with enable-tfo.
    let mutex: DirectLabOptions =
        serde_json::from_str(r#"{"enable-tfo":true,"syn-bait":true}"#).unwrap();
    let err = mutex.validate().unwrap_err().to_string();
    assert!(err.contains("mutually exclusive"), "unexpected err: {err}");

    // Validation rejections.
    let too_long_iface = format!(r#"{{"syn-bait":{{"ebpf-iface":"{}"}}}}"#, "a".repeat(256));
    for bad_val in [
        r#"{"syn-bait":{"length":0}}"#,
        r#"{"syn-bait":{"length":65}}"#,
        r#"{"syn-bait":{"ebpf-iface":""}}"#,
        r#"{"syn-bait":{"ebpf-iface":"bad/iface"}}"#,
        too_long_iface.as_str(),
    ] {
        let parsed: DirectLabOptions = serde_json::from_str(bad_val).unwrap();
        assert!(parsed.validate().is_err(), "{bad_val}");
    }
    #[cfg(unix)]
    {
        let parsed: DirectLabOptions =
            serde_json::from_str(r#"{"syn-bait":{"ebpf-iface":"0123456789abcdef"}}"#).unwrap();
        assert!(parsed.validate().is_err());
    }

    // Deserialization rejections.
    let too_long_hex = format!(r#"{{"syn-bait":{{"payload":"hex:{}"}}}}"#, "aa".repeat(65));
    for bad_json in [
        r#"{"syn-bait":{"payload":"hex:"}}"#,
        r#"{"syn-bait":{"payload":"hex:123"}}"#,
        r#"{"syn-bait":{"payload":"hex:zz"}}"#,
        r#"{"syn-bait":{"payload":"bogus"}}"#,
        r#"{"syn-bait":{"unknown":1}}"#,
        too_long_hex.as_str(),
    ] {
        assert!(
            serde_json::from_str::<DirectLabOptions>(bad_json).is_err(),
            "{bad_json}"
        );
    }
}

#[test]
fn syn_bait_elf_parse_and_relocation() {
    use crate::syn_bait::{BUILTIN_SYN_BAIT_ELF, extract_and_relocate_syn_bait_prog};

    let (insns, relocs) = extract_and_relocate_syn_bait_prog(BUILTIN_SYN_BAIT_ELF, 42).unwrap();
    assert_eq!(relocs, 1);
    assert!(!insns.is_empty() && insns.len() % 8 == 0);

    // Find the relocated LD_IMM64 referencing BPF_PSEUDO_MAP_FD (src_reg=1) and imm=42.
    let mut found = false;
    let mut i = 0;
    while i + 16 <= insns.len() {
        if insns[i] == 0x18 && (insns[i + 1] >> 4) == 1 {
            let imm = i32::from_le_bytes(insns[i + 4..i + 8].try_into().unwrap());
            let imm2 = i32::from_le_bytes(insns[i + 12..i + 16].try_into().unwrap());
            assert_eq!(imm, 42);
            assert_eq!(imm2, 0);
            found = true;
            i += 16;
            continue;
        }
        i += 8;
    }
    assert!(
        found,
        "expected relocated LD_IMM64 with BPF_PSEUDO_MAP_FD=1 and imm=42"
    );

    assert!(extract_and_relocate_syn_bait_prog(b"not-an-elf", 42).is_err());
}

#[test]
fn syn_bait_value_generation_and_zero_padding() {
    use crate::{
        SynBaitOptions, SynBaitPayload,
        syn_bait::{SynBaitKey, SynBaitVal, build_syn_bait_value},
    };

    assert_eq!(std::mem::size_of::<SynBaitKey>(), 8);
    assert_eq!(std::mem::size_of::<SynBaitVal>(), 68);

    let key = SynBaitKey::new(43210, 443, false);
    assert_eq!(key.src_port, 43210u16.to_be_bytes());
    assert_eq!(key.dst_port, 443u16.to_be_bytes());
    assert_eq!(key.is_ipv6, 0);

    let tls_val = build_syn_bait_value(&SynBaitOptions {
        enable: true,
        length: 32,
        ..Default::default()
    });
    assert_eq!(tls_val.len, 32);
    assert_eq!(&tls_val.data[..3], &[0x16, 0x03, 0x01]);
    assert!(tls_val.data[32..].iter().all(|&b| b == 0));

    let rnd_val = build_syn_bait_value(&SynBaitOptions {
        enable: true,
        payload: SynBaitPayload::Random,
        length: 17,
        ..Default::default()
    });
    assert_eq!(rnd_val.len, 17);
    assert!(rnd_val.data[17..].iter().all(|&b| b == 0));

    let hex_val = build_syn_bait_value(&SynBaitOptions {
        enable: true,
        payload: SynBaitPayload::Hex(vec![0xde, 0xad, 0xbe, 0xef]),
        length: 32,
        ..Default::default()
    });
    assert_eq!(hex_val.len, 4);
    assert_eq!(&hex_val.data[..4], &[0xde, 0xad, 0xbe, 0xef]);
    assert!(hex_val.data[4..].iter().all(|&b| b == 0));
}

#[test]
fn syn_bait_netlink_messages_format() {
    use crate::syn_bait::{
        ETH_P_ALL, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
        RTM_DELTFILTER, RTM_NEWQDISC, RTM_NEWTFILTER, SYN_BAIT_FILTER_HANDLE, TC_EGRESS_PARENT,
        TC_H_CLSACT, TC_H_CLSACT_HANDLE, build_cls_bpf_filter_msg, build_clsact_qdisc_msg,
        build_del_tfilter_msg, syn_bait_filter_prio,
    };

    let prio = syn_bait_filter_prio(12345);
    assert!((49_152..59_152).contains(&prio));

    let qdisc = build_clsact_qdisc_msg(7);
    assert_eq!(
        u32::from_ne_bytes(qdisc[0..4].try_into().unwrap()) as usize,
        qdisc.len()
    );
    assert_eq!(
        u16::from_ne_bytes(qdisc[4..6].try_into().unwrap()),
        RTM_NEWQDISC
    );
    assert_eq!(
        u16::from_ne_bytes(qdisc[6..8].try_into().unwrap()),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    );
    assert_eq!(i32::from_ne_bytes(qdisc[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(qdisc[24..28].try_into().unwrap()),
        TC_H_CLSACT_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(qdisc[28..32].try_into().unwrap()),
        TC_H_CLSACT
    );
    assert!(qdisc.windows(7).any(|w| w == b"clsact\0"));

    let filt = build_cls_bpf_filter_msg(7, prio, SYN_BAIT_FILTER_HANDLE, 99);
    assert_eq!(
        u32::from_ne_bytes(filt[0..4].try_into().unwrap()) as usize,
        filt.len()
    );
    assert_eq!(
        u16::from_ne_bytes(filt[4..6].try_into().unwrap()),
        RTM_NEWTFILTER
    );
    assert_eq!(
        u16::from_ne_bytes(filt[6..8].try_into().unwrap()),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    assert_eq!(i32::from_ne_bytes(filt[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(filt[24..28].try_into().unwrap()),
        SYN_BAIT_FILTER_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(filt[28..32].try_into().unwrap()),
        TC_EGRESS_PARENT
    );
    let expected_info = ((prio as u32) << 16) | (u16::to_be(ETH_P_ALL) as u32);
    assert_eq!(
        u32::from_ne_bytes(filt[32..36].try_into().unwrap()),
        expected_info
    );
    assert!(filt.windows(4).any(|w| w == b"bpf\0"));
    assert!(filt.windows(15).any(|w| w == b"direct_lab_syn\0"));

    let del = build_del_tfilter_msg(7, prio, SYN_BAIT_FILTER_HANDLE);
    assert_eq!(
        u32::from_ne_bytes(del[0..4].try_into().unwrap()) as usize,
        del.len()
    );
    assert_eq!(
        u16::from_ne_bytes(del[4..6].try_into().unwrap()),
        RTM_DELTFILTER
    );
    assert_eq!(i32::from_ne_bytes(del[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(del[24..28].try_into().unwrap()),
        SYN_BAIT_FILTER_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(del[28..32].try_into().unwrap()),
        TC_EGRESS_PARENT
    );
    assert_eq!(
        u32::from_ne_bytes(del[32..36].try_into().unwrap()),
        expected_info
    );
}

#[tokio::test]
async fn syn_bait_fail_open_connects_over_loopback() {
    use crate::{DirectLab, SynBaitOptions};
    use calibox_transport::{Flow, Handler, Origin, Target, Upstream};
    use std::path::PathBuf;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        sock.read_exact(&mut buf).await.unwrap();
        sock.write_all(&buf).await.unwrap();
    });

    // Missing custom ebpf-object deterministically triggers the fail-open path even as root.
    let fail_open_opts = DirectLabOptions {
        syn_bait: SynBaitOptions {
            enable: true,
            ebpf_object: Some(PathBuf::from("/nonexistent/direct_lab_syn_bait.o")),
            fail_open: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let dialer = DirectLab::new("lab", fail_open_opts, Upstream::default());
    let flow = Flow::new(
        Target::new("127.0.0.1", addr.port()),
        Origin::new("test", "127.0.0.1:0".parse().unwrap()),
    );
    let mut stream = dialer.connect(flow.clone()).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    server.await.unwrap();

    // Without fail-open, the same missing ebpf-object must fail loudly.
    let strict_opts = DirectLabOptions {
        syn_bait: SynBaitOptions {
            enable: true,
            ebpf_object: Some(PathBuf::from("/nonexistent/direct_lab_syn_bait.o")),
            fail_open: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let strict_dialer = DirectLab::new("lab", strict_opts, Upstream::default());
    assert!(strict_dialer.connect(flow).await.is_err());
}

fn fold_ones_complement(bytes: &[u8], initial: u32) -> u16 {
    let mut acc = initial;
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let &[odd] = chunks.remainder() {
        acc += u32::from(u16::from_be_bytes([odd, 0]));
    }
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn sample_tcp_syn_header(src_port: u16, dst_port: u16, seq: u32, flags: u8) -> Vec<u8> {
    // 20-byte TCP header + 12-byte realistic Windows/Linux SYN options (MSS 1460, NOP, WScale 8, NOP, NOP, SACK Permitted).
    let opts: [u8; 12] = [
        0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02,
    ];
    let mut tcp = vec![0u8; 32];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = (8u8) << 4; // doff = 8 (32 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp[16..18].copy_from_slice(&[0xab, 0xcd]); // arbitrary partial/offload checksum
    tcp[20..32].copy_from_slice(&opts);
    tcp
}

fn sample_ipv4_syn(ip_opts: &[u8], ttl: u8, flags: u8) -> Vec<u8> {
    assert!(ip_opts.len().is_multiple_of(4));
    let ihl = 20 + ip_opts.len();
    let tcp = sample_tcp_syn_header(54321, 443, 0x89ab_cdef, flags);
    let total = ihl + tcp.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x40 | ((ihl / 4) as u8);
    pkt[1] = 0x02; // ECN ECT(0)
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = ttl;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
    pkt[16..20].copy_from_slice(&[198, 51, 100, 7]);
    pkt[20..ihl].copy_from_slice(ip_opts);
    pkt[ihl..].copy_from_slice(&tcp);
    pkt
}

fn sample_ipv6_syn(hop_limit: u8, flags: u8) -> Vec<u8> {
    let tcp = sample_tcp_syn_header(54321, 443, 0x1357_9bdf, flags);
    let mut pkt = vec![0u8; 40 + tcp.len()];
    pkt[0..4].copy_from_slice(&0x600a_bcdeu32.to_be_bytes());
    pkt[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    pkt[6] = 6; // Next Header = TCP
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&[
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ]);
    pkt[24..40].copy_from_slice(&[
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ]);
    pkt[40..].copy_from_slice(&tcp);
    pkt
}

#[test]
fn syn_bait_packet_append_ipv4_and_ipv6_checksums_and_fields() {
    use crate::{
        SynBaitOptions, SynBaitPayload,
        syn_bait::{append_syn_bait, build_syn_bait_value},
    };

    let payloads = [
        build_syn_bait_value(&SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Tls,
            length: 32,
            ..Default::default()
        }),
        build_syn_bait_value(&SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Tls,
            length: 64,
            ..Default::default()
        }),
        build_syn_bait_value(&SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Random,
            length: 1,
            ..Default::default()
        }),
        build_syn_bait_value(&SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Random,
            length: 17,
            ..Default::default()
        }),
        build_syn_bait_value(&SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Hex(vec![0xde, 0xad, 0xbe, 0xef, 0xca]),
            ..Default::default()
        }),
    ];

    // IPv4 (20B standard header and 24B header with NOP options), SYN and SYN|ECE|CWR, TTL 128 & 64.
    for (ip_opts, ttl, flags) in [
        (&[][..], 128u8, 0x02u8),
        (&[0x01, 0x01, 0x01, 0x00][..], 64u8, 0xc2u8),
    ] {
        let orig = sample_ipv4_syn(ip_opts, ttl, flags);
        let ihl = 20 + ip_opts.len();
        for val in &payloads {
            let bait = &val.data[..usize::from(val.len)];
            let out = append_syn_bait(&orig, bait).expect("valid IPv4 pure SYN");
            assert_eq!(out.len(), orig.len() + bait.len());
            assert_eq!(
                u16::from_be_bytes([out[2], out[3]]) as usize,
                orig.len() + bait.len()
            );
            // Every IPv4 field other than tot_len (2..4) and check (10..12) is preserved untouched.
            assert_eq!(&out[0..2], &orig[0..2]);
            assert_eq!(&out[4..10], &orig[4..10]);
            assert_eq!(out[8], ttl);
            assert_eq!(&out[12..ihl], &orig[12..ihl]);
            assert_eq!(fold_ones_complement(&out[..ihl], 0), 0xffff);

            // Every TCP header field and option other than check (16..18) is preserved untouched.
            assert_eq!(&out[ihl..ihl + 16], &orig[ihl..ihl + 16]);
            assert_eq!(&out[ihl + 18..orig.len()], &orig[ihl + 18..orig.len()]);
            assert_eq!(&out[orig.len()..], bait);

            let tcp_len = (out.len() - ihl) as u16;
            let mut pseudo = Vec::with_capacity(12);
            pseudo.extend_from_slice(&out[12..20]);
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&tcp_len.to_be_bytes());
            let pseudo_sum = u32::from(fold_ones_complement(&pseudo, 0));
            assert_eq!(fold_ones_complement(&out[ihl..], pseudo_sum), 0xffff);
        }
    }

    // IPv6 pure SYN with SYN and SYN|ECE|CWR, Hop Limit 128 & 64.
    for (hop_limit, flags) in [(128u8, 0x02u8), (64u8, 0xc2u8)] {
        let orig = sample_ipv6_syn(hop_limit, flags);
        for val in &payloads {
            let bait = &val.data[..usize::from(val.len)];
            let out = append_syn_bait(&orig, bait).expect("valid IPv6 pure SYN");
            assert_eq!(out.len(), orig.len() + bait.len());
            let expected_plen = (orig.len() - 40 + bait.len()) as u16;
            assert_eq!(u16::from_be_bytes([out[4], out[5]]), expected_plen);
            // Flow label, NextHeader, HopLimit, and IPv6 addresses preserved untouched.
            assert_eq!(&out[0..4], &orig[0..4]);
            assert_eq!(&out[6..40], &orig[6..40]);
            assert_eq!(out[7], hop_limit);

            assert_eq!(&out[40..56], &orig[40..56]);
            assert_eq!(&out[58..orig.len()], &orig[58..orig.len()]);
            assert_eq!(&out[orig.len()..], bait);

            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&out[8..40]);
            pseudo.extend_from_slice(&u32::from(expected_plen).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
            let pseudo_sum = u32::from(fold_ones_complement(&pseudo, 0));
            assert_eq!(fold_ones_complement(&out[40..], pseudo_sum), 0xffff);
        }
    }
}

#[test]
fn syn_bait_packet_append_rejects_non_pure_syn_and_malformed() {
    use crate::syn_bait::append_syn_bait;

    let bait = b"SynBait";
    let base_v4 = sample_ipv4_syn(&[], 128, 0x02);
    assert!(append_syn_bait(&base_v4, &[]).is_none());
    assert!(append_syn_bait(&base_v4, &[0u8; 65]).is_none());

    // SYN-ACK, ACK, RST, SYN-RST, SYN-FIN, FIN-ACK must never be modified.
    for bad_flags in [0x12u8, 0x10, 0x04, 0x06, 0x03, 0x11, 0x00] {
        assert!(append_syn_bait(&sample_ipv4_syn(&[], 128, bad_flags), bait).is_none());
        assert!(append_syn_bait(&sample_ipv6_syn(128, bad_flags), bait).is_none());
    }

    // SYN that already carries payload (e.g. TFO) is left untouched.
    let mut with_payload = base_v4.clone();
    with_payload.extend_from_slice(b"tfo");
    let new_len = with_payload.len() as u16;
    with_payload[2..4].copy_from_slice(&new_len.to_be_bytes());
    assert!(append_syn_bait(&with_payload, bait).is_none());

    // Fragmented IPv4 (MF=1 or non-zero fragment offset) is rejected.
    for frag in [0x2000u16, 0x0001u16] {
        let mut fragmented = base_v4.clone();
        fragmented[6..8].copy_from_slice(&frag.to_be_bytes());
        assert!(append_syn_bait(&fragmented, bait).is_none());
    }

    // Non-TCP protocol is rejected.
    let mut udp_v4 = base_v4.clone();
    udp_v4[9] = 17;
    assert!(append_syn_bait(&udp_v4, bait).is_none());
    let mut udp_v6 = sample_ipv6_syn(128, 0x02);
    udp_v6[6] = 17;
    assert!(append_syn_bait(&udp_v6, bait).is_none());

    // Truncated / mismatched lengths / invalid IHL or TCP doff are rejected.
    assert!(append_syn_bait(&base_v4[..base_v4.len() - 1], bait).is_none());
    let mut bad_ihl = base_v4.clone();
    bad_ihl[0] = 0x44;
    assert!(append_syn_bait(&bad_ihl, bait).is_none());
    let mut bad_doff = base_v4;
    bad_doff[20 + 12] = 4 << 4;
    assert!(append_syn_bait(&bad_doff, bait).is_none());
}

#[test]
fn syn_bait_windivert_filter_and_error_format() {
    use crate::syn_bait::{build_windivert_syn_filter, format_windows_syn_bait_error};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    assert_eq!(
        build_windivert_syn_filter(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            51234,
            "198.51.100.7:443".parse::<SocketAddr>().unwrap()
        ),
        "outbound and ip and tcp and ip.DstAddr == 198.51.100.7 and tcp.SrcPort == 51234 and tcp.DstPort == 443 and tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0"
    );
    assert_eq!(
        build_windivert_syn_filter(
            "192.0.2.10".parse().unwrap(),
            51234,
            "[::ffff:198.51.100.7]:8443".parse::<SocketAddr>().unwrap()
        ),
        "outbound and ip and tcp and ip.SrcAddr == 192.0.2.10 and ip.DstAddr == 198.51.100.7 and tcp.SrcPort == 51234 and tcp.DstPort == 8443 and tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0"
    );
    assert_eq!(
        build_windivert_syn_filter(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            60001,
            "[2001:db8::1]:443".parse::<SocketAddr>().unwrap()
        ),
        "outbound and ipv6 and tcp and ipv6.DstAddr == 2001:db8::1 and tcp.SrcPort == 60001 and tcp.DstPort == 443 and tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0"
    );
    assert_eq!(
        build_windivert_syn_filter(
            "2001:db8::10".parse().unwrap(),
            60001,
            "[2001:db8::1]:443".parse::<SocketAddr>().unwrap()
        ),
        "outbound and ipv6 and tcp and ipv6.SrcAddr == 2001:db8::10 and ipv6.DstAddr == 2001:db8::1 and tcp.SrcPort == 60001 and tcp.DstPort == 443 and tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0"
    );

    let msg = format_windows_syn_bait_error(&"WinDivert.dll is missing");
    assert!(msg.contains("administrator rights"), "{msg}");
    assert!(msg.contains("WinDivert.dll"), "{msg}");
    assert!(msg.contains("WinDivert64.sys"), "{msg}");
}

#[test]
fn prefer_quic_options() {
    let parse = |json: &str| serde_json::from_str::<DirectLabOptions>(json);
    let options = |json| {
        let options = parse(json).unwrap();
        options
            .validate()
            .map(|()| (options.prefer_quic.enable, options.prefer_quic.tcp_delay_ms))
    };
    assert_eq!(options("{}").unwrap(), (false, 200));
    assert_eq!(options(r#"{"prefer-quic": true}"#).unwrap(), (true, 200));
    assert_eq!(options(r#"{"prefer-quic": {}}"#).unwrap(), (true, 200));
    assert_eq!(
        options(r#"{"prefer-quic": {"tcp-delay-ms": 0}}"#).unwrap(),
        (true, 0)
    );
    assert_eq!(
        options(r#"{"prefer-quic": {"enable": false}}"#).unwrap(),
        (false, 200)
    );
    assert!(options(r#"{"prefer-quic": {"tcp-delay-ms": 2001}}"#).is_err());
    assert!(parse(r#"{"prefer-quic": {"delay": 1}}"#).is_err());
}
