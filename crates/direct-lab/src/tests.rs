use crate::{
    ClientHelloLayout, ClientHelloSplitPosition, DirectLabOptions, DirectLabTcpStream,
    HttpHostEvasionMode, HttpHostEvasionOptions, MAX_HTTP_HEADER_LEN, QuicReservedBits,
    QuicTransformAssociation, SplitPoint, TcpOobOptions, TcpPipelineConfig, TcpSplitOptions,
    TlsRecordClientHelloSplitOptions, TlsRecordSplitStream, TlsServerNameType,
    apply_http_crlf_prefix, apply_http_host_evasion, encode_punycode_hex_sni,
    find_http_host_range, inspect_quic_initial_header, resolve_tcp_cut_points,
    rewrite_client_hello_sni, rewrite_quic_initial_reserved_bits, split_client_hello_record,
    transform_client_hello_record, transform_http_request, transform_quic_initial_datagram,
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
        (r#""sni-mid""#, ClientHelloSplitPosition::Single(SplitPoint::SniMid)),
        (r#""sni-start""#, ClientHelloSplitPosition::Single(SplitPoint::SniStart)),
        (r#""sni""#, ClientHelloSplitPosition::Single(SplitPoint::SniStart)),
        (r#""sub-header""#, ClientHelloSplitPosition::Single(SplitPoint::SubHeader)),
        (r#""header""#, ClientHelloSplitPosition::Single(SplitPoint::SubHeader)),
        (r#""extensions""#, ClientHelloSplitPosition::Single(SplitPoint::Extensions)),
        (r#""before-extensions""#, ClientHelloSplitPosition::Single(SplitPoint::Extensions)),
        (r#""extensions-len""#, ClientHelloSplitPosition::Single(SplitPoint::ExtensionsLen)),
        (r#""midsld""#, ClientHelloSplitPosition::Single(SplitPoint::MidSld)),
        (r#""mid""#, ClientHelloSplitPosition::Single(SplitPoint::Mid)),
        (r#""half""#, ClientHelloSplitPosition::Single(SplitPoint::Mid)),
        (r#""random""#, ClientHelloSplitPosition::Single(SplitPoint::Random)),
        (r#""1+s""#, ClientHelloSplitPosition::Single(SplitPoint::SniOffset(1))),
        (r#""-2+s""#, ClientHelloSplitPosition::Single(SplitPoint::SniOffset(-2))),
        (r#""sni+2""#, ClientHelloSplitPosition::Single(SplitPoint::SniOffset(2))),
        (r#""sni-1""#, ClientHelloSplitPosition::Single(SplitPoint::SniOffset(-1))),
        (r#""extensions+1""#, ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(1))),
        (r#""extensions-2""#, ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(-2))),
        (r#""2+e""#, ClientHelloSplitPosition::Single(SplitPoint::ExtensionsOffset(2))),
        (r#"2"#, ClientHelloSplitPosition::Single(SplitPoint::Offset(2))),
        (r#"32"#, ClientHelloSplitPosition::Single(SplitPoint::Offset(32))),
        (
            r#"[2, "sni-mid"]"#,
            ClientHelloSplitPosition::Multiple(vec![SplitPoint::Offset(2), SplitPoint::SniMid]),
        ),
    ];

    for (raw, expected) in cases {
        let json = format!(
            r#"{{"tls-record-clienthello-split":{{"enable":true,"position":{raw}}}}}"#
        );
        let parsed: DirectLabOptions = serde_json::from_str(&json).unwrap_or_else(|e| {
            panic!("failed to parse {json}: {e}");
        });
        parsed.validate().unwrap();
        assert_eq!(parsed.tls_record_clienthello_split.position, expected, "{raw}");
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
        assert!(serde_json::from_str::<DirectLabOptions>(bad).is_err(), "{bad}");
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
    let segs = run(ClientHelloSplitPosition::Single(SplitPoint::SubHeader), false, true);
    assert_eq!(segs.len(), 2);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs[0].1.len(), 2);
    assert_eq!(recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(), orig_payload);

    // 2. sni-mid: splits right in the middle of hostname
    let segs = run(ClientHelloSplitPosition::Single(SplitPoint::SniMid), false, true);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1.len(), sni_range.start + sni_range.len() / 2);
    assert_eq!(recs[0].1.len() + recs[1].1.len(), orig_payload.len());

    // 3. 1+s: splits 1 byte after SNI start
    let segs = run(ClientHelloSplitPosition::Single(SplitPoint::SniOffset(1)), false, true);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1.len(), sni_range.start + 1);
    assert_eq!(recs[0].1.last().copied(), Some(b'w'));

    // 4. midsld: splits inside "cloudflare"
    let segs = run(ClientHelloSplitPosition::Single(SplitPoint::MidSld), false, true);
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    let sld_start = sni_range.start + b"www.".len();
    assert_eq!(recs[0].1.len(), sld_start + b"cloudflare".len() / 2);

    // 5. extensions: splits before extensions_length
    let segs = run(ClientHelloSplitPosition::Single(SplitPoint::Extensions), false, true);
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
    assert_eq!(recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(), orig_payload);

    // 7. split_write = false merges all records into a single write buffer
    let merged = run(ClientHelloSplitPosition::Single(SplitPoint::SubHeader), true, false);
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
    assert_eq!(recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(), &no_sni[5..]);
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
    assert_eq!(recs.iter().flat_map(|r| r.1.clone()).collect::<Vec<_>>(), &record[5..]);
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
    assert!(hs_records.len() >= 3, "expected >= 3 ClientHello records, got {hs_records:?}");
    assert_eq!(hs_records[0], ([0x03, 0x03], 2));
    assert_eq!(hs_records[1].0, [0x03, 0x01]);
    assert_eq!(hs_records[2].0, [0x03, 0x01]);
}

#[test]
fn tls_server_name_config_parsing_and_validation() {
    let append: DirectLabOptions =
        serde_json::from_str(r#"{"tls-server-name":{"type":"append-point"}}"#).unwrap();
    append.validate().unwrap();
    assert_eq!(
        append.active_tls_server_name(),
        Some(TlsServerNameType::AppendPoint)
    );

    let remove: DirectLabOptions =
        serde_json::from_str(r#"{"tls-server-name":{"type":"remove"}}"#).unwrap();
    remove.validate().unwrap();
    assert_eq!(remove.active_tls_server_name(), Some(TlsServerNameType::Remove));

    let disabled: DirectLabOptions = serde_json::from_str(
        r#"{"tls-server-name":{"enable":false,"type":"append-point"}}"#,
    )
    .unwrap();
    disabled.validate().unwrap();
    assert_eq!(disabled.active_tls_server_name(), None);

    let disabled_no_type: DirectLabOptions =
        serde_json::from_str(r#"{"tls-server-name":{"enable":false}}"#).unwrap();
    disabled_no_type.validate().unwrap();
    assert_eq!(disabled_no_type.active_tls_server_name(), None);

    let both: DirectLabOptions = serde_json::from_str(
        r#"{
            "tls-server-name": {"type": "append-point"},
            "tls-record-clienthello-split": {"enable": true, "position": "sni-mid"}
        }"#,
    )
    .unwrap();
    both.validate().unwrap();
    assert_eq!(
        both.active_tls_server_name(),
        Some(TlsServerNameType::AppendPoint)
    );
    assert!(both.tls_record_clienthello_split.enable);

    // Missing type while enabled must fail validation.
    for missing in [
        r#"{"tls-server-name":{}}"#,
        r#"{"tls-server-name":{"enable":true}}"#,
    ] {
        let parsed: DirectLabOptions = serde_json::from_str(missing).unwrap();
        assert!(parsed.validate().is_err(), "{missing}");
    }

    for bad in [
        r#"{"tls-server-name":{"type":"bogus"}}"#,
        r#"{"tls-server-name":{"type":"remove","extra":1}}"#,
    ] {
        assert!(serde_json::from_str::<DirectLabOptions>(bad).is_err(), "{bad}");
    }
}

#[test]
fn rewrite_sni_append_point_remove_and_priority_before_split() {
    let record = build_synthetic_client_hello("www.cloudflare.com");
    let orig_rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let orig_hs_len = u32::from_be_bytes([0, record[6], record[7], record[8]]) as usize;
    let orig_layout = ClientHelloLayout::parse(&record[5..]).unwrap();
    let orig_ext_off = orig_layout.extensions_len_offset.unwrap();
    let orig_exts_len =
        u16::from_be_bytes([record[5 + orig_ext_off], record[5 + orig_ext_off + 1]]) as usize;
    let orig_sni_ext = orig_layout.sni_ext_range.clone().unwrap();
    let orig_sni_ext_len = u16::from_be_bytes([
        record[5 + orig_sni_ext.start + 2],
        record[5 + orig_sni_ext.start + 3],
    ]) as usize;
    let orig_list_off = orig_layout.sni_list_len_offset.unwrap();
    let orig_list_len =
        u16::from_be_bytes([record[5 + orig_list_off], record[5 + orig_list_off + 1]]) as usize;
    let orig_host_off = orig_layout.sni_host_len_offset.unwrap();
    let orig_host_len =
        u16::from_be_bytes([record[5 + orig_host_off], record[5 + orig_host_off + 1]]) as usize;

    // 1. append-point increments all 6 length fields by 1 and is idempotent.
    let appended = rewrite_client_hello_sni(&record, TlsServerNameType::AppendPoint);
    assert_eq!(appended.len(), record.len() + 1);
    assert_eq!(
        u16::from_be_bytes([appended[3], appended[4]]) as usize,
        orig_rec_len + 1
    );
    assert_eq!(
        u32::from_be_bytes([0, appended[6], appended[7], appended[8]]) as usize,
        orig_hs_len + 1
    );
    assert_eq!(
        u16::from_be_bytes([appended[5 + orig_ext_off], appended[5 + orig_ext_off + 1]]) as usize,
        orig_exts_len + 1
    );
    assert_eq!(
        u16::from_be_bytes([
            appended[5 + orig_sni_ext.start + 2],
            appended[5 + orig_sni_ext.start + 3]
        ]) as usize,
        orig_sni_ext_len + 1
    );
    assert_eq!(
        u16::from_be_bytes([appended[5 + orig_list_off], appended[5 + orig_list_off + 1]]) as usize,
        orig_list_len + 1
    );
    assert_eq!(
        u16::from_be_bytes([appended[5 + orig_host_off], appended[5 + orig_host_off + 1]]) as usize,
        orig_host_len + 1
    );
    let appended_layout = ClientHelloLayout::parse(&appended[5..]).unwrap();
    assert_eq!(
        &appended[5..][appended_layout.sni_range.clone().unwrap()],
        b"www.cloudflare.com."
    );
    assert_eq!(
        rewrite_client_hello_sni(&appended, TlsServerNameType::AppendPoint),
        appended
    );

    // 2. remove drops the entire SNI extension and leaves supported_versions intact.
    let removed = rewrite_client_hello_sni(&record, TlsServerNameType::Remove);
    let removed_len = orig_sni_ext.len();
    assert_eq!(removed.len(), record.len() - removed_len);
    assert_eq!(
        u16::from_be_bytes([removed[3], removed[4]]) as usize,
        orig_rec_len - removed_len
    );
    assert_eq!(
        u32::from_be_bytes([0, removed[6], removed[7], removed[8]]) as usize,
        orig_hs_len - removed_len
    );
    assert_eq!(
        u16::from_be_bytes([removed[5 + orig_ext_off], removed[5 + orig_ext_off + 1]]) as usize,
        orig_exts_len - removed_len
    );
    let removed_layout = ClientHelloLayout::parse(&removed[5..]).unwrap();
    assert_eq!(removed_layout.sni_range, None);
    assert_eq!(removed_layout.sni_ext_range, None);
    // Remaining extension is supported_versions (0x002b, len=3, [2, 3, 4]).
    assert_eq!(
        &removed[5 + orig_ext_off + 2..],
        &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]
    );

    // 3. Priority: append-point executes BEFORE sni-mid split (cut computed on new SNI length).
    let split_opts = TlsRecordClientHelloSplitOptions {
        enable: true,
        position: ClientHelloSplitPosition::Single(SplitPoint::SniMid),
        heterogeneous_version: false,
        split_write: true,
        write_delay_ms: 0,
    };
    let segs = transform_client_hello_record(
        &record,
        Some(TlsServerNameType::AppendPoint),
        &split_opts,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    let reassembled: Vec<u8> = recs.iter().flat_map(|r| r.1.clone()).collect();
    assert_eq!(reassembled, &appended[5..]);
    let sni_r = appended_layout.sni_range.unwrap();
    assert_eq!(recs[0].1.len(), sni_r.start + sni_r.len() / 2);

    // 4. Priority: remove executes BEFORE sni-mid split (falls back cleanly to payload midpoint).
    let segs = transform_client_hello_record(
        &record,
        Some(TlsServerNameType::Remove),
        &split_opts,
    );
    let recs = parse_records(&segs.concat());
    assert_eq!(recs.len(), 2);
    let reassembled: Vec<u8> = recs.iter().flat_map(|r| r.1.clone()).collect();
    assert_eq!(reassembled, &removed[5..]);
    assert_eq!(recs[0].1.len(), reassembled.len() / 2);
}

#[tokio::test]
async fn rustls_acceptor_parses_removed_sni_client_hello() {
    use rustls::{ClientConfig, RootCertStore, pki_types::ServerName, server::Acceptor};
    use tokio_rustls::TlsConnector;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();

    let (client, mut server) = tokio::io::duplex(8192);
    let wrapped = TlsRecordSplitStream::with_transforms(
        client,
        Some(TlsServerNameType::Remove),
        TlsRecordClientHelloSplitOptions {
            enable: true,
            position: ClientHelloSplitPosition::Single(SplitPoint::Extensions),
            ..Default::default()
        },
    );
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let client_task = tokio::spawn(async move {
        let _ = connector
            .connect(ServerName::try_from("lab.example.com").unwrap(), wrapped)
            .await;
    });

    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    let accepted = loop {
        let n = server.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF before ClientHello accepted");
        raw.extend_from_slice(&buf[..n]);
        let mut acceptor = Acceptor::default();
        let mut cursor = std::io::Cursor::new(&raw);
        acceptor.read_tls(&mut cursor).unwrap();
        if let Some(acc) = acceptor.accept().unwrap() {
            break acc;
        }
    };
    assert_eq!(accepted.client_hello().server_name(), None);
    drop(server);
    let _ = client_task.await;
}

fn build_synthetic_quic_initial(
    version: u32,
    dcid: &[u8],
    reserved_bits: u8,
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
        (0x00u8, &V1_SALT, b"quic key" as &[u8], b"quic iv" as &[u8], b"quic hp" as &[u8])
    } else {
        (0x01u8, &V2_SALT, b"quicv2 key" as &[u8], b"quicv2 iv" as &[u8], b"quicv2 hp" as &[u8])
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
    let first = 0xc0 | (pkt_type << 4) | ((reserved_bits & 0x03) << 2) | ((pn_len as u8) - 1);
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

#[test]
fn quic_reserved_bits_config_parsing_and_validation() {
    let def = DirectLabOptions::default();
    assert_eq!(def.quic_reserved_bits, None);
    assert!(!def.has_udp_transforms());

    for (json_val, expected) in [
        (r#""00""#, QuicReservedBits::B00),
        (r#""01""#, QuicReservedBits::B01),
        (r#""10""#, QuicReservedBits::B10),
        (r#""11""#, QuicReservedBits::B11),
        ("0", QuicReservedBits::B00),
        ("1", QuicReservedBits::B01),
        ("10", QuicReservedBits::B10),
        ("11", QuicReservedBits::B11),
    ] {
        let json = format!(r#"{{"quic-reserved-bits":{json_val}}}"#);
        let parsed: DirectLabOptions = serde_json::from_str(&json).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.quic_reserved_bits, Some(expected), "{json_val}");
        assert!(parsed.has_udp_transforms());
    }

    for bad in ["2", "3", "12", "-1", r#""22""#, r#""111""#, r#""""#] {
        let json = format!(r#"{{"quic-reserved-bits":{bad}}}"#);
        assert!(serde_json::from_str::<DirectLabOptions>(&json).is_err(), "{bad}");
    }
}

#[test]
fn quic_initial_reserved_bits_rewrite_roundtrip_v1_v2_and_coalesced() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let payload = [0x06, 0x00, 0x08, b'T', b'E', b'S', b'T', b'D', b'A', b'T', b'A', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    for version in [0x0000_0001u32, 0x6b33_43cfu32] {
        let orig = build_synthetic_quic_initial(version, &dcid, 0b00, 42, &payload);
        assert_eq!(inspect_quic_initial_header(&orig), Some((0b00, payload.to_vec())));

        for bits in [
            QuicReservedBits::B11,
            QuicReservedBits::B10,
            QuicReservedBits::B01,
            QuicReservedBits::B00,
        ] {
            let rewritten = rewrite_quic_initial_reserved_bits(&orig, bits);
            assert_eq!(rewritten.len(), orig.len());
            assert_eq!(
                inspect_quic_initial_header(&rewritten),
                Some((bits.bits(), payload.to_vec()))
            );
        }
    }

    // Coalesced datagram: Initial + synthetic non-Initial long header packet.
    let initial = build_synthetic_quic_initial(0x0000_0001, &dcid, 0b00, 7, &payload);
    let mut handshake = vec![0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x05];
    handshake.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    let mut coalesced = initial.clone();
    coalesced.extend_from_slice(&handshake);

    let rewritten = rewrite_quic_initial_reserved_bits(&coalesced, QuicReservedBits::B11);
    assert_eq!(rewritten.len(), coalesced.len());
    assert_eq!(
        inspect_quic_initial_header(&rewritten[..initial.len()]),
        Some((0b11, payload.to_vec()))
    );
    assert_eq!(&rewritten[initial.len()..], handshake.as_slice());

    // Non-QUIC UDP and corrupted tag pass through untouched.
    let dns_like = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    assert_eq!(
        rewrite_quic_initial_reserved_bits(dns_like, QuicReservedBits::B11),
        dns_like
    );
    let mut corrupted = initial.clone();
    *corrupted.last_mut().unwrap() ^= 0xff;
    assert_eq!(
        rewrite_quic_initial_reserved_bits(&corrupted, QuicReservedBits::B11),
        corrupted
    );
}

#[tokio::test]
async fn quic_transform_association_rewrites_on_loopback_udp() {
    use calibox_transport::udp::{Connected, Datagram};
    use tokio::net::UdpSocket;

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(peer_addr).await.unwrap();

    let mut assoc = QuicTransformAssociation::new(Box::new(Connected(client)), QuicReservedBits::B11);
    let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
    let payload = [0x06, 0x00, 0x04, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let orig = build_synthetic_quic_initial(0x0000_0001, &dcid, 0b00, 1, &payload);

    assoc.send(orig).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, src) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        inspect_quic_initial_header(&buf[..n]),
        Some((0b11, payload.to_vec()))
    );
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
    let pkt = build_synthetic_quic_initial(version, &dcid, 0b00, 1, &payload);
    (pkt, ch)
}

#[test]
fn quic_extended_options_config_parsing_aliases_and_mutual_exclusion() {
    assert_eq!(
        encode_punycode_hex_sni("cloudflare.com"),
        "xn--636c6f7564666c6172652e636f6d"
    );
    assert_eq!(encode_punycode_hex_sni("xn--already"), "xn--already");

    // All aliases and bool shorthands parse cleanly.
    let parsed: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-reserved-bits": 11,
            "quic-crypto-bongus-frame": { "offset": 8192, "length": 16, "padding": 8 },
            "quic-dualsni": true,
            "quic-punycode-hex": true,
            "quic-ack-perfix": true
        }"#,
    )
    .unwrap();
    parsed.validate().unwrap();
    assert!(parsed.has_udp_transforms());
    assert!(parsed.quic_crypto_bogus_frame.enable);
    assert_eq!(parsed.quic_crypto_bogus_frame.offset, 8192);
    assert_eq!(parsed.quic_crypto_bogus_frame.length, 16);
    assert_eq!(parsed.quic_crypto_bogus_frame.padding, 8);
    assert!(parsed.quic_dualsni.enable);
    assert!(parsed.quic_sni_punycode_hex.enable);
    assert!(parsed.quic_ack_prefix.enable);

    // Object forms and quic-crypto-split.
    let split: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-split": { "enable": true, "position": ["sub-header", "1+s"], "leading-padding": 24 },
            "quic-dualsni": { "leading-padding": 16, "gap": 12 },
            "quic-sni-punycode-hex": { "enable": true },
            "quic-ack-prefix": { "largest-acked": 5000 }
        }"#,
    )
    .unwrap();
    split.validate().unwrap();
    assert_eq!(split.quic_crypto_split.leading_padding, 24);
    assert_eq!(split.quic_dualsni.leading_padding, 16);
    assert_eq!(split.quic_dualsni.gap, 12);
    assert_eq!(split.quic_ack_prefix.largest_acked, 5000);

    // Mutual exclusion: quic-crypto-split and quic-crypto-bogus-frame cannot both be enabled.
    let conflict: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-split": { "enable": true, "position": "sni-mid" },
            "quic-crypto-bogus-frame": true
        }"#,
    )
    .unwrap();
    assert!(conflict.validate().is_err());

    let conflict_alias: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-crypto-split": { "enable": true, "position": 2 },
            "quic-crypto-bongus-frame": { "enable": true }
        }"#,
    )
    .unwrap();
    assert!(conflict_alias.validate().is_err());
}

#[test]
fn quic_crypto_split_bogus_dualsni_punycode_and_ack_prefix_transforms() {
    let (orig_pkt, orig_ch) = make_quic_client_hello_initial(0x0000_0001, "cloudflare.com");
    assert!(orig_pkt.len() >= 1200);

    // 1. quic-crypto-split with multi-cut [sub-header, 1+s]
    let opts: DirectLabOptions = serde_json::from_str(
        r#"{"quic-crypto-split":{"enable":true,"position":["sub-header","1+s"],"leading-padding":8}}"#,
    )
    .unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    assert!(transformed.len() >= orig_pkt.len());
    let (_, pt) = inspect_quic_initial_header(&transformed).expect("valid AEAD");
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
    let (_, pt) = inspect_quic_initial_header(&transformed).expect("valid AEAD");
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

    // 3. quic-sni-punycode-hex standalone
    let opts: DirectLabOptions =
        serde_json::from_str(r#"{"quic-sni-punycode-hex":true}"#).unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    let (_, pt) = inspect_quic_initial_header(&transformed).expect("valid AEAD");
    let frames = parse_test_initial_frames(&pt);
    let ParsedFrame::Crypto { offset: 0, data } = &frames[0] else {
        panic!("expected single crypto frame at 0");
    };
    let layout = ClientHelloLayout::parse(data).unwrap();
    assert_eq!(
        &data[layout.sni_range.unwrap()],
        b"xn--636c6f7564666c6172652e636f6d"
    );

    // 4. quic-dualsni standalone (first has no SNI, second has original SNI)
    let opts: DirectLabOptions = serde_json::from_str(r#"{"quic-dualsni":true}"#).unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    let (_, pt) = inspect_quic_initial_header(&transformed).expect("valid AEAD");
    let frames = parse_test_initial_frames(&pt);
    assert_eq!(frames[0], ParsedFrame::Padding(12));
    let ParsedFrame::Crypto { offset: 0, data: ch1 } = &frames[1] else {
        panic!("expected ch1");
    };
    assert_eq!(ClientHelloLayout::parse(ch1).unwrap().sni_range, None);
    assert_eq!(frames[2], ParsedFrame::Padding(10));
    let ParsedFrame::Crypto { offset: off2, data: ch2 } = &frames[3] else {
        panic!("expected ch2");
    };
    assert_eq!(*off2 as usize, ch1.len() + 10);
    let l2 = ClientHelloLayout::parse(ch2).unwrap();
    assert_eq!(&ch2[l2.sni_range.unwrap()], b"cloudflare.com");

    // 5. Combined: ack-prefix + reserved-bits 11 + dualsni + punycode-hex (modifies SECOND) + crypto-split
    let opts: DirectLabOptions = serde_json::from_str(
        r#"{
            "quic-reserved-bits": 11,
            "quic-ack-prefix": true,
            "quic-dualsni": true,
            "quic-sni-punycode-hex": true,
            "quic-crypto-split": { "enable": true, "position": "sni-mid" }
        }"#,
    )
    .unwrap();
    opts.validate().unwrap();
    let transformed = transform_quic_initial_datagram(&orig_pkt, &opts.quic_transform_config());
    assert!(transformed.len() >= 1200);
    let (rb, pt) = inspect_quic_initial_header(&transformed).expect("valid AEAD");
    assert_eq!(rb, 0b11);
    let frames = parse_test_initial_frames(&pt);
    assert_eq!(
        frames[0],
        ParsedFrame::Ack {
            largest: 10_000_000
        }
    );
    assert_eq!(frames[1], ParsedFrame::Padding(12));
    let ParsedFrame::Crypto { offset: 0, data: ch1 } = &frames[2] else {
        panic!("expected ch1");
    };
    assert_eq!(ClientHelloLayout::parse(ch1).unwrap().sni_range, None);
    assert_eq!(frames[3], ParsedFrame::Padding(10));

    let base2 = (ch1.len() + 10) as u64;
    let ch2_parts: Vec<_> = frames[4..]
        .iter()
        .filter_map(|f| match f {
            ParsedFrame::Crypto { offset, data } => Some((*offset, data.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(ch2_parts.len(), 2);
    let mut ch2 = Vec::new();
    for (off, data) in ch2_parts {
        assert_eq!(off, base2 + ch2.len() as u64);
        ch2.extend_from_slice(data);
    }
    let l2 = ClientHelloLayout::parse(&ch2).unwrap();
    assert_eq!(
        &ch2[l2.sni_range.unwrap()],
        b"xn--636c6f7564666c6172652e636f6d"
    );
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
    let disabled_http: DirectLabOptions = serde_json::from_str(
        r#"{ "http-host-evasion": { "enable": false } }"#,
    )
    .unwrap();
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
        assert!(serde_json::from_str::<DirectLabOptions>(bad).is_err(), "{bad}");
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
    assert_eq!(transform_http_request(non_http, Some(&decoy), true), non_http);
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
    assert_eq!(recorded.len(), 3, "expected 3 write chunks, got {recorded:?}");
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
        resolve_tcp_cut_points(raw_tcp, &ClientHelloSplitPosition::Single(SplitPoint::Offset(4))),
        vec![4]
    );
    assert_eq!(
        resolve_tcp_cut_points(raw_tcp, &ClientHelloSplitPosition::Single(SplitPoint::Mid)),
        vec![raw_tcp.len() / 2]
    );
    assert!(
        resolve_tcp_cut_points(raw_tcp, &ClientHelloSplitPosition::Single(SplitPoint::HostMid))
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
        tls_server_name: Some(TlsServerNameType::AppendPoint),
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
    assert_eq!(&reassembled[layout.sni_range.unwrap()], b"www.cloudflare.com.");

    // Verify write boundaries: offset 2 (inside rec0), rec0/rec1 boundary (7), and sni-mid (inside rec1).
    let recorded = writes.lock().unwrap().clone();
    assert_eq!(recorded.len(), 4, "expected 4 TCP write chunks, got {recorded:?}");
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
    assert_eq!(oob, Some(0x61), "expected peer to receive MSG_OOB byte 0x61");
}

#[test]
fn syn_bait_config_parsing_aliases_and_mutex_with_tfo() {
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

    let alias_balt: DirectLabOptions = serde_json::from_str(r#"{"syn-balt":true}"#).unwrap();
    alias_balt.validate().unwrap();
    assert!(alias_balt.syn_bait.enable);

    let alias_syndata: DirectLabOptions = serde_json::from_str(
        r#"{"syndata":{"ebpf-iface":"eth0","payload":"hex:16030100","length":16,"fail-open":true}}"#,
    )
    .unwrap();
    alias_syndata.validate().unwrap();
    assert!(alias_syndata.syn_bait.enable);
    assert_eq!(alias_syndata.syn_bait.ebpf_iface.as_deref(), Some("eth0"));
    assert_eq!(
        alias_syndata.syn_bait.payload,
        SynBaitPayload::Hex(vec![0x16, 0x03, 0x01, 0x00])
    );
    assert_eq!(alias_syndata.syn_bait.length, 16);
    assert!(alias_syndata.syn_bait.fail_open);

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
    for bad_val in [
        r#"{"syn-bait":{"length":0}}"#,
        r#"{"syn-bait":{"length":65}}"#,
        r#"{"syn-bait":{"ebpf-iface":""}}"#,
        r#"{"syn-bait":{"ebpf-iface":"bad/iface"}}"#,
        r#"{"syn-bait":{"ebpf-iface":"0123456789abcdef"}}"#,
    ] {
        let parsed: DirectLabOptions = serde_json::from_str(bad_val).unwrap();
        assert!(parsed.validate().is_err(), "{bad_val}");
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
        assert!(serde_json::from_str::<DirectLabOptions>(bad_json).is_err(), "{bad_json}");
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
    assert!(found, "expected relocated LD_IMM64 with BPF_PSEUDO_MAP_FD=1 and imm=42");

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
    assert_eq!(u32::from_ne_bytes(qdisc[0..4].try_into().unwrap()) as usize, qdisc.len());
    assert_eq!(u16::from_ne_bytes(qdisc[4..6].try_into().unwrap()), RTM_NEWQDISC);
    assert_eq!(
        u16::from_ne_bytes(qdisc[6..8].try_into().unwrap()),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    );
    assert_eq!(i32::from_ne_bytes(qdisc[20..24].try_into().unwrap()), 7);
    assert_eq!(u32::from_ne_bytes(qdisc[24..28].try_into().unwrap()), TC_H_CLSACT_HANDLE);
    assert_eq!(u32::from_ne_bytes(qdisc[28..32].try_into().unwrap()), TC_H_CLSACT);
    assert!(qdisc.windows(7).any(|w| w == b"clsact\0"));

    let filt = build_cls_bpf_filter_msg(7, prio, SYN_BAIT_FILTER_HANDLE, 99);
    assert_eq!(u32::from_ne_bytes(filt[0..4].try_into().unwrap()) as usize, filt.len());
    assert_eq!(u16::from_ne_bytes(filt[4..6].try_into().unwrap()), RTM_NEWTFILTER);
    assert_eq!(
        u16::from_ne_bytes(filt[6..8].try_into().unwrap()),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    assert_eq!(i32::from_ne_bytes(filt[20..24].try_into().unwrap()), 7);
    assert_eq!(u32::from_ne_bytes(filt[24..28].try_into().unwrap()), SYN_BAIT_FILTER_HANDLE);
    assert_eq!(u32::from_ne_bytes(filt[28..32].try_into().unwrap()), TC_EGRESS_PARENT);
    let expected_info = ((prio as u32) << 16) | (u16::to_be(ETH_P_ALL) as u32);
    assert_eq!(u32::from_ne_bytes(filt[32..36].try_into().unwrap()), expected_info);
    assert!(filt.windows(4).any(|w| w == b"bpf\0"));
    assert!(filt.windows(15).any(|w| w == b"direct_lab_syn\0"));

    let del = build_del_tfilter_msg(7, prio, SYN_BAIT_FILTER_HANDLE);
    assert_eq!(u32::from_ne_bytes(del[0..4].try_into().unwrap()) as usize, del.len());
    assert_eq!(u16::from_ne_bytes(del[4..6].try_into().unwrap()), RTM_DELTFILTER);
    assert_eq!(i32::from_ne_bytes(del[20..24].try_into().unwrap()), 7);
    assert_eq!(u32::from_ne_bytes(del[24..28].try_into().unwrap()), SYN_BAIT_FILTER_HANDLE);
    assert_eq!(u32::from_ne_bytes(del[28..32].try_into().unwrap()), TC_EGRESS_PARENT);
    assert_eq!(u32::from_ne_bytes(del[32..36].try_into().unwrap()), expected_info);
}

#[tokio::test]
async fn syn_bait_fail_open_connects_over_loopback() {
    use crate::{DirectLabDialer, SynBaitOptions};
    use calibox_transport::{Flow, Handler, net::BindOptions};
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
    let dialer = DirectLabDialer::new(None, fail_open_opts, BindOptions::default());
    let flow = Flow {
        user: None,
        inbound: "test".to_owned(),
        source: "127.0.0.1:0".parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        port: addr.port(),
        ingress: Default::default(),
    };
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
    let strict_dialer = DirectLabDialer::new(None, strict_opts, BindOptions::default());
    assert!(strict_dialer.connect(flow).await.is_err());
}
