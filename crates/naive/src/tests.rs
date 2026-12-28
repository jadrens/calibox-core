//! Unit and end-to-end loopback tests for `calibox-naive` (padding wire format, RFC 9114/9204
//! HTTP/3 + QPACK + Huffman compliance, HTTP/2 + HTTP/3 + HTTP/1.1 TCP & UoT UDP tunnels,
//! and active-probing resistance).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use bytes::BytesMut;
use calibox_transport::tls::{Certificate, ServerTls};
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{Flow, Handler, Host, Origin, Stream, Target};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::config::{
    Auth, ClientTls, FallbackTarget, Inbound, InboundNetwork, InboundUser, Masquerade, Proxy,
    QuicCongestion, UotOption,
};
use crate::h3_wire::{
    HUFFMAN_CODES, HUFFMAN_EOS, decode_huffman, decode_qpack_block, decode_varint,
    encode_h3_connect_request, encode_h3_response_headers, parse_h3_request_headers,
    parse_h3_response_headers,
};
use crate::inbound::{prepare_with_interface, prepare_with_listener};
use crate::outbound::Outbound;
use crate::padding::{
    FIRST_PADDINGS, HEADER_PADDING, HEADER_PADDING_TYPE_REQUEST, PaddedStream, PaddingMode,
    client_padding_header, encode_padded_frame, negotiate_request_padding, parse_response_padding,
    server_padding_header,
};

struct LocalDirectHandler;

struct EchoUdpSocket {
    sock: UdpSocket,
    target: SocketAddr,
}

#[async_trait]
impl Datagram for EchoUdpSocket {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.sock.send_to(&packet, self.target).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let (n, _) = self.sock.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        Some(self.target)
    }
}

#[async_trait]
impl Handler for LocalDirectHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = match &flow.target.host {
            Host::Ip(ip) => SocketAddr::new(*ip, flow.target.port),
            Host::Domain(d) => format!("{d}:{}", flow.target.port).parse()?,
        };
        let tcp = TcpStream::connect(addr).await?;
        Ok(Box::new(tcp))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addr = match &flow.target.host {
            Host::Ip(ip) => SocketAddr::new(*ip, flow.target.port),
            Host::Domain(d) => format!("{d}:{}", flow.target.port).parse()?,
        };
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Some(Box::new(EchoUdpSocket { sock, target: addr })))
    }
}

fn generate_test_cert() -> (String, String) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    (certified.cert.pem(), certified.key_pair.serialize_pem())
}

fn make_server_tls(cert_pem: &str, key_pem: &str) -> ServerTls {
    ServerTls {
        certs: vec![Certificate {
            cert: Some(vec![cert_pem.to_owned()]),
            key: Some(vec![key_pem.to_owned()]),
            cert_file: None,
            key_file: None,
            server_names: None,
        }],
        alpn: None,
        client_ca_file: None,
        client_ca: None,
    }
}

fn make_client_tls(cert_pem: &str) -> ClientTls {
    ClientTls {
        server_name: Some("localhost".to_owned()),
        ca: Some(vec![cert_pem.to_owned()]),
        ..Default::default()
    }
}

#[test]
fn rfc7541_huffman_table_satisfies_exact_kraft_equality() {
    // A prefix-free binary Huffman tree over 256 symbols + 30-bit EOS is 100% complete
    // and typo-free iff its Kraft weight sum at depth 30 equals `1 << 30` exactly.
    let mut weight_sum: u64 = 0;
    for &(code, bits) in &HUFFMAN_CODES {
        assert!((5..=30).contains(&bits));
        assert!((u64::from(code) >> bits) == 0);
        weight_sum += 1u64 << (30 - bits);
    }
    weight_sum += 1u64 << (30 - HUFFMAN_EOS.1);
    assert_eq!(weight_sum, 1u64 << 30);

    // RFC 7541 §C.4.1 canonical vector: "www.example.com"
    let huff_www = [
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    assert_eq!(decode_huffman(&huff_www).unwrap(), b"www.example.com");
}

#[test]
fn h3_connect_omits_scheme_and_path_and_keeps_padding_uncompressed() {
    let pad = client_padding_header();
    assert!(pad.is_sensitive());
    assert!((16..=32).contains(&pad.len()));

    let mut headers = HeaderMap::new();
    headers.insert(HEADER_PADDING, pad.clone());
    headers.insert(
        HEADER_PADDING_TYPE_REQUEST,
        HeaderValue::from_static("1, 0"),
    );

    let frame = encode_h3_connect_request("example.com:443", &headers);
    let (ftype, tlen) = decode_varint(&frame).unwrap();
    assert_eq!(ftype, 0x01); // HEADERS
    let (flen, llen) = decode_varint(&frame[tlen..]).unwrap();
    let qpack_block = &frame[tlen + llen..];
    assert_eq!(qpack_block.len(), flen as usize);

    // Verify exact raw padding bytes appear verbatim in the QPACK wire payload (N=1, H=0).
    assert!(
        qpack_block.windows(pad.len()).any(|w| w == pad.as_bytes()),
        "QPACK must emit Never-Indexed Non-Huffman literal bytes for padding header"
    );

    let parsed = parse_h3_request_headers(qpack_block).unwrap();
    assert_eq!(parsed.method, Method::CONNECT);
    assert_eq!(parsed.authority.as_deref(), Some("example.com:443"));
    assert!(parsed.scheme.is_none());
    assert!(parsed.path.is_none());
    assert_eq!(
        parsed.headers.get(HEADER_PADDING).unwrap().as_bytes(),
        pad.as_bytes()
    );

    // Also verify response QPACK round-trip.
    let srv_pad = server_padding_header();
    assert!((30..=62).contains(&srv_pad.len()));
    let mut resp_h = HeaderMap::new();
    resp_h.insert(HEADER_PADDING, srv_pad.clone());
    let resp_frame = encode_h3_response_headers(StatusCode::OK, &resp_h);
    let (_, rt) = decode_varint(&resp_frame).unwrap();
    let (_, rl) = decode_varint(&resp_frame[rt..]).unwrap();
    let (status, got_h) = parse_h3_response_headers(&resp_frame[rt + rl..]).unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got_h.get(HEADER_PADDING).unwrap(), &srv_pad);
    let _ = decode_qpack_block(&resp_frame[rt + rl..]).unwrap();
}

#[test]
fn padding_header_negotiation_variants() {
    let mut req = HeaderMap::new();
    assert_eq!(negotiate_request_padding(&req), (PaddingMode::None, false));

    req.insert(HEADER_PADDING, client_padding_header());
    assert_eq!(
        negotiate_request_padding(&req),
        (PaddingMode::Variant1, false)
    );

    req.insert(
        HEADER_PADDING_TYPE_REQUEST,
        HeaderValue::from_static("1, 0"),
    );
    assert_eq!(
        negotiate_request_padding(&req),
        (PaddingMode::Variant1, true)
    );

    let mut resp = HeaderMap::new();
    assert_eq!(parse_response_padding(&resp).unwrap(), PaddingMode::None);
    resp.insert(HEADER_PADDING, server_padding_header());
    assert_eq!(
        parse_response_padding(&resp).unwrap(),
        PaddingMode::Variant1
    );
}

#[test]
fn masquerade_kebab_case_and_quic_tcp_only_config_validation() {
    let m_str: Masquerade = serde_json::from_str(
        r#"{"type":"string","status-code":202,"headers":{"X-Decoy":"1"},"content":"hello"}"#,
    )
    .expect("kebab-case string masquerade");
    match m_str {
        Masquerade::String {
            status_code,
            headers,
            content,
        } => {
            assert_eq!(status_code, 202);
            assert_eq!(headers.get("X-Decoy").map(String::as_str), Some("1"));
            assert_eq!(content, "hello");
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    let m_proxy: Masquerade = serde_json::from_str(
        r#"{"type":"proxy","url":"https://example.com","rewrite-host":true,"insecure":true}"#,
    )
    .expect("kebab-case proxy masquerade");
    match m_proxy {
        Masquerade::Proxy {
            url,
            rewrite_host,
            insecure,
        } => {
            assert_eq!(url, "https://example.com");
            assert!(rewrite_host);
            assert!(insecure);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // `network: "udp"` with `allow-udp: false` must still bind the HTTP/3 QUIC UDP listener
    // while disabling inner UoT UDP relay.
    let (cert_pem, key_pem) = generate_test_cert();
    let mut quic_tcp_only = Inbound {
        users: vec![InboundUser {
            name: None,
            username: "u".to_owned(),
            password: "p".to_owned(),
        }],
        tls: Some(make_server_tls(&cert_pem, &key_pem)),
        network: Some(InboundNetwork {
            tcp: false,
            udp: true,
        }),
        allow_tcp: true,
        allow_udp: false,
        udp_over_tcp: true,
        quic_congestion_control: QuicCongestion::Bbr,
        probe_resistance: true,
        masquerade: None,
        fallback: None,
        fallback_for_alpn: None,
        stream_receive_window: None,
        connection_receive_window: None,
        tfo: Default::default(),
        congestion: None,
    };
    assert_eq!(quic_tcp_only.listen_networks(), (false, true));
    quic_tcp_only
        .check()
        .expect("HTTP/3 QUIC inbound with allow-udp=false must be valid");

    quic_tcp_only.allow_tcp = false;
    assert!(
        quic_tcp_only.check().is_err(),
        "disallowing both TCP and UDP relay must be rejected"
    );
}

#[tokio::test]
async fn padded_stream_handles_zero_byte_frames_fragmentation_and_8_frame_transition() {
    let (client_raw, mut server_raw) = tokio::io::duplex(256 * 1024);
    let mut client = PaddedStream::new(client_raw);

    let writer_task = tokio::spawn(async move {
        // Build 8 padded frames manually on server_raw: including a 0-byte pure-padding frame
        // at slot #0, then 7 payload frames, followed by raw unpadded bytes after frame #8!
        let mut wire = BytesMut::new();
        encode_padded_frame(b"", 37, &mut wire); // Frame 1 (0-byte payload heartbeat)
        for i in 1..FIRST_PADDINGS {
            let msg = format!("frame-{i};");
            encode_padded_frame(msg.as_bytes(), i * 11, &mut wire);
        }
        wire.extend_from_slice(b"RAW-PASSTHROUGH-AFTER-8");

        // Trickle 1 byte at a time to exercise every partial-header / partial-padding boundary!
        for &b in wire.iter() {
            server_raw.write_all(&[b]).await.unwrap();
        }
        server_raw.shutdown().await.unwrap();
    });

    let mut collected = Vec::new();
    client.read_to_end(&mut collected).await.unwrap();
    writer_task.await.unwrap();
    assert_eq!(
        String::from_utf8(collected).unwrap(),
        "frame-1;frame-2;frame-3;frame-4;frame-5;frame-6;frame-7;RAW-PASSTHROUGH-AFTER-8"
    );
}

#[tokio::test]
async fn h2_and_h3_end_to_end_tcp_and_uot_udp_plus_probe_resistance() -> Result<()> {
    // 1. Start local TCP echo server and UDP echo server.
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_echo_addr = tcp_echo.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let udp_echo_addr = udp_echo.local_addr()?;
    {
        let u = Arc::clone(&udp_echo);
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, peer)) = u.recv_from(&mut buf).await {
                let _ = u.send_to(&buf[..n], peer).await;
            }
        });
    }

    // 2. Start Naive inbound listening on BOTH TCP (H2 + H1.1) and UDP (H3 QUIC).
    let (cert_pem, key_pem) = generate_test_cert();
    let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = probe_listener.local_addr()?;
    drop(probe_listener);

    let inbound_cfg = Inbound {
        users: vec![InboundUser {
            name: Some("alice".to_owned()),
            username: "alice".to_owned(),
            password: "correct-horse-battery-staple".to_owned(),
        }],
        tls: Some(make_server_tls(&cert_pem, &key_pem)),
        network: Some(InboundNetwork {
            tcp: true,
            udp: true,
        }),
        allow_tcp: true,
        allow_udp: true,
        udp_over_tcp: true,
        quic_congestion_control: QuicCongestion::Bbr,
        probe_resistance: true,
        masquerade: Some(Masquerade::String {
            status_code: 200,
            headers: BTreeMap::new(),
            content: "welcome-to-normal-blog".to_owned(),
        }),
        fallback: None,
        fallback_for_alpn: None,
        stream_receive_window: None,
        connection_receive_window: None,
        tfo: Default::default(),
        congestion: None,
    };

    let server_fut = prepare_with_interface(
        listen_addr,
        "naive-in".to_owned(),
        inbound_cfg,
        None,
        Arc::new(LocalDirectHandler),
    )
    .await?;
    let server_task = tokio::spawn(server_fut);

    // 3. Test both HTTP/2 (`quic: false`) and HTTP/3 (`quic: true`) outbounds!
    for use_quic in [false, true] {
        let mut extra = BTreeMap::new();
        extra.insert(
            "user-agent".to_owned(),
            "Mozilla/5.0 Chrome/159.0".to_owned(),
        );
        let proxy_cfg = Proxy {
            server: "127.0.0.1".to_owned(),
            port: listen_addr.port(),
            username: Some("alice".to_owned()),
            password: Some("correct-horse-battery-staple".to_owned()),
            auth: None,
            quic: use_quic,
            quic_congestion_control: QuicCongestion::Cubic,
            insecure_concurrency: 2,
            extra_headers: extra,
            padding: true,
            allow_udp: true,
            udp_over_tcp: Some(UotOption {
                enabled: true,
                version: Some(2),
            }),
            udp_over_tcp_version: None,
            stream_receive_window: None,
            connection_receive_window: None,
            connection_rotation_interval: None,
            tls: make_client_tls(&cert_pem),
            tfo: Default::default(),
            happy_eyeballs: Default::default(),
            congestion: None,
        };

        let outbound = Outbound::new(proxy_cfg)?;

        // 12 sequential writes to cross the 8-frame Naive padding -> raw passthrough boundary!
        let flow = Flow::new(
            Target::from(tcp_echo_addr),
            Origin::new("test", "127.0.0.1:12345".parse()?),
        );
        let mut stream = outbound.connect(flow).await?;
        for round in 0..12 {
            let payload = format!("round-{round}-payload-{}", "X".repeat(256));
            stream.write_all(payload.as_bytes()).await?;
            stream.flush().await?;
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload.as_bytes());
        }
        stream.shutdown().await?;

        // Test UDP-over-TCP (UoT v2) over Naive tunnel!
        let udp_flow = Flow::new(
            Target::from(udp_echo_addr),
            Origin::new("test", "127.0.0.1:12345".parse()?),
        );
        let mut assoc = outbound.associate(udp_flow).await?.expect("UDP enabled");
        for i in 0..5 {
            let dgram = format!("uot-datagram-{i}").into_bytes();
            assoc.send(dgram.clone()).await?;
            let reply = assoc.recv().await?;
            assert_eq!(reply, dgram);
        }
    }

    // 4. Verify active-probing resistance: wrong credentials MUST NOT return 407,
    // and normal HTTPS GET / MUST return the decoy blog page!
    let bad_proxy = Outbound::new(Proxy {
        server: "127.0.0.1".to_owned(),
        port: listen_addr.port(),
        username: None,
        password: None,
        auth: Some(Auth {
            username: "prober".to_owned(),
            password: "wrong".to_owned(),
        }),
        quic: false,
        quic_congestion_control: QuicCongestion::Cubic,
        insecure_concurrency: 1,
        extra_headers: BTreeMap::new(),
        padding: true,
        allow_udp: false,
        udp_over_tcp: None,
        udp_over_tcp_version: None,
        stream_receive_window: None,
        connection_receive_window: None,
        connection_rotation_interval: None,
        tls: make_client_tls(&cert_pem),
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;
    let bad_err = bad_proxy
        .connect(Flow::new(
            Target::from(tcp_echo_addr),
            Origin::new("probe", "127.0.0.1:22222".parse()?),
        ))
        .await
        .err()
        .expect("wrong password must fail");
    let msg = format!("{bad_err:#}");
    assert!(
        !msg.contains("407"),
        "probe-resistant server must never leak HTTP 407: got {msg}"
    );

    // Also test cleartext HTTP/1.1 backend mode with BOTH `masquerade` and non-HTTP `fallback`:
    // - HTTP/1.1 `GET /` must serve `masquerade` and unauthenticated `CONNECT` must get 405 (never 407, never raw fallback)
    // - Arbitrary non-HTTP binary traffic must forward to `fallback`!
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = fb_listener.accept().await {
            tokio::spawn(async move {
                let mut pfx = [0u8; 10];
                if sock.read_exact(&mut pfx).await.is_ok() {
                    let _ = sock.write_all(b"RAW-FB:").await;
                    let _ = sock.write_all(&pfx).await;
                }
            });
        }
    });

    let h1_listener = TcpListener::bind("127.0.0.1:0").await?;
    let h1_addr = h1_listener.local_addr()?;
    let h1_inbound = Inbound {
        users: vec![InboundUser {
            name: None,
            username: "bob".to_owned(),
            password: "secret".to_owned(),
        }],
        tls: None,
        network: None,
        allow_tcp: true,
        allow_udp: false,
        udp_over_tcp: true,
        quic_congestion_control: QuicCongestion::Bbr,
        probe_resistance: true,
        masquerade: Some(Masquerade::String {
            status_code: 200,
            headers: BTreeMap::new(),
            content: "decoy-ok".to_owned(),
        }),
        fallback: Some(FallbackTarget {
            server: fb_addr.ip().to_string(),
            port: fb_addr.port(),
        }),
        fallback_for_alpn: None,
        stream_receive_window: None,
        connection_receive_window: None,
        tfo: Default::default(),
        congestion: None,
    };
    let h1_task = tokio::spawn(prepare_with_listener(
        h1_listener,
        "naive-h1".to_owned(),
        h1_inbound,
        Arc::new(LocalDirectHandler),
    )?);

    // 4a. Unauthenticated GET / returns decoy with Content-Length and no Proxy-Authenticate.
    let mut probe_tcp = TcpStream::connect(h1_addr).await?;
    probe_tcp
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw_resp = String::new();
    probe_tcp.read_to_string(&mut raw_resp).await?;
    assert!(raw_resp.starts_with("HTTP/1.1 200"));
    assert!(raw_resp.to_ascii_lowercase().contains("content-length: 8"));
    assert!(raw_resp.ends_with("decoy-ok"));
    assert!(!raw_resp.to_ascii_lowercase().contains("proxy-authenticate"));

    // 4b. Unauthenticated HTTP/1.1 CONNECT is refused like on a website (NOT 407 and NOT raw fallback).
    let mut probe_conn = TcpStream::connect(h1_addr).await?;
    probe_conn
        .write_all(
            b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\nProxy-Authorization: Basic YmFkOmNyZWQ=\r\n\r\n",
        )
        .await?;
    let mut conn_resp = String::new();
    probe_conn.read_to_string(&mut conn_resp).await?;
    assert!(conn_resp.starts_with("HTTP/1.1 405"), "{conn_resp}");
    assert!(
        !conn_resp
            .to_ascii_lowercase()
            .contains("proxy-authenticate")
    );

    // 4c. Binary non-HTTP prefix forwards cleanly to raw TCP `fallback`.
    let mut bin_probe = TcpStream::connect(h1_addr).await?;
    bin_probe.write_all(b"\x16\x03\x01RAWDATA").await?;
    let mut fb_echo = [0u8; 17];
    bin_probe.read_exact(&mut fb_echo).await?;
    assert_eq!(&fb_echo, b"RAW-FB:\x16\x03\x01RAWDATA");

    h1_task.abort();
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn h2_stream_delivers_queued_data_when_dropped_after_shutdown() -> Result<()> {
    const LEN: usize = 200 * 1024;
    let (client_io, server_io) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        let mut conn = h2::server::Builder::new()
            .handshake::<_, bytes::Bytes>(server_io)
            .await
            .unwrap();
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            tokio::spawn(async move {
                let send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let mut stream = crate::h2_stream::H2Stream::new(send, req.into_body());
                stream.write_all(&vec![7u8; LEN]).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });

    let (mut requests, conn) = h2::client::Builder::new()
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(1024 * 1024)
        .handshake::<_, bytes::Bytes>(client_io)
        .await?;
    tokio::spawn(conn);
    let req = http::Request::builder()
        .method(Method::CONNECT)
        .uri("example.com:443")
        .body(())?;
    let (resp, _open) = requests.send_request(req, false)?;
    let mut body = resp.await?.into_body();
    let mut got = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        body.flow_control().release_capacity(chunk.len())?;
        got += chunk.len();
    }
    assert_eq!(got, LEN);
    Ok(())
}

#[tokio::test]
async fn h2_connect_with_a_wrong_password_is_answered_while_the_stream_is_open() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "username": "bob", "password": "secret" }],
    }))?;
    let server = tokio::spawn(prepare_with_listener(
        listener,
        "naive-h2c".to_owned(),
        inbound,
        Arc::new(LocalDirectHandler),
    )?);

    let (mut requests, conn) = h2::client::handshake(TcpStream::connect(addr).await?).await?;
    tokio::spawn(conn);
    let req = http::Request::builder()
        .method(Method::CONNECT)
        .uri("127.0.0.1:80")
        .header("proxy-authorization", "Basic YmFkOmNyZWQ=")
        .body(())?;
    let (resp, _open): (_, h2::SendStream<bytes::Bytes>) = requests.send_request(req, false)?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp).await??;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(!resp.headers().contains_key("proxy-authenticate"));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn decoy_responses_share_a_memory_budget() -> Result<()> {
    use crate::masquerade::{DecoyBudget, DecoySite};

    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("a.txt"), vec![b'a'; 600])?;
    let site = DecoySite::from_config(&Masquerade::File {
        dir: dir.path().to_owned(),
    })?;
    let budget = DecoyBudget::new(1000);
    let uri = http::Uri::from_static("/a.txt");
    let headers = HeaderMap::new();
    let get = || site.handle(&Method::GET, &uri, &headers, bytes::Bytes::new(), &budget);

    let first = get().await;
    assert_eq!((first.status, first.body.len()), (StatusCode::OK, 600));
    assert_eq!(get().await.status, StatusCode::SERVICE_UNAVAILABLE);
    drop(first);
    assert_eq!(get().await.status, StatusCode::OK);
    Ok(())
}

fn is_rfc8701_grease(v: u16) -> bool {
    let [hi, lo] = v.to_be_bytes();
    hi == lo && (hi & 0x0f) == 0x0a
}

#[derive(Debug)]
struct ParsedClientHello {
    record_version: u16,
    client_version: u16,
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_methods: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

fn parse_tls_client_hello_record(wire: &[u8]) -> ParsedClientHello {
    assert!(wire.len() > 48, "short TLS record: {}", wire.len());
    assert_eq!(wire[0], 0x16, "expected Handshake content_type (0x16)");
    let record_version = u16::from_be_bytes([wire[1], wire[2]]);
    let record_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    assert_eq!(
        5 + record_len,
        wire.len(),
        "single coalesced ClientHello TLS record expected"
    );

    let hs = &wire[5..];
    assert_eq!(hs[0], 0x01, "expected ClientHello (0x01)");
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    assert_eq!(4 + hs_len, hs.len());

    let mut pos = 4;
    let client_version = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    pos += 2 + 32; // version + random
    let sid_len = usize::from(hs[pos]);
    pos += 1;
    let session_id = hs[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let cs_bytes = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos += 2;
    assert_eq!(cs_bytes % 2, 0);
    let mut cipher_suites = Vec::with_capacity(cs_bytes / 2);
    for chunk in hs[pos..pos + cs_bytes].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += cs_bytes;

    let comp_len = usize::from(hs[pos]);
    pos += 1;
    let compression_methods = hs[pos..pos + comp_len].to_vec();
    pos += comp_len;

    let ext_total = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos += 2;
    assert_eq!(pos + ext_total, hs.len());

    let mut extensions = Vec::new();
    let end = pos + ext_total;
    while pos < end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
        pos += 4;
        extensions.push((ext_type, hs[pos..pos + ext_len].to_vec()));
        pos += ext_len;
    }

    ParsedClientHello {
        record_version,
        client_version,
        session_id,
        cipher_suites,
        compression_methods,
        extensions,
    }
}

#[test]
fn tcp_h2_client_hello_matches_chrome_fingerprint_and_shuffles_extensions() -> Result<()> {
    use std::collections::HashSet;

    let cfg = crate::tls::build_tcp_client_config(&ClientTls::default())?;

    let expected_ciphers: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let expected_middle_set: HashSet<u16> = [
        0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023, 0x002b,
        0x002d, 0x0033, 0x44cd, 0xca34, 0xfe0d, 0xff01,
    ]
    .into_iter()
    .collect();

    let mut seen_middle_orders = HashSet::new();

    for _ in 0..8 {
        let sni = rustls::pki_types::ServerName::try_from("localhost")?;
        let mut conn = rustls::ClientConnection::new(Arc::clone(&cfg), sni)?;
        let mut wire = Vec::new();
        conn.write_tls(&mut wire)?;

        let ch = parse_tls_client_hello_record(&wire);
        assert_eq!(ch.record_version, 0x0301);
        assert_eq!(ch.client_version, 0x0303);
        assert_eq!(ch.session_id.len(), 32);
        assert!(ch.session_id.iter().any(|&b| b != 0));
        assert_eq!(ch.compression_methods, vec![0x00]);

        assert_eq!(ch.cipher_suites.len(), 16);
        assert!(is_rfc8701_grease(ch.cipher_suites[0]));
        assert_eq!(&ch.cipher_suites[1..], &expected_ciphers);

        assert_eq!(ch.extensions.len(), 19);
        let (first_type, first_body) = &ch.extensions[0];
        let (last_type, last_body) = &ch.extensions[18];
        assert!(is_rfc8701_grease(*first_type));
        assert!(first_body.is_empty());
        assert!(is_rfc8701_grease(*last_type));
        assert_ne!(first_type, last_type);
        assert_eq!(last_body.as_slice(), &[0x00]);

        let middle: Vec<u16> = ch.extensions[1..18].iter().map(|(t, _)| *t).collect();
        let middle_set: HashSet<u16> = middle.iter().copied().collect();
        assert_eq!(middle_set, expected_middle_set);
        seen_middle_orders.insert(middle);

        let ext_map: BTreeMap<u16, &[u8]> = ch
            .extensions
            .iter()
            .map(|(t, b)| (*t, b.as_slice()))
            .collect();

        // ALPN: ["h2", "http/1.1"] and ALPS (0x44cd): ["h2"]
        assert_eq!(ext_map[&0x0010], b"\x00\x0c\x02h2\x08http/1.1");
        assert_eq!(ext_map[&0x44cd], b"\x00\x03\x02h2");
        // Brotli cert compression, OCSP status_request, renegotiation_info, EMS, SCT, ticket, PSK modes
        assert_eq!(ext_map[&0x001b], &[0x02, 0x00, 0x02]);
        assert_eq!(ext_map[&0x0005], &[0x01, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(ext_map[&0xff01], &[0x00]);
        assert_eq!(ext_map[&0x000b], &[0x01, 0x00]);
        assert!(ext_map[&0x0017].is_empty());
        assert!(ext_map[&0x0012].is_empty());
        assert!(ext_map[&0x0023].is_empty());
        assert_eq!(ext_map[&0x002d], &[0x01, 0x01]);

        // supported_versions: [GREASE_ver, TLS 1.3 (0x0304), TLS 1.2 (0x0303)]
        let sv = ext_map[&0x002b];
        assert_eq!(sv.len(), 7);
        assert_eq!(sv[0], 6);
        assert!(is_rfc8701_grease(u16::from_be_bytes([sv[1], sv[2]])));
        assert_eq!(&sv[3..], &[0x03, 0x04, 0x03, 0x03]);

        // supported_groups & key_share share the same GREASE group at index 0 + X25519MLKEM768 + X25519
        let sg = ext_map[&0x000a];
        assert_eq!(sg.len(), 12);
        assert_eq!(u16::from_be_bytes([sg[0], sg[1]]), 10);
        let grease_grp = u16::from_be_bytes([sg[2], sg[3]]);
        assert!(is_rfc8701_grease(grease_grp));
        assert_eq!(&sg[4..], &[0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);

        let ks = ext_map[&0x0033];
        assert_eq!(ks.len(), 2 + (4 + 1) + (4 + 1216) + (4 + 32));
        assert_eq!(u16::from_be_bytes([ks[2], ks[3]]), grease_grp);
        assert_eq!(&ks[4..7], &[0x00, 0x01, 0x00]);
        assert_eq!(u16::from_be_bytes([ks[7], ks[8]]), 0x11ec);
        assert_eq!(u16::from_be_bytes([ks[9], ks[10]]), 1216);
        let x25519_off = 7 + 4 + 1216;
        assert_eq!(
            u16::from_be_bytes([ks[x25519_off], ks[x25519_off + 1]]),
            0x001d
        );
        assert_eq!(
            u16::from_be_bytes([ks[x25519_off + 2], ks[x25519_off + 3]]),
            32
        );

        // signature_algorithms: [GREASE_sig, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, ...]
        let sa = ext_map[&0x000d];
        assert_eq!(sa.len(), 26);
        assert_eq!(u16::from_be_bytes([sa[0], sa[1]]), 24);
        assert!(is_rfc8701_grease(u16::from_be_bytes([sa[2], sa[3]])));
        assert_eq!(
            &sa[4..],
            &[
                0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
            ]
        );

        // trust_anchors (186B) & GREASE ECH (186/218/250/282B)
        assert_eq!(ext_map[&0xca34], &calibox_chrome_quic::TRUST_ANCHORS_BODY);
        assert!(matches!(ext_map[&0xfe0d].len(), 186 | 218 | 250 | 282));
    }

    assert!(
        seen_middle_orders.len() >= 2,
        "Chrome middle extensions must be randomly permuted across handshakes"
    );

    // IP-literal target omits `0x0000` SNI per RFC 6066 while preserving trailing GREASE.
    let ip_sni = rustls::pki_types::ServerName::try_from("127.0.0.1")?;
    let mut ip_conn = rustls::ClientConnection::new(cfg, ip_sni)?;
    let mut ip_wire = Vec::new();
    ip_conn.write_tls(&mut ip_wire)?;
    let ip_ch = parse_tls_client_hello_record(&ip_wire);
    assert_eq!(ip_ch.extensions.len(), 18);
    assert!(is_rfc8701_grease(ip_ch.extensions[0].0));
    assert!(is_rfc8701_grease(ip_ch.extensions[17].0));
    assert_eq!(ip_ch.extensions[17].1.as_slice(), &[0x00]);
    assert!(!ip_ch.extensions.iter().any(|(t, _)| *t == 0x0000));

    Ok(())
}

#[tokio::test]
async fn tcp_h2_preface_sends_chrome_settings_and_window_update() -> Result<()> {
    let (cert_pem, key_pem) = generate_test_cert();
    let server_tls =
        crate::tls::build_tcp_server_config(&make_server_tls(&cert_pem, &key_pem), None)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let inspect_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).await?;
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // Frame 1: SETTINGS (type = 0x04, flags = 0x00, stream_id = 0)
        let mut fh = [0u8; 9];
        tls.read_exact(&mut fh).await?;
        let len = (usize::from(fh[0]) << 16) | (usize::from(fh[1]) << 8) | usize::from(fh[2]);
        assert_eq!(fh[3], 0x04);
        assert_eq!(fh[4], 0x00);
        assert_eq!(&fh[5..9], &[0, 0, 0, 0]);
        let mut payload = vec![0u8; len];
        tls.read_exact(&mut payload).await?;
        let mut settings = Vec::new();
        for entry in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            settings.push((id, val));
        }

        // Frame 2: WINDOW_UPDATE (type = 0x08, flags = 0x00, stream_id = 0)
        tls.read_exact(&mut fh).await?;
        let wu_len = (usize::from(fh[0]) << 16) | (usize::from(fh[1]) << 8) | usize::from(fh[2]);
        assert_eq!(wu_len, 4);
        assert_eq!(fh[3], 0x08);
        assert_eq!(&fh[5..9], &[0, 0, 0, 0]);
        let mut wu_buf = [0u8; 4];
        tls.read_exact(&mut wu_buf).await?;
        let wu_inc = u32::from_be_bytes(wu_buf) & 0x7fff_ffff;
        Ok::<_, anyhow::Error>((settings, wu_inc))
    });

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": addr.port(),
        "username": "alice",
        "password": "secret",
        "tls": {
            "server-name": "localhost",
            "ca": [cert_pem],
        }
    }))?;
    let outbound = Outbound::new(proxy)?;
    let _ = outbound
        .connect(Flow {
            target: Target {
                host: Host::Domain("example.com".to_owned()),
                port: 80,
            },
            origin: Origin::internal("test"),
        })
        .await;

    let (settings, wu_inc) = inspect_task.await??;
    assert_eq!(
        settings,
        vec![(1, 65_536), (2, 0), (4, 6 * 1024 * 1024), (6, 262_144),]
    );
    assert_eq!(wu_inc, 15 * 1024 * 1024 - 65_535);
    Ok(())
}

#[tokio::test]
async fn fallback_for_alpn_negotiates_unknown_alpn_and_ignores_h2_http11() -> Result<()> {
    use tokio_rustls::rustls as tcp_rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject as _;

    // Local TCP fallback server for custom ALPN "foo".
    let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = fb_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(b"FOO-FB:").await;
                    let _ = sock.write_all(&buf[..n]).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let (cert_pem, key_pem) = generate_test_cert();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "username": "alice", "password": "secret" }],
        "network": "tcp",
        "tls": {
            "certs": [{
                "cert": [cert_pem],
                "key": [key_pem]
            }]
        },
        "masquerade": {
            "type": "string",
            "status-code": 200,
            "content": "decoy-home"
        },
        "fallback-for-alpn": {
            "foo": fb_addr.to_string(),
            "h2": "127.0.0.1:1",
            "http/1.1": "127.0.0.1:1"
        }
    }))?;
    inbound.check()?;

    let server_task = tokio::spawn(prepare_with_listener(
        listener,
        "naive-alpn".to_owned(),
        inbound,
        Arc::new(LocalDirectHandler),
    )?);

    let build_connector = |alpns: &[&[u8]]| -> Result<tokio_rustls::TlsConnector> {
        let mut roots = tcp_rustls::RootCertStore::empty();
        for cert in tcp_rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
            roots.add(cert?)?;
        }
        let provider = Arc::new(tcp_rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = tcp_rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
        Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
    };

    // 1. Client offers ONLY unknown ALPN `["foo"]`: must negotiate `"foo"` and forward decrypted bytes.
    let foo_conn = build_connector(&[b"foo"])?;
    let sni = tcp_rustls::pki_types::ServerName::try_from("localhost")?;
    let mut tls_foo = foo_conn
        .connect(sni.clone(), TcpStream::connect(addr).await?)
        .await?;
    assert_eq!(tls_foo.get_ref().1.alpn_protocol(), Some(b"foo".as_slice()));
    tls_foo.write_all(b"ping-custom").await?;
    tls_foo.flush().await?;
    let mut reply = Vec::new();
    tls_foo.read_to_end(&mut reply).await?;
    assert_eq!(reply, b"FOO-FB:ping-custom");

    // 2. Client offers `["foo", "h2"]`: server prefers `"h2"` and ignores `"h2"` entry in fallback-for-alpn.
    let both_conn = build_connector(&[b"foo", b"h2"])?;
    let tls_h2 = both_conn
        .connect(sni.clone(), TcpStream::connect(addr).await?)
        .await?;
    assert_eq!(tls_h2.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut h2_req, h2_driver) = h2::client::handshake(tls_h2).await?;
    tokio::spawn(h2_driver);
    let get_req = http::Request::builder()
        .method(Method::GET)
        .uri("https://localhost/")
        .body(())?;
    let (resp_fut, _) = h2_req.send_request(get_req, true)?;
    let resp = resp_fut.await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Client offers ONLY unconfigured ALPN `["bar"]`: must still fail TLS ALPN negotiation.
    let bar_conn = build_connector(&[b"bar"])?;
    assert!(
        bar_conn
            .connect(sni, TcpStream::connect(addr).await?)
            .await
            .is_err(),
        "unconfigured ALPN must be rejected during TLS handshake"
    );

    server_task.abort();
    Ok(())
}

#[test]
fn strict_config_validation_for_users_passwords_status_concurrency_and_net_opts() {
    // 1. Duplicate usernames in inbound.users must be rejected even when passwords differ.
    let dup_users: Inbound = serde_json::from_value(serde_json::json!({
        "users": [
            { "username": "alice", "password": "pw1" },
            { "username": "alice", "password": "pw2" }
        ]
    }))
    .unwrap();
    assert!(dup_users.check().is_err());

    // 2. Missing or empty password must be rejected on inbound and outbound.
    assert!(
        serde_json::from_value::<Inbound>(serde_json::json!({
            "users": [{ "username": "alice" }]
        }))
        .is_err(),
        "missing password on inbound user must fail deserialization"
    );
    let empty_in_pw: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "username": "alice", "password": "" }]
    }))
    .unwrap();
    assert!(empty_in_pw.check().is_err());

    assert!(
        serde_json::from_value::<Proxy>(serde_json::json!({
            "server": "example.com",
            "port": 443,
            "auth": { "username": "alice" }
        }))
        .is_err(),
        "missing password in outbound auth object must fail deserialization"
    );
    for bad_out in [
        serde_json::json!({ "server": "example.com", "port": 443, "username": "alice" }),
        serde_json::json!({ "server": "example.com", "port": 443, "username": "alice", "password": "" }),
        serde_json::json!({ "server": "example.com", "port": 443, "username": "", "password": "pw" }),
        serde_json::json!({ "server": "example.com", "port": 443, "password": "pw" }),
    ] {
        let p: Proxy = serde_json::from_value(bad_out.clone()).unwrap();
        assert!(p.check().is_err(), "expected error for {bad_out}");
    }

    // 3. masquerade.status-code must be in 200..=599 and != 407.
    for bad_code in [0u16, 99, 100, 101, 199, 407, 600, 999] {
        let m: Masquerade = serde_json::from_value(serde_json::json!({
            "type": "string",
            "status-code": bad_code,
            "content": "x"
        }))
        .unwrap();
        assert!(
            crate::masquerade::DecoySite::validate(&m).is_err(),
            "status-code {bad_code} must be rejected"
        );
    }
    for ok_code in [200u16, 204, 301, 403, 404, 503, 599] {
        let m: Masquerade = serde_json::from_value(serde_json::json!({
            "type": "string",
            "status-code": ok_code,
            "content": "x"
        }))
        .unwrap();
        crate::masquerade::DecoySite::validate(&m)
            .unwrap_or_else(|e| panic!("status-code {ok_code} should pass: {e}"));
    }

    // 4. insecure-concurrency defaults to 1 when omitted, and rejects 0 or > 64.
    let default_proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "example.com",
        "port": 443
    }))
    .unwrap();
    assert_eq!(default_proxy.insecure_concurrency, 1);
    default_proxy.check().unwrap();

    for bad_conc in [0usize, 65] {
        let p: Proxy = serde_json::from_value(serde_json::json!({
            "server": "example.com",
            "port": 443,
            "insecure-concurrency": bad_conc
        }))
        .unwrap();
        assert!(p.check().is_err(), "concurrency {bad_conc} must fail");
    }

    // 5. tfo (boolean | 'auto'), happy-eyeballs subfields, and tcp-congestion object schema.
    for tfo_val in [
        serde_json::json!(false),
        serde_json::json!(true),
        serde_json::json!("auto"),
    ] {
        let p: Proxy = serde_json::from_value(serde_json::json!({
            "server": "example.com",
            "port": 443,
            "tfo": tfo_val,
            "happy-eyeballs": {
                "enable": true,
                "try-delay-ms": 200,
                "ipver-prefer": "ipv6",
                "interleave": 2,
                "max-concurrent-try": 6
            },
            "tcp-congestion": {
                "algorithm": "bbr",
                "prefer": "kernel",
                "bbr-profile": "aggressive"
            }
        }))
        .unwrap();
        p.check().unwrap();
    }
    for bad_tfo in ["on", "off"] {
        assert!(
            serde_json::from_value::<Proxy>(serde_json::json!({
                "server": "example.com",
                "port": 443,
                "tfo": bad_tfo
            }))
            .is_err()
        );
    }
}

#[tokio::test]
async fn probe_resistance_false_returns_407_on_connect_and_decoy_on_get() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "username": "bob", "password": "secret" }],
        "probe-resistance": false,
        "masquerade": {
            "type": "string",
            "status-code": 200,
            "content": "public-page"
        }
    }))?;
    inbound.check()?;
    let server = tokio::spawn(prepare_with_listener(
        listener,
        "naive-no-pr".to_owned(),
        inbound,
        Arc::new(LocalDirectHandler),
    )?);

    let (mut requests, conn) = h2::client::handshake(TcpStream::connect(addr).await?).await?;
    tokio::spawn(conn);

    // Unauthenticated CONNECT with probe-resistance: false -> 407 + Proxy-Authenticate.
    let connect_req = http::Request::builder()
        .method(Method::CONNECT)
        .uri("127.0.0.1:80")
        .body(())?;
    let (resp, _open): (_, h2::SendStream<bytes::Bytes>) =
        requests.send_request(connect_req, false)?;
    let resp = resp.await?;
    assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert!(resp.headers().contains_key("proxy-authenticate"));

    // Regular GET / still serves masquerade decoy page.
    let get_req = http::Request::builder()
        .method(Method::GET)
        .uri("http://localhost/")
        .body(())?;
    let (get_resp, _) = requests.send_request(get_req, true)?;
    let get_resp = get_resp.await?;
    assert_eq!(get_resp.status(), StatusCode::OK);

    server.abort();
    Ok(())
}
