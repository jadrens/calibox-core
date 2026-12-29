//! End-to-end test validating YAML config -> `calibox_inbound::Listener` -> `calibox_outbound::build`
//! for the experimental `type: tsubasa` protocol.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Origin, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct DirectTcp;

#[async_trait]
impl Handler for DirectTcp {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = flow.target.to_string();
        Ok(Box::new(TcpStream::connect(&addr).await?))
    }
}

#[tokio::test]
async fn tsubasa_yaml_inbound_outbound_tcp_echo() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let listen_addr = {
        let mut found = None;
        let base = std::process::id().wrapping_mul(131) % 22_000;
        for off in 0..22_000u32 {
            let port = 10_000 + ((base + off) % 22_000) as u16;
            if let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
                found = Some(sock.local_addr().unwrap());
                break;
            }
        }
        found.expect("find free UDP port")
    };

    let yaml = format!(
        r#"
inbounds:
  - name: tsubasa-in
    type: tsubasa
    listen: "{listen_addr}"
    password: "yaml-e2e-test-password"
    obfs: true
outbounds:
  - name: tsubasa-out
    type: tsubasa
    server: 127.0.0.1
    port: {port}
    password: "yaml-e2e-test-password"
    obfs: true
route:
  - MATCH,tsubasa-out
"#,
        port = listen_addr.port(),
    );

    let cfg = calibox_config::Config::parse(std::path::Path::new("tsubasa_e2e.yaml"), &yaml)
        .expect("parse yaml");
    cfg.validate().expect("validate config");
    assert!(cfg.outbounds[0].runs_over_udp());
    assert!(cfg.outbounds[0].udp_enabled());
    assert!(cfg.outbounds[0].has_transport_or_protocol_encryption());

    let listener = calibox_inbound::Listener::new(&cfg.inbounds[0]).expect("inbound new");
    let srv_fut = listener
        .start(Arc::new(DirectTcp))
        .await
        .expect("inbound start");
    let srv_task = tokio::spawn(srv_fut);

    let outbound = calibox_outbound::build(&cfg.outbounds[0]).expect("outbound build");

    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 73) & 0xFF) as u8).collect();
    let flow = Flow::new(
        echo_addr,
        Origin::new("test", "127.0.0.1:10000".parse().unwrap()),
    );

    let echoed = tokio::time::timeout(Duration::from_secs(15), async {
        let mut s = outbound.connect(flow).await.expect("connect");
        s.write_all(&payload).await.expect("write_all");
        s.shutdown().await.expect("shutdown");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read_to_end");
        out
    })
    .await
    .expect("e2e timed out");

    assert_eq!(echoed, payload);

    srv_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn tsubasa_yaml_quic_look_rich_config_e2e() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let listen_addr = {
        let mut found = None;
        let base = std::process::id().wrapping_mul(197) % 22_000;
        for off in 0..22_000u32 {
            let port = 10_000 + ((base + off) % 22_000) as u16;
            if let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
                found = Some(sock.local_addr().unwrap());
                break;
            }
        }
        found.expect("find free UDP port")
    };

    let yaml = format!(
        r#"
inbounds:
  - name: tsubasa-quic-in
    type: tsubasa
    listen: "{listen_addr}"
    password: "yaml-quic-e2e-password"
    look: quic
    pq: true
    max-rate: "100M"
    keepalive: 15
    send-buffer: 1048576
    max-streams: 128
outbounds:
  - name: tsubasa-quic-out
    type: tsubasa
    server: 127.0.0.1
    port: {port}
    password: "yaml-quic-e2e-password"
    look: quic
    look-name: www.example.com
    pq: true
    max-rate: "100M"
    keepalive: 15
    send-buffer: 1048576
    max-streams: 128
route:
  - MATCH,tsubasa-quic-out
"#,
        port = listen_addr.port(),
    );

    let cfg = calibox_config::Config::parse(std::path::Path::new("tsubasa_quic.yaml"), &yaml)
        .expect("parse yaml");
    cfg.validate().expect("validate config");

    let listener = calibox_inbound::Listener::new(&cfg.inbounds[0]).expect("inbound new");
    let srv_fut = listener
        .start(Arc::new(DirectTcp))
        .await
        .expect("inbound start");
    let srv_task = tokio::spawn(srv_fut);

    let outbound = calibox_outbound::build(&cfg.outbounds[0]).expect("outbound build");

    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 41) & 0xFF) as u8).collect();
    let flow = Flow::new(
        echo_addr,
        Origin::new("test", "127.0.0.1:10001".parse().unwrap()),
    );

    let echoed = tokio::time::timeout(Duration::from_secs(15), async {
        let mut s = outbound.connect(flow).await.expect("connect");
        s.write_all(&payload).await.expect("write_all");
        s.shutdown().await.expect("shutdown");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read_to_end");
        out
    })
    .await
    .expect("quic e2e timed out");

    assert_eq!(echoed, payload);

    srv_task.abort();
    echo_task.abort();
}

const TEST_TIMEOUT: Duration = Duration::from_secs(25);
const PORT_RELEASE_DEADLINE: Duration = Duration::from_secs(3);
const PORT_RELEASE_POLL: Duration = Duration::from_millis(10);
// Spans hundreds of 1250 B QUIC datagrams and multiple H2 flow-control windows.
const LARGE_GET_RESPONSE_BYTES: usize = 384 * 1024;
const STREAMING_POST_BYTES: usize = 128 * 1024;
const POST_CHUNK_BYTES: usize = 16 * 1024;

fn find_free_udp_addr(seed: u32) -> std::net::SocketAddr {
    let base = std::process::id().wrapping_mul(seed) % 22_000;
    for off in 0..22_000u32 {
        let port = 10_000 + ((base + off) % 22_000) as u16;
        if let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return sock.local_addr().unwrap();
        }
    }
    panic!("find free UDP port");
}

async fn start_tcp_echo() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if s.read_to_end(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    (echo_addr, task)
}

async fn start_http1_origin(
    large_get_len: usize,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use bytes::Bytes;
    use http::{Method, Request, Response};
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let method = req.method().clone();
                        let uri = req.uri().to_string();
                        let path = req.uri().path().to_owned();
                        let host = req
                            .headers()
                            .get(http::header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let mut out = if method == Method::GET && path == "/large.bin" {
                            let head = format!("GET {uri}|{host}|");
                            let mut v = Vec::with_capacity(head.len() + large_get_len);
                            v.extend_from_slice(head.as_bytes());
                            v.extend((0..large_get_len).map(|i| (i % 251) as u8));
                            v
                        } else {
                            let head = format!("{method} {uri}|{host}|{}|", body.len());
                            let mut v = Vec::with_capacity(head.len() + body.len());
                            v.extend_from_slice(head.as_bytes());
                            v.extend_from_slice(&body);
                            v
                        };
                        out.shrink_to_fit();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(out))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, hits, task)
}

async fn verify_h3_http_target(
    addr: std::net::SocketAddr,
    server_name: &str,
    expected_host: &str,
    cert_der_bytes: &[u8],
    large_get_len: usize,
) {
    use bytes::{Buf, Bytes};
    use http::{Request, StatusCode};

    let mut roots = shaped_rustls::RootCertStore::empty();
    roots
        .add(shaped_rustls::pki_types::CertificateDer::from(
            cert_der_bytes.to_vec(),
        ))
        .unwrap();
    let mut h3_tls = shaped_rustls::ClientConfig::builder_with_provider(Arc::new(
        shaped_rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&shaped_rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    let h3_crypto = xray_quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls).unwrap();
    let bind_ip = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut h3_ep = xray_quinn::Endpoint::client(bind_ip.parse().unwrap()).unwrap();
    h3_ep.set_default_client_config(xray_quinn::ClientConfig::new(Arc::new(h3_crypto)));

    let qconn = tokio::time::timeout(TEST_TIMEOUT, h3_ep.connect(addr, server_name).unwrap())
        .await
        .expect("h3 connect timeout")
        .expect("h3 connect failed");
    let qconn_close = qconn.clone();
    let (mut h3_driver, mut h3_sender) =
        xray_h3::client::new(xray_h3_quinn::Connection::new(qconn))
            .await
            .expect("h3 handshake");
    let drv_task = tokio::spawn(async move {
        let _ = h3_driver.wait_idle().await;
    });

    // 1. Large GET response body.
    let mut get_stream = h3_sender
        .send_request(
            Request::get(format!("https://{server_name}/large.bin?from=h3"))
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    get_stream.finish().await.unwrap();
    let get_resp = tokio::time::timeout(TEST_TIMEOUT, get_stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let mut get_bytes = Vec::new();
    while let Some(mut chunk) = tokio::time::timeout(TEST_TIMEOUT, get_stream.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        get_bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let expected_get_head = format!("GET /large.bin?from=h3|{expected_host}|");
    assert!(get_bytes.starts_with(expected_get_head.as_bytes()));
    let body_part = &get_bytes[expected_get_head.len()..];
    assert_eq!(body_part.len(), large_get_len);
    assert!(
        body_part
            .iter()
            .enumerate()
            .all(|(i, &b)| b == (i % 251) as u8)
    );

    // 2. Streaming POST request.
    let post_data: Vec<u8> = (0..STREAMING_POST_BYTES)
        .map(|i| ((i * 29) & 0xff) as u8)
        .collect();
    let mut post_stream = h3_sender
        .send_request(
            Request::post(format!("https://{server_name}/submit"))
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    for part in post_data.chunks(POST_CHUNK_BYTES) {
        post_stream
            .send_data(Bytes::copy_from_slice(part))
            .await
            .unwrap();
    }
    post_stream.finish().await.unwrap();
    let post_resp = tokio::time::timeout(TEST_TIMEOUT, post_stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let mut post_echo = Vec::new();
    while let Some(mut chunk) = tokio::time::timeout(TEST_TIMEOUT, post_stream.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        post_echo.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let expected_post_head = format!("POST /submit|{expected_host}|{}|", post_data.len());
    assert!(post_echo.starts_with(expected_post_head.as_bytes()));
    assert_eq!(&post_echo[expected_post_head.len()..], &post_data[..]);

    drop(h3_sender);
    qconn_close.close(0u32.into(), b"done");
    drv_task.abort();
    drop(h3_ep);
}

async fn wait_udp_port_released(addr: std::net::SocketAddr) {
    let deadline = tokio::time::Instant::now() + PORT_RELEASE_DEADLINE;
    loop {
        if std::net::UdpSocket::bind(addr).is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "UDP port {addr} was not released after stopping inbound"
        );
        tokio::time::sleep(PORT_RELEASE_POLL).await;
    }
}

#[test]
fn http_target_listener_and_outbound_reject_invalid_configs() {
    let cert = rcgen::generate_simple_self_signed(vec!["cover.example".to_owned()]).unwrap();
    let indent_lines = |pem: &str, spaces: usize| {
        let pad = " ".repeat(spaces);
        pem.lines()
            .map(|l| format!("{pad}- \"{l}\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let cert_pem_8 = indent_lines(&cert.cert.pem(), 8);
    let key_pem_8 = indent_lines(&cert.key_pair.serialize_pem(), 8);
    let cert_pem_12 = indent_lines(&cert.cert.pem(), 12);
    let key_pem_12 = indent_lines(&cert.key_pair.serialize_pem(), 12);

    // 1. tsubasa `look: none` + `http-target`.
    let bad_none_yaml = format!(
        r#"
inbounds:
  - name: ts-bad-none
    type: tsubasa
    listen: 127.0.0.1:24431
    password: secret
    look: none
    http-target:
      dest: 127.0.0.1:8080
      cert:
{cert_pem_8}
      key:
{key_pem_8}
outbounds:
  - name: direct
    type: direct
route:
  - MATCH,direct
"#
    );
    let bad_none = calibox_config::Config::parse_unvalidated(
        std::path::Path::new("bad_none.yaml"),
        &bad_none_yaml,
    )
    .unwrap();
    assert!(bad_none.validate().is_err());
    assert!(calibox_inbound::Listener::new(&bad_none.inbounds[0]).is_err());

    // 2. tsubasa `look-site` + `http-target` mutual exclusion.
    let bad_both_yaml = format!(
        r#"
inbounds:
  - name: ts-bad-both
    type: tsubasa
    listen: 127.0.0.1:24432
    password: secret
    look: quic
    look-site: 127.0.0.1:8443
    http-target:
      dest: 127.0.0.1:8080
      cert:
{cert_pem_8}
      key:
{key_pem_8}
outbounds:
  - name: direct
    type: direct
route:
  - MATCH,direct
"#
    );
    let bad_both = calibox_config::Config::parse_unvalidated(
        std::path::Path::new("bad_both.yaml"),
        &bad_both_yaml,
    )
    .unwrap();
    assert!(bad_both.validate().is_err());
    assert!(calibox_inbound::Listener::new(&bad_both.inbounds[0]).is_err());

    // 3. tsubasa missing certificate file on disk gives descriptive error on `Listener::new`.
    let missing_file_yaml = r#"
inbounds:
  - name: ts-missing-cert
    type: tsubasa
    listen: 127.0.0.1:24433
    password: secret
    look: quic
    http-target:
      dest: 127.0.0.1:8080
      cert-file: ./does-not-exist.crt
      key-file: ./does-not-exist.key
outbounds:
  - name: direct
    type: direct
route:
  - MATCH,direct
"#;
    let missing_file = calibox_config::Config::parse(
        std::path::Path::new("/tmp/missing_cert.yaml"),
        missing_file_yaml,
    )
    .unwrap();
    let err = match calibox_inbound::Listener::new(&missing_file.inbounds[0]) {
        Ok(_) => panic!("missing certificate file must fail"),
        Err(err) => format!("{err:#}"),
    };
    assert!(err.contains("http-target"), "unexpected error: {err}");

    // 4. Outbound `adtp-udp-quic` misusing `http-target`.
    let bad_client_yaml = format!(
        r#"
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:24430
outbounds:
  - name: vless-client-bad
    type: vless
    server: 127.0.0.1
    port: 24434
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        psk: "0101010101010101010101010101010101010101010101010101010101010101"
        sni: cover.example
        http-target:
          dest: 127.0.0.1:8080
          cert:
{cert_pem_12}
          key:
{key_pem_12}
route:
  - MATCH,vless-client-bad
"#
    );
    let bad_client = calibox_config::Config::parse_unvalidated(
        std::path::Path::new("bad_client.yaml"),
        &bad_client_yaml,
    )
    .unwrap();
    let val_err = format!("{:#}", bad_client.validate().unwrap_err());
    assert!(
        val_err.contains("http-target"),
        "unexpected validate error: {val_err}"
    );
    let build_err = match calibox_outbound::build(&bad_client.outbounds[0]) {
        Ok(_) => panic!("outbound http-target must be rejected"),
        Err(err) => format!("{err:#}"),
    };
    assert!(
        build_err.contains("http-target"),
        "unexpected outbound build error: {build_err}"
    );
}

#[tokio::test]
async fn tsubasa_quic_http_target_h3_and_client_coexist_and_reload_cert() {
    let (echo_addr, echo_task) = start_tcp_echo().await;
    let (origin_addr, origin_hits, origin_task) =
        start_http1_origin(LARGE_GET_RESPONSE_BYTES).await;

    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cover.crt");
    let key_path = dir.path().join("cover.key");
    let cfg_path = dir.path().join("config.yaml");

    let cert_v1 =
        rcgen::generate_simple_self_signed(vec!["v1.own-cover.example".to_owned()]).unwrap();
    std::fs::write(&cert_path, cert_v1.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_v1.key_pair.serialize_pem()).unwrap();

    let listen_addr = find_free_udp_addr(239);
    let yaml = format!(
        r#"
inbounds:
  - name: tsubasa-own-cover-in
    type: tsubasa
    listen: "{listen_addr}"
    password: "tsubasa-own-cover-password"
    look: quic
    http-target:
      dest: "{origin_addr}"
      host: "plain-origin.local"
      cert-file: ./cover.crt
      key-file: ./cover.key
outbounds:
  - name: tsubasa-own-cover-out
    type: tsubasa
    server: 127.0.0.1
    port: {port}
    password: "tsubasa-own-cover-password"
    look: quic
    look-name: v1.own-cover.example
route:
  - MATCH,tsubasa-own-cover-out
"#,
        port = listen_addr.port(),
    );

    let cfg = calibox_config::Config::parse(&cfg_path, &yaml).expect("parse yaml");
    cfg.validate().expect("validate config");

    let listener = calibox_inbound::Listener::new(&cfg.inbounds[0]).expect("inbound new");
    let srv_fut = listener
        .start(Arc::new(DirectTcp))
        .await
        .expect("inbound start");
    let srv_task = tokio::spawn(srv_fut);

    // 1. Real HTTP/3 stranger reaches the HTTP/1.1 origin with our certificate (GET + POST).
    verify_h3_http_target(
        listen_addr,
        "v1.own-cover.example",
        "plain-origin.local",
        cert_v1.cert.der().as_ref(),
        LARGE_GET_RESPONSE_BYTES,
    )
    .await;
    assert_eq!(origin_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 2. Genuine tsubasa client connects and transfers data on the exact same port.
    let outbound = calibox_outbound::build(&cfg.outbounds[0]).expect("outbound build");
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 53) & 0xff) as u8).collect();
    let flow = Flow::new(
        echo_addr,
        Origin::new("test", "127.0.0.1:10010".parse().unwrap()),
    );
    let echoed = tokio::time::timeout(TEST_TIMEOUT, async {
        let mut s = outbound.connect(flow).await.expect("connect");
        s.write_all(&payload).await.expect("write_all");
        s.shutdown().await.expect("shutdown");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read_to_end");
        out
    })
    .await
    .expect("tsubasa echo timed out");
    assert_eq!(echoed, payload);

    // 3. Stopping the inbound releases the port.
    srv_task.abort();
    let _ = srv_task.await;
    wait_udp_port_released(listen_addr).await;

    // 4. Updating `cert-file`/`key-file` on disk and rebuilding the inbound serves the new cert.
    let cert_v2 =
        rcgen::generate_simple_self_signed(vec!["v2.own-cover.example".to_owned()]).unwrap();
    std::fs::write(&cert_path, cert_v2.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_v2.key_pair.serialize_pem()).unwrap();

    let listener2 = calibox_inbound::Listener::new(&cfg.inbounds[0]).expect("reloaded inbound new");
    let srv_fut2 = listener2
        .start(Arc::new(DirectTcp))
        .await
        .expect("reloaded inbound start");
    let srv_task2 = tokio::spawn(srv_fut2);

    verify_h3_http_target(
        listen_addr,
        "v2.own-cover.example",
        "plain-origin.local",
        cert_v2.cert.der().as_ref(),
        LARGE_GET_RESPONSE_BYTES,
    )
    .await;

    srv_task2.abort();
    let _ = srv_task2.await;
    wait_udp_port_released(listen_addr).await;

    echo_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn vless_adtp_udp_quic_http_target_yaml_e2e() {
    let (echo_addr, echo_task) = start_tcp_echo().await;
    let (origin_addr, origin_hits, origin_task) =
        start_http1_origin(LARGE_GET_RESPONSE_BYTES).await;

    let cert = rcgen::generate_simple_self_signed(vec!["adtp-cover.example".to_owned()]).unwrap();
    let cert_yaml = cert
        .cert
        .pem()
        .lines()
        .map(|l| format!("            - \"{l}\""))
        .collect::<Vec<_>>()
        .join("\n");
    let key_yaml = cert
        .key_pair
        .serialize_pem()
        .lines()
        .map(|l| format!("            - \"{l}\""))
        .collect::<Vec<_>>()
        .join("\n");

    let listen_addr = find_free_udp_addr(271);
    let yaml = format!(
        r#"
inbounds:
  - name: vless-adtp-quic-in
    type: vless
    listen: "{listen_addr}"
    users:
      - uuid: 22222222-2222-2222-2222-222222222222
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        psks:
          - "4242424242424242424242424242424242424242424242424242424242424242"
        http-target:
          dest: "{origin_addr}"
          host: "vless-origin.local"
          cert:
{cert_yaml}
          key:
{key_yaml}
outbounds:
  - name: vless-adtp-quic-out
    type: vless
    server: 127.0.0.1
    port: {port}
    uuid: 22222222-2222-2222-2222-222222222222
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        psk: "4242424242424242424242424242424242424242424242424242424242424242"
        sni: adtp-cover.example
route:
  - MATCH,vless-adtp-quic-out
"#,
        port = listen_addr.port(),
    );

    let cfg = calibox_config::Config::parse(std::path::Path::new("vless_adtp_quic.yaml"), &yaml)
        .expect("parse yaml");
    cfg.validate().expect("validate config");

    let listener = calibox_inbound::Listener::new(&cfg.inbounds[0]).expect("inbound new");
    let srv_fut = listener
        .start(Arc::new(DirectTcp))
        .await
        .expect("inbound start");
    let srv_task = tokio::spawn(srv_fut);

    // 1. Real HTTP/3 client reaches the HTTP/1.1 origin through the VLESS `adtp-udp-quic` port.
    verify_h3_http_target(
        listen_addr,
        "adtp-cover.example",
        "vless-origin.local",
        cert.cert.der().as_ref(),
        LARGE_GET_RESPONSE_BYTES,
    )
    .await;
    assert_eq!(origin_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 2. Genuine VLESS over `adtp-udp-quic` client works on the exact same port.
    let outbound = calibox_outbound::build(&cfg.outbounds[0]).expect("outbound build");
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 67) & 0xff) as u8).collect();
    let flow = Flow::new(
        echo_addr,
        Origin::new("test", "127.0.0.1:10011".parse().unwrap()),
    );
    let echoed = tokio::time::timeout(TEST_TIMEOUT, async {
        let mut s = outbound.connect(flow).await.expect("connect");
        s.write_all(&payload).await.expect("write_all");
        s.shutdown().await.expect("shutdown");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read_to_end");
        out
    })
    .await
    .expect("vless adtp-udp-quic echo timed out");
    assert_eq!(echoed, payload);

    // 3. Stopping the inbound releases the port.
    drop(outbound);
    srv_task.abort();
    let _ = srv_task.await;
    wait_udp_port_released(listen_addr).await;

    echo_task.abort();
    origin_task.abort();
}

#[cfg(target_os = "linux")]
mod linux_netns {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    const INSIDE_ENV: &str = "CALIBOX_TSUBASA_E2E_NETNS";
    const NETNS_PORT: u16 = 4433;
    const TUN_PACKET_BUF_BYTES: usize = 65_536;

    fn in_ci() -> bool {
        std::env::var_os("CI").is_some_and(|v| {
            let s = v.to_string_lossy();
            let t = s.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        })
    }

    fn run_ip(args: &str) {
        let out = Command::new("ip").args(args.split(' ')).output().unwrap();
        assert!(
            out.status.success(),
            "ip {args}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn open_tun(host: u8) -> File {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            flags: i16,
            pad: [u8; 22],
        }
        let file = File::options()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .unwrap();
        let mut req = IfReq {
            name: *b"path0\0\0\0\0\0\0\0\0\0\0\0",
            flags: (libc::IFF_TUN | libc::IFF_NO_PI) as i16,
            pad: [0; 22],
        };
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) };
        assert_eq!(rc, 0, "TUNSETIFF: {}", std::io::Error::last_os_error());
        run_ip(&format!("addr add 10.77.0.{host}/24 dev path0"));
        run_ip("link set path0 up txqueuelen 2000");
        file
    }

    fn pump_tun(mut from: File, mut to: File) {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; TUN_PACKET_BUF_BYTES];
            while let Ok(n) = from.read(&mut buf) {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }

    fn enter_or_reexec(test_path: &str) -> bool {
        if std::env::var_os(INSIDE_ENV).is_some() {
            run_ip("link set lo up");
            return true;
        }
        let probe = Command::new("unshare")
            .args(["-Urnm", "ip", "link", "set", "lo", "up"])
            .output();
        let ok = probe.as_ref().is_ok_and(|o| o.status.success())
            && std::path::Path::new("/dev/net/tun").exists();
        if !ok {
            assert!(!in_ci(), "{test_path} cannot skip when CI is set");
            let _ = writeln!(
                std::io::stderr(),
                "tsubasa netns: {test_path} skipped (unprivileged user+netns unavailable)"
            );
            return false;
        }
        let status = Command::new("unshare")
            .arg("-Urnm")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", test_path])
            .env(INSIDE_ENV, "1")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{test_path} failed inside namespace");
        false
    }

    async fn verify_tls_h2_http_target(
        addr: std::net::SocketAddr,
        server_name: &str,
        expected_host: &str,
        cert_der_bytes: &[u8],
        large_get_len: usize,
    ) {
        use bytes::Bytes;
        use http::{Request, StatusCode};
        use http_body_util::{BodyExt, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                cert_der_bytes.to_vec(),
            ))
            .unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni =
            tokio_rustls::rustls::pki_types::ServerName::try_from(server_name.to_owned()).unwrap();
        let tls = tokio::time::timeout(TEST_TIMEOUT, connector.connect(sni, tcp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let get_resp = tokio::time::timeout(
            TEST_TIMEOUT,
            sender.send_request(
                Request::get(format!("https://{server_name}/large.bin"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
        let expected_head = format!("GET /large.bin|{expected_host}|");
        assert!(get_bytes.starts_with(expected_head.as_bytes()));
        assert_eq!(get_bytes.len() - expected_head.len(), large_get_len);

        let post_data: Vec<u8> = (0..STREAMING_POST_BYTES)
            .map(|i| ((i * 37) & 0xff) as u8)
            .collect();
        let post_resp = tokio::time::timeout(
            TEST_TIMEOUT,
            sender.send_request(
                Request::post(format!("https://{server_name}/submit"))
                    .body(Full::new(Bytes::from(post_data.clone())))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let post_echo = post_resp.into_body().collect().await.unwrap().to_bytes();
        let expected_post_head = format!("POST /submit|{expected_host}|{}|", post_data.len());
        assert!(post_echo.starts_with(expected_post_head.as_bytes()));
        assert_eq!(&post_echo[expected_post_head.len()..], &post_data[..]);

        drop(sender);
        conn_task.abort();
    }

    #[test]
    fn tsubasa_auto_look_tls_http_target_netns_e2e() {
        if !enter_or_reexec("linux_netns::tsubasa_auto_look_tls_http_target_netns_e2e") {
            return;
        }

        let certified =
            rcgen::generate_simple_self_signed(vec!["own-cover.example".to_owned()]).unwrap();
        let cert_der = certified.cert.der().to_vec();
        let cert_yaml = certified
            .cert
            .pem()
            .lines()
            .map(|l| format!("        - \"{l}\""))
            .collect::<Vec<_>>()
            .join("\n");
        let key_yaml = certified
            .key_pair
            .serialize_pem()
            .lines()
            .map(|l| format!("        - \"{l}\""))
            .collect::<Vec<_>>()
            .join("\n");

        let near = open_tun(1);
        let near_clone = near.try_clone().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<std::net::SocketAddr>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (released_tx, released_rx) = tokio::sync::oneshot::channel::<()>();

        std::thread::spawn(move || {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            run_ip("link set lo up");
            let far = open_tun(2);
            let far_clone = far.try_clone().unwrap();
            pump_tun(near_clone, far_clone);
            pump_tun(far, near);

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (echo_addr, echo_task) = start_tcp_echo().await;
                let (origin_addr, _hits, origin_task) =
                    start_http1_origin(LARGE_GET_RESPONSE_BYTES).await;

                let srv_yaml = format!(
                    r#"
inbounds:
  - name: ts-auto-in
    type: tsubasa
    listen: "0.0.0.0:{NETNS_PORT}"
    password: "tsubasa-netns-auto-password"
    transport: auto
    look: tls
    http-target:
      dest: "{origin_addr}"
      host: "netns-origin.local"
      cert:
{cert_yaml}
      key:
{key_yaml}
outbounds:
  - name: direct
    type: direct
route:
  - MATCH,direct
"#
                );
                let cfg = calibox_config::Config::parse(
                    std::path::Path::new("ts_auto_srv.yaml"),
                    &srv_yaml,
                )
                .unwrap();
                cfg.validate().unwrap();

                let listener = calibox_inbound::Listener::new(&cfg.inbounds[0]).unwrap();
                let srv_fut = listener.start(Arc::new(DirectTcp)).await.unwrap();
                let srv_task = tokio::spawn(srv_fut);

                let _ = ready_tx.send(echo_addr);
                stop_rx.await.unwrap();

                srv_task.abort();
                let _ = srv_task.await;
                echo_task.abort();
                origin_task.abort();

                let listen_sock: std::net::SocketAddr =
                    format!("0.0.0.0:{NETNS_PORT}").parse().unwrap();
                let deadline = tokio::time::Instant::now() + PORT_RELEASE_DEADLINE;
                loop {
                    if std::net::TcpListener::bind(listen_sock).is_ok()
                        && std::net::UdpSocket::bind(listen_sock).is_ok()
                    {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "tsubasa transport:auto TCP/UDP ports were not released"
                    );
                    tokio::time::sleep(PORT_RELEASE_POLL).await;
                }
                let _ = released_tx.send(());
            });
        });

        let client_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        client_rt.block_on(async move {
            let echo_addr = tokio::time::timeout(TEST_TIMEOUT, ready_rx)
                .await
                .unwrap()
                .unwrap();
            let server_addr: std::net::SocketAddr =
                format!("10.77.0.2:{NETNS_PORT}").parse().unwrap();

            // 1. Real TLS 1.3 + HTTP/2 TCP stranger reaches the HTTP origin with our certificate.
            verify_tls_h2_http_target(
                server_addr,
                "own-cover.example",
                "netns-origin.local",
                &cert_der,
                LARGE_GET_RESPONSE_BYTES,
            )
            .await;

            // 2. Real HTTP/3 UDP stranger ALSO reaches the HTTP origin on `transport: auto`.
            verify_h3_http_target(
                server_addr,
                "own-cover.example",
                "netns-origin.local",
                &cert_der,
                LARGE_GET_RESPONSE_BYTES,
            )
            .await;

            // 3. Genuine tsubasa FakeTCP (`look: tls`) and UDP (`look: quic`) clients echo over the same port.
            let cli_yaml = format!(
                r#"
inbounds:
  - name: dummy-socks
    type: socks5
    listen: "127.0.0.1:10800"
outbounds:
  - name: ts-ftcp-out
    type: tsubasa
    server: 10.77.0.2
    port: {NETNS_PORT}
    password: "tsubasa-netns-auto-password"
    transport: faketcp
    look: tls
    look-name: own-cover.example
  - name: ts-udp-out
    type: tsubasa
    server: 10.77.0.2
    port: {NETNS_PORT}
    password: "tsubasa-netns-auto-password"
    transport: udp
    look: quic
    look-name: own-cover.example
route:
  - MATCH,ts-ftcp-out
"#
            );
            let cli_cfg =
                calibox_config::Config::parse(std::path::Path::new("ts_auto_cli.yaml"), &cli_yaml)
                    .unwrap();
            cli_cfg.validate().unwrap();

            for (idx, len) in [(0usize, 192 * 1024usize), (1usize, 128 * 1024usize)] {
                let outbound = calibox_outbound::build(&cli_cfg.outbounds[idx]).unwrap();
                let payload: Vec<u8> = (0..len)
                    .map(|i| ((i * (31 + idx * 12)) & 0xff) as u8)
                    .collect();
                let flow = Flow::new(
                    echo_addr,
                    Origin::new("test", "127.0.0.1:10020".parse().unwrap()),
                );
                let echoed = tokio::time::timeout(TEST_TIMEOUT, async {
                    let mut s = outbound.connect(flow).await.expect("connect");
                    s.write_all(&payload).await.expect("write_all");
                    s.shutdown().await.expect("shutdown");
                    let mut out = Vec::new();
                    s.read_to_end(&mut out).await.expect("read_to_end");
                    out
                })
                .await
                .expect("netns tsubasa echo timed out");
                assert_eq!(echoed, payload);
            }

            let _ = stop_tx.send(());
            tokio::time::timeout(TEST_TIMEOUT, released_rx)
                .await
                .unwrap()
                .unwrap();
        });
    }
}
