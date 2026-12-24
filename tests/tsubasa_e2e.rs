//! End-to-end test validating YAML config -> `calibox_inbound::Listener` -> `calibox_outbound::build`
//! for the experimental `type: tsubasa` protocol.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct DirectTcp;

#[async_trait]
impl Handler for DirectTcp {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = format!("{}:{}", flow.host, flow.port);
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
    let flow = Flow {
        user: None,
        inbound: "test".into(),
        source: "127.0.0.1:10000".parse().unwrap(),
        host: echo_addr.ip().to_string(),
        port: echo_addr.port(),
        ingress: Default::default(),
    };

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
    let flow = Flow {
        user: None,
        inbound: "test".into(),
        source: "127.0.0.1:10001".parse().unwrap(),
        host: echo_addr.ip().to_string(),
        port: echo_addr.port(),
        ingress: Default::default(),
    };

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
