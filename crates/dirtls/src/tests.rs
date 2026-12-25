use crate::{
    HANDSHAKE,
    config::Id,
    guard,
    probe::{
        finish_server_flight1, read_probe_server_hello, record, server_flight1_complete,
        server_hello,
    },
    relay::split_client_hello,
    server::read_initial_from,
    splice::Identity,
    transport::Connection,
    vision::{self, Seed},
};
use anyhow::Result;
use calibox_reality::{
    RealityClientConfig, RealityClientConnection, RealityServerConfig, RealityServerConnection,
};
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

fn pair() -> Result<(RealityClientConnection, RealityServerConfig)> {
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let name = "test.example".to_string();
    let short_id = rand::random();
    let client = RealityClientConnection::new(RealityClientConfig {
        public_key: PublicKey::from(&private).to_bytes(),
        server_name: name.clone(),
        short_id,
        cipher_suites: vec![],
        mldsa65_verify: None,
        client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
    })?;
    Ok((
        client,
        RealityServerConfig {
            private_key: private.to_bytes(),
            short_ids: vec![short_id],
            dest: name,
            max_time_diff: Some(60000),
            min_client_version: None,
            max_client_version: None,
            cipher_suites: vec![],
            mldsa65_seed: None,
        },
    ))
}

#[test]
fn dirtls_restores_hello_and_rejects_modification() -> Result<()> {
    let (mut client, server) = pair()?;
    let private = StaticSecret::from(server.private_key);
    let mut original = vec![];
    client.write_tls(&mut original)?;
    let identity = Identity::new(
        "relay.example".into(),
        uuid::Uuid::from_bytes(rand::random()).to_string(),
        uuid::Uuid::from_bytes(rand::random()).to_string(),
    )?;
    let tags = HashMap::from([(identity.user, 0)]);
    let mut sealed = identity.seal(&original, "test.example", 8443, &PublicKey::from(&private))?;
    let opened = identity.open(&sealed, &private, &tags)?;
    assert!(opened.original == original);
    assert_eq!((opened.host.as_str(), opened.port), ("test.example", 8443));
    assert!(identity.open(&sealed, &private, &HashMap::new()).is_err());
    sealed[12] ^= 1;
    assert!(identity.open(&sealed, &private, &tags).is_err());
    Ok(())
}

#[tokio::test]
async fn reality_records_and_vision_survive_fragmented_streams() -> Result<()> {
    let (client, config) = pair()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let socket = TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let id: Id = rand::random();
    let serve = async {
        let hello = record(&mut peer).await?;
        let mut wrong = config.clone();
        wrong.short_ids[0][0] ^= 1;
        assert!(
            RealityServerConnection::new(wrong)?
                .validate_client_hello(&hello)
                .is_err()
        );
        let mut server = RealityServerConnection::new(config)?;
        server.validate_client_hello(&hello)?;
        server.build_server_response(vec![])?;
        let stream = Connection::Server(server).handshake(peer).await?;
        let mut reader = vision::Reader::new(stream, id, false);
        let mut data = Vec::new();
        while let Some(chunk) = reader.read().await? {
            data.extend(chunk);
        }
        Ok::<_, anyhow::Error>(data)
    };
    let payload = vec![42; 131072];
    let send = async {
        let stream = Connection::Client(client).handshake(socket).await?;
        let mut writer = vision::Writer::new(stream, id, Seed::standard());
        writer.send(&payload).await?;
        writer.shutdown().await
    };
    let (received, ()) = timeout(HANDSHAKE, async { tokio::try_join!(serve, send) }).await??;
    assert!(received == payload);
    Ok(())
}

#[tokio::test]
async fn fragmented_server_hello_requires_tls13() -> Result<()> {
    let mut handshake = vec![2, 0, 0, 46, 3, 3];
    handshake.extend([0; 32]);
    handshake.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let mut records = Vec::new();
    for part in handshake.chunks(3) {
        records.extend([22, 3, 3, 0, part.len() as u8]);
        records.extend_from_slice(part);
    }
    assert_eq!(server_hello(&mut records.as_slice()).await?, records);
    records.pop();
    assert!(server_hello(&mut records.as_slice()).await.is_err());
    records.push(3);
    assert!(server_hello(&mut records.as_slice()).await.is_err());
    Ok(())
}

#[tokio::test]
async fn read_initial_reassembles_fragmented_client_hello() -> Result<()> {
    let (mut client, _) = pair()?;
    let mut original = Vec::new();
    client.write_tls(&mut original)?;
    let handshake = &original[5..];

    // 1. Split the ClientHello into two TLS handshake records.
    let split = handshake.len() / 2;
    let mut wire = Vec::new();
    wire.extend_from_slice(&[22, 3, 1]);
    wire.extend_from_slice(&(split as u16).to_be_bytes());
    wire.extend_from_slice(&handshake[..split]);
    wire.extend_from_slice(&[22, 3, 3]);
    wire.extend_from_slice(&((handshake.len() - split) as u16).to_be_bytes());
    wire.extend_from_slice(&handshake[split..]);

    let parsed = read_initial_from(&mut wire.as_slice()).await?;
    assert_eq!(parsed.raw, wire);
    assert_eq!(parsed.client_hello.as_deref(), Some(original.as_slice()));

    // 2. Split inside the 4-byte TLS handshake header (after byte 2).
    let mut split_hdr = Vec::new();
    split_hdr.extend_from_slice(&[22, 3, 1, 0, 2]);
    split_hdr.extend_from_slice(&handshake[..2]);
    split_hdr.extend_from_slice(&[22, 3, 3]);
    split_hdr.extend_from_slice(&((handshake.len() - 2) as u16).to_be_bytes());
    split_hdr.extend_from_slice(&handshake[2..]);

    let parsed_hdr = read_initial_from(&mut split_hdr.as_slice()).await?;
    assert_eq!(parsed_hdr.raw, split_hdr);
    assert_eq!(
        parsed_hdr.client_hello.as_deref(),
        Some(original.as_slice())
    );
    Ok(())
}

#[tokio::test]
async fn read_initial_preserves_raw_on_truncated_or_plaintext() -> Result<()> {
    let (mut client, _) = pair()?;
    let mut original = Vec::new();
    client.write_tls(&mut original)?;
    let handshake = &original[5..];
    let first_len = handshake.len() / 2;
    let mut truncated = Vec::new();
    truncated.extend_from_slice(&[22, 3, 1]);
    truncated.extend_from_slice(&(first_len as u16).to_be_bytes());
    truncated.extend_from_slice(&handshake[..first_len]);

    let parsed_truncated = read_initial_from(&mut truncated.as_slice()).await?;
    assert_eq!(parsed_truncated.raw, truncated);
    assert!(parsed_truncated.client_hello.is_none());

    let http = b"GET / HTTP/1.1\r\n";
    let parsed_http = read_initial_from(&mut http.as_slice()).await?;
    assert_eq!(parsed_http.raw, &http[..5]);
    assert!(parsed_http.client_hello.is_none());
    Ok(())
}

#[test]
fn split_client_hello_slices_leading_record_and_trailing_bytes() -> Result<()> {
    let (mut client, _) = pair()?;
    let mut hello = Vec::new();
    client.write_tls(&mut hello)?;

    // Exact single record
    assert_eq!(split_client_hello(&hello), (hello.as_slice(), &[][..]));

    // Single record + trailing CCS and application data
    let trailing = [20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 4, 1, 2, 3, 4];
    let mut combined = hello.clone();
    combined.extend_from_slice(&trailing);
    assert_eq!(
        split_client_hello(&combined),
        (hello.as_slice(), trailing.as_slice())
    );

    // Truncated record -> not sliced
    let truncated = &hello[..hello.len() - 1];
    assert_eq!(split_client_hello(truncated), (truncated, &[][..]));

    // Non-TLS or oversized record -> not sliced
    let non_tls = b"GET / HTTP/1.1\r\n";
    assert_eq!(split_client_hello(non_tls), (non_tls.as_slice(), &[][..]));
    let mut oversized = vec![22, 3, 3, 0x40, 0x01]; // 16385 > 16384
    oversized.extend(vec![0u8; 16390]);
    assert_eq!(
        split_client_hello(&oversized),
        (oversized.as_slice(), &[][..])
    );
    Ok(())
}

#[test]
fn server_flight1_complete_boundaries() {
    let mut sh = vec![22, 3, 3];
    sh.extend_from_slice(&1210u16.to_be_bytes());
    sh.extend(vec![2; 1210]);
    assert!(!server_flight1_complete(&sh));

    let mut with_partial_app = sh.clone();
    with_partial_app.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    with_partial_app.extend_from_slice(&[23, 3, 3]);
    with_partial_app.extend_from_slice(&4129u16.to_be_bytes());
    with_partial_app.extend(vec![0xaa; 2974]);
    assert!(!server_flight1_complete(&with_partial_app));

    let mut complete = with_partial_app;
    complete.extend(vec![0xaa; 4129 - 2974]);
    assert!(server_flight1_complete(&complete));

    let mut invalid = sh;
    invalid.extend_from_slice(&[99, 3, 3, 0, 1, 1]);
    assert!(server_flight1_complete(&invalid));
}

#[tokio::test]
async fn probe_and_coalesce_large_server_flight1() -> Result<()> {
    let (mut writer, mut reader) = duplex(32768);
    let mut flight1 = Vec::with_capacity(5355);
    // 1215B ServerHello (5 + 1210; body: type=2 + len=1206 + TLS1.2 ver + random + sid(0) + cs + comp + exts(supported_versions 0x0304))
    let mut sh_body = vec![3, 3];
    sh_body.extend_from_slice(&[0x11; 32]);
    sh_body.push(0); // sid len = 0
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
    sh_body.push(0); // compression
    // Extensions totaling 1166 bytes -> body = 2+32+1+2+1+2+1166 = 1206 bytes
    let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    let ks_len = 1166 - exts.len() - 4;
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(ks_len as u16).to_be_bytes());
    exts.resize(1166, 0);
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);
    assert_eq!(sh_body.len(), 1206);
    flight1.extend_from_slice(&[22, 3, 3]);
    flight1.extend_from_slice(&1210u16.to_be_bytes());
    flight1.push(2);
    flight1.extend_from_slice(&1206u32.to_be_bytes()[1..]);
    flight1.extend_from_slice(&sh_body);
    // 6B CCS
    flight1.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    // 4134B ct=23 (5 + 4129)
    flight1.extend_from_slice(&[23, 3, 3]);
    flight1.extend_from_slice(&4129u16.to_be_bytes());
    flight1.extend(vec![0x5a; 4129]);
    assert_eq!(flight1.len(), 5355);

    let expected = flight1.clone();
    tokio::spawn(async move {
        writer.write_all(&flight1[..4200]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        writer.write_all(&flight1[4200..]).await.unwrap();
    });

    let (mut got, kind) = read_probe_server_hello(&mut reader, Duration::from_secs(2)).await;
    assert_eq!(kind, guard::Kind::Tls13);
    finish_server_flight1(&mut reader, &mut got).await;
    assert_eq!(got.len(), 5355);
    assert_eq!(got, expected);
    Ok(())
}

struct SocketTuningGuard(calibox_transport::net::SocketTuning);

impl Drop for SocketTuningGuard {
    fn drop(&mut self) {
        calibox_transport::net::configure_socket_tuning(self.0);
    }
}

struct EchoDirectHandler;

#[async_trait::async_trait]
impl calibox_transport::Handler for EchoDirectHandler {
    async fn connect(&self, _flow: calibox_transport::Flow) -> Result<calibox_transport::Stream> {
        let (a, mut b) = duplex(16384);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut b, &mut buf).await {
                if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(a))
    }

    async fn associate(
        &self,
        _flow: calibox_transport::Flow,
    ) -> Result<Option<calibox_transport::udp::Association>> {
        Ok(None)
    }
}

#[tokio::test]
async fn m4_dirtls_respects_socket_tuning_tcp_nodelay_false_on_dial_and_serve() -> Result<()> {
    use calibox_transport::{Flow, Handler};
    use tokio::io::AsyncReadExt;

    let _guard = SocketTuningGuard(calibox_transport::net::socket_tuning());
    calibox_transport::net::configure_socket_tuning(calibox_transport::net::SocketTuning {
        tcp_nodelay: false,
        ..Default::default()
    });

    let uuid = uuid::Uuid::from_bytes([0x55; 16]).to_string();

    // 1. Outbound::dial_tcp respects tcp_nodelay: false
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accept_task = tokio::spawn(async move { listener.accept().await });

    let proxy: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": addr.port(),
        "uuid": uuid,
        "transport": { "type": "tcp" }
    }))?;
    let outbound = crate::Outbound::new(proxy)?;
    let dialed = outbound.dial_tcp().await?;
    assert!(
        !dialed.nodelay()?,
        "Outbound::dial_tcp must respect SocketTuning tcp_nodelay=false"
    );
    let _ = accept_task.await?;
    drop(dialed);

    // 2. Server::accept applies SocketTuning (overwriting a prior nodelay=true)
    let inbound: crate::Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": { "type": "tcp" }
    }))?;
    let server = crate::Server::new(inbound)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let crate::BoundListener::Tcp(tcp_listener) = bound else {
        panic!("expected TCP listener");
    };
    let srv_addr = tcp_listener.local_addr()?;
    let client_conn = TcpStream::connect(srv_addr).await?;
    let (accepted_tokio, peer) = calibox_transport::net::accept(&tcp_listener).await?;
    assert!(
        !accepted_tokio.nodelay()?,
        "calibox_transport::net::accept must respect SocketTuning tcp_nodelay=false"
    );
    let std_sock = accepted_tokio.into_std()?;
    let probe_fd = std_sock.try_clone()?;
    probe_fd.set_nodelay(true)?;
    assert!(probe_fd.nodelay()?);
    let accepted_rebuilt = TcpStream::from_std(std_sock)?;
    drop(client_conn);
    let _ = server
        .accept(
            accepted_rebuilt,
            peer,
            "vless-tcp".into(),
            std::sync::Arc::new(EchoDirectHandler),
        )
        .await;
    assert!(
        !probe_fd.nodelay()?,
        "Server::accept must apply SocketTuning tcp_nodelay=false instead of forcing true"
    );
    drop(probe_fd);
    drop(tcp_listener);

    // 3. Server::bind + Server::serve roundtrips cleanly with tcp_nodelay: false
    let inbound_serve: crate::Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": { "type": "tcp" }
    }))?;
    let server = crate::Server::new(inbound_serve)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let serve_addr = bound.local_addr()?;
    let serve_task = tokio::spawn(async move {
        let _ = server
            .serve(
                bound,
                "vless-tcp-serve".into(),
                std::sync::Arc::new(EchoDirectHandler),
            )
            .await;
    });

    let proxy_serve: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": serve_addr.port(),
        "uuid": uuid,
        "transport": { "type": "tcp" }
    }))?;
    let outbound_serve = crate::Outbound::new(proxy_serve)?;
    let mut stream = timeout(
        Duration::from_secs(5),
        outbound_serve.connect(Flow {
            user: Some(0),
            inbound: "test".into(),
            host: "echo.example".into(),
            port: 80,
            source: "127.0.0.1:12345".parse()?,
            ingress: Default::default(),
        }),
    )
    .await??;
    stream.write_all(b"m4-nodelay-false").await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await??;
    assert_eq!(reply, b"m4-nodelay-false");
    serve_task.abort();
    Ok(())
}

#[test]
fn l2_dirtls_adtp_preserves_bind_options_across_static_dynamic_and_inbound() -> Result<()> {
    use calibox_transport::net::BindOptions;
    use std::net::{Ipv4Addr, SocketAddr};

    let uuid = uuid::Uuid::from_bytes([0x66; 16]).to_string();
    let psk = "22".repeat(32);

    // 1. Static sync outbound (Fake-TCP mimic with routing_mark + ipv4)
    let static_mimic_proxy: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "adtp-ftcp-driver",
            "config": { "psk": psk }
        }
    }))?;
    let static_bind = BindOptions::default()
        .with_ips(Some(Ipv4Addr::LOCALHOST), None)
        .with_routing_mark(Some(0x1357));
    let outbound_static =
        crate::Outbound::new(static_mimic_proxy)?.with_bind(static_bind.clone())?;
    let crate::OutboundMode::Standard(std_out) = &outbound_static.mode else {
        panic!("expected standard outbound");
    };
    let Some(crate::VlessAdtpOutbound::Static { cfg, .. }) = &std_out.adtp else {
        panic!("expected static ADTP outbound");
    };
    assert_eq!(cfg.carrier_options().bind, static_bind);

    // 2. Static sync outbound (UDP with interface + routing_mark via prepare helper)
    let udp_bind = BindOptions::default()
        .with_interface(Some("eth0"))
        .with_routing_mark(Some(0x2468));
    let mut udp_base = calibox_adtp::ClientConfig::default();
    udp_base.carrier = calibox_adtp::CarrierKind::Udp;
    let prepared_static = crate::outbound::prepare_vless_adtp_client_config(
        udp_base,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        &udp_bind,
    )?;
    assert_eq!(prepared_static.carrier_options().bind, udp_bind);

    // 3. Static sync outbound (UDP with ONLY routing_mark, interface = None) must invoke udp_socket_with_bind
    let static_udp_proxy: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "adtp-udp",
            "config": { "psk": psk }
        }
    }))?;
    let mark_only = BindOptions::default().with_routing_mark(Some(0x1234));
    match crate::Outbound::new(static_udp_proxy)?.with_bind(mark_only.clone()) {
        Ok(out) => {
            let crate::OutboundMode::Standard(std_out) = &out.mode else {
                panic!("expected standard outbound");
            };
            let Some(crate::VlessAdtpOutbound::Static { cfg, .. }) = &std_out.adtp else {
                panic!("expected static ADTP outbound");
            };
            assert_eq!(cfg.carrier_options().bind, mark_only);
        }
        Err(err) => {
            // Unprivileged Linux returns EPERM from SO_MARK inside udp_socket_with_bind,
            // confirming udp_socket_with_bind was actually invoked when interface is None.
            let io_err = err.downcast_ref::<std::io::Error>();
            assert_eq!(
                io_err.map(std::io::Error::kind),
                Some(std::io::ErrorKind::PermissionDenied),
                "unexpected error when binding UDP with routing_mark only: {err:#}"
            );
        }
    }

    // 4. Dynamic async outbound (hostname + interface + routing_mark)
    let dyn_udp_proxy: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "adtp.example.test",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "adtp-udp",
            "config": { "psk": psk }
        }
    }))?;
    let outbound_dyn = crate::Outbound::new(dyn_udp_proxy)?.with_bind(udp_bind.clone())?;
    let crate::OutboundMode::Standard(std_dyn) = &outbound_dyn.mode else {
        panic!("expected standard outbound");
    };
    let Some(crate::VlessAdtpOutbound::Dynamic { base_cfg, .. }) = &std_dyn.adtp else {
        panic!("expected dynamic ADTP outbound");
    };
    assert_eq!(base_cfg.carrier_options().bind, udp_bind);
    let prepared_dyn = crate::outbound::prepare_vless_adtp_client_config(
        base_cfg.clone(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        &outbound_dyn.bind,
    )?;
    assert_eq!(prepared_dyn.carrier_options().bind, udp_bind);

    // 5. Inbound ServerConfig (interface + non-zero routing_mark fallback)
    let mut srv_base = calibox_adtp::ServerConfig::default();
    srv_base.carrier = calibox_adtp::CarrierKind::Udp;
    let listen: SocketAddr = "127.0.0.1:8443".parse()?;
    let prepared_srv = crate::server::prepare_adtp_server_config_with_mark(
        &srv_base,
        listen,
        Some("eth0"),
        0x4242,
    )?;
    assert_eq!(prepared_srv.listen_addr, listen);
    assert_eq!(
        prepared_srv.carrier_options().bind.interface.as_deref(),
        Some("eth0")
    );
    assert_eq!(
        prepared_srv.carrier_options().bind.routing_mark,
        Some(0x4242)
    );

    let prepared_srv_zero =
        crate::server::prepare_adtp_server_config_with_mark(&srv_base, listen, None, 0)?;
    assert_eq!(prepared_srv_zero.carrier_options().bind.interface, None);
    assert_eq!(prepared_srv_zero.carrier_options().bind.routing_mark, None);

    // Fake-TCP inbound preserves fallback routing_mark and rejects interface-name
    let mut mimic_srv = calibox_adtp::ServerConfig::default();
    mimic_srv.carrier = calibox_adtp::CarrierKind::FtcpDriver;
    assert!(
        crate::server::prepare_adtp_server_config_with_mark(&mimic_srv, listen, Some("eth0"), 0)
            .is_err()
    );
    let prepared_mimic_srv =
        crate::server::prepare_adtp_server_config_with_mark(&mimic_srv, listen, None, 0x7777)?;
    assert_eq!(
        prepared_mimic_srv.carrier_options().bind.routing_mark,
        Some(0x7777)
    );

    // The raw-socket carrier has no device option of its own and takes interface-name
    let mut raw_srv = calibox_adtp::ServerConfig::default();
    raw_srv.carrier = calibox_adtp::CarrierKind::FtcpRaw;
    let prepared_raw_srv =
        crate::server::prepare_adtp_server_config_with_mark(&raw_srv, listen, Some("eth0"), 0)?;
    assert_eq!(
        prepared_raw_srv.carrier_options().bind.interface.as_deref(),
        Some("eth0")
    );
    let raw_proxy: crate::Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": { "type": "adtp-ftcp-raw", "config": { "psk": psk } }
    }))?;
    let raw_bind = BindOptions {
        interface: Some("eth0".into()),
        ..Default::default()
    };
    let raw_out = crate::Outbound::new(raw_proxy)?.with_bind(raw_bind.clone())?;
    let crate::OutboundMode::Standard(raw_out) = &raw_out.mode else {
        panic!("expected standard outbound");
    };
    let Some(crate::VlessAdtpOutbound::Static { cfg, .. }) = &raw_out.adtp else {
        panic!("expected static ADTP outbound");
    };
    assert_eq!(cfg.carrier, calibox_adtp::CarrierKind::FtcpRaw);
    assert_eq!(cfg.carrier_options().bind, raw_bind);

    Ok(())
}
