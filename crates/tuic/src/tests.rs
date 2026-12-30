//! Comprehensive unit and loopback integration tests for `calibox-tuic`.

use crate::config::{ClientTls, CongestionControl, Inbound, Proxy, UdpRelayMode, User};
use crate::protocol::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, ATYP_NONE, Address, CMD_AUTHENTICATE, CMD_CONNECT,
    CMD_DISSOCIATE, CMD_HEARTBEAT, Defragmenter, PacketFrame, VERSION, encode_authenticate,
    encode_connect, encode_dissociate, encode_heartbeat, fragment_packet, parse_authenticate_body,
    verify_auth_token,
};
use crate::{Outbound, prepare};
use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_transport::tls::{Certificate, ServerTls};
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{Flow, Handler, Host, Stream, Target};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

fn generate_self_signed() -> (Vec<String>, Vec<String>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    (
        cert_pem.lines().map(str::to_owned).collect(),
        key_pem.lines().map(str::to_owned).collect(),
    )
}

#[derive(Default)]
struct EchoHandler {
    last_user: Arc<AtomicUsize>,
    udp_count: Arc<AtomicUsize>,
}

struct EchoAssociation {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    peer: Option<SocketAddr>,
}

#[async_trait]
impl Datagram for EchoAssociation {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.tx
            .send(packet)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("echo association closed"))
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.peer
    }
}

#[async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        if let Some(u) = flow.origin.client.user {
            self.last_user.store(u + 1, Ordering::Relaxed);
        }
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = server.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if server.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if let Some(u) = flow.origin.client.user {
            self.last_user.store(u + 1, Ordering::Relaxed);
        }
        self.udp_count.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        Ok(Some(Box::new(EchoAssociation {
            tx,
            rx,
            peer: flow.target.addr(),
        })))
    }
}

#[test]
fn address_wire_roundtrip() {
    let cases = vec![
        (Address::None, vec![ATYP_NONE]),
        (
            Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443)),
            vec![ATYP_IPV4, 1, 2, 3, 4, 0x01, 0xBB],
        ),
        (
            Address::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)),
            {
                let mut v = vec![ATYP_IPV6];
                v.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                v.extend_from_slice(&8080u16.to_be_bytes());
                v
            },
        ),
        (Address::Domain("example.com".to_owned(), 8443), {
            let mut v = vec![ATYP_DOMAIN, 11];
            v.extend_from_slice(b"example.com");
            v.extend_from_slice(&8443u16.to_be_bytes());
            v
        }),
    ];

    for (addr, expected) in cases {
        let mut out = Vec::new();
        addr.encode(&mut out).unwrap();
        assert_eq!(out, expected);
        let (decoded, consumed) = Address::decode_slice(&out).unwrap();
        assert_eq!(consumed, out.len());
        assert_eq!(decoded, addr);
    }
}

#[test]
fn command_header_encodings() {
    let uuid = Uuid::new_v4();
    let token = [0xABu8; 32];
    let auth = encode_authenticate(&uuid, &token);
    assert_eq!(auth[0], VERSION);
    assert_eq!(auth[1], CMD_AUTHENTICATE);
    let mut body = [0u8; 48];
    body.copy_from_slice(&auth[2..]);
    let (parsed_uuid, parsed_token) = parse_authenticate_body(&body);
    assert_eq!(parsed_uuid, uuid);
    assert!(verify_auth_token(&token, &parsed_token));

    let conn = encode_connect(&Address::Domain("test.local".into(), 443)).unwrap();
    assert_eq!(conn[0], VERSION);
    assert_eq!(conn[1], CMD_CONNECT);

    let dis = encode_dissociate(0x1234);
    assert_eq!(dis, [VERSION, CMD_DISSOCIATE, 0x12, 0x34]);

    let hb = encode_heartbeat();
    assert_eq!(hb, [VERSION, CMD_HEARTBEAT]);
}

#[test]
fn fragment_and_out_of_order_defragment() {
    let addr = Address::Domain("udp.example.com".into(), 5353);
    let payload: Vec<u8> = (0..4000).map(|i| (i % 251) as u8).collect();
    let fragments = fragment_packet(7, 42, &addr, &payload, 1200).unwrap();
    assert!(fragments.len() >= 4);

    let decoded: Vec<PacketFrame> = fragments
        .iter()
        .map(|raw| {
            assert!(raw.len() <= 1200);
            PacketFrame::decode_datagram(raw).unwrap()
        })
        .collect();

    assert_eq!(decoded[0].address, addr);
    for f in &decoded[1..] {
        assert_eq!(f.address, Address::None);
    }

    let mut defrag = Defragmenter::new(8, Duration::from_secs(5));
    assert!(defrag.push(decoded[1].clone()).unwrap().is_none());
    assert!(defrag.push(decoded[1].clone()).unwrap().is_none());
    assert!(defrag.push(decoded[2].clone()).unwrap().is_none());
    assert!(defrag.push(decoded[3].clone()).unwrap().is_none());
    let done = defrag.push(decoded[0].clone()).unwrap().expect("completed");
    assert_eq!(done.assoc_id, 7);
    assert_eq!(done.address, addr);
    assert_eq!(done.payload, payload);
    assert_eq!(defrag.pending_len(), 0);
}

#[test]
fn config_conflict_validation() {
    let uuid = Uuid::new_v4().to_string();
    let bad = Proxy {
        server: "127.0.0.1".into(),
        port: 443,
        uuid,
        password: String::new(),
        tls: ClientTls::default(),
        allow_udp: true,
        udp_relay_mode: Some(UdpRelayMode::Native),
        udp_over_stream: true,
        udp_over_stream_version: None,
        congestion_control: CongestionControl::Bbr,
        zero_rtt_handshake: false,
        heartbeat: None,
        idle_timeout: None,
        keep_alive_period: None,
        stream_receive_window: None,
        connection_receive_window: None,
        max_concurrent_streams: None,
        initial_packet_size: None,
        disable_path_mtu_discovery: false,
    };
    let err = bad.check().unwrap_err();
    assert!(err.to_string().contains("conflicts"));
}

async fn start_test_server(
    users: Vec<User>,
    cc: CongestionControl,
    zero_rtt: bool,
    handler: Arc<EchoHandler>,
) -> (SocketAddr, Vec<String>, tokio::task::JoinHandle<Result<()>>) {
    let (cert, key) = generate_self_signed();
    let inbound = Inbound {
        users,
        tls: ServerTls {
            certs: vec![Certificate {
                cert: Some(cert.clone()),
                key: Some(key),
                cert_file: None,
                key_file: None,
                server_names: None,
            }],
            alpn: None,
            client_ca_file: None,
            client_ca: None,
        },
        allow_udp: true,
        congestion_control: cc,
        auth_timeout: Some(Duration::from_secs(3)),
        zero_rtt_handshake: zero_rtt,
        heartbeat: Some(Duration::from_secs(2)),
        udp_idle_timeout: Some(Duration::from_secs(10)),
        idle_timeout: Some(Duration::from_secs(15)),
        keep_alive_period: None,
        stream_receive_window: None,
        connection_receive_window: None,
        max_concurrent_streams: None,
        initial_packet_size: None,
        disable_path_mtu_discovery: false,
    };

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);

    let fut = prepare(addr, "tuic-test".into(), inbound, handler).unwrap();
    let task = tokio::spawn(fut);
    (addr, cert, task)
}

#[allow(clippy::too_many_arguments)]
fn make_proxy(
    addr: SocketAddr,
    ca: Vec<String>,
    uuid: Uuid,
    password: &str,
    mode: Option<UdpRelayMode>,
    udp_over_stream: bool,
    cc: CongestionControl,
    zero_rtt: bool,
) -> Proxy {
    Proxy {
        server: addr.ip().to_string(),
        port: addr.port(),
        uuid: uuid.to_string(),
        password: password.to_owned(),
        tls: ClientTls {
            server_name: Some("localhost".into()),
            ca: Some(ca),
            ..Default::default()
        },
        allow_udp: true,
        udp_relay_mode: mode,
        udp_over_stream,
        udp_over_stream_version: None,
        congestion_control: cc,
        zero_rtt_handshake: zero_rtt,
        heartbeat: Some(Duration::from_secs(2)),
        idle_timeout: Some(Duration::from_secs(15)),
        keep_alive_period: None,
        stream_receive_window: None,
        connection_receive_window: None,
        max_concurrent_streams: None,
        initial_packet_size: None,
        disable_path_mtu_discovery: false,
    }
}

#[tokio::test]
async fn loopback_tcp_and_all_udp_modes() -> Result<()> {
    let u1 = Uuid::new_v4();
    let u2 = Uuid::new_v4();
    let handler = Arc::new(EchoHandler::default());
    let (addr, ca, server_task) = start_test_server(
        vec![
            User {
                name: Some("alice".into()),
                uuid: u1.to_string(),
                password: "secret".into(),
            },
            User {
                name: Some("bob".into()),
                uuid: u2.to_string(),
                password: String::new(),
            },
        ],
        CongestionControl::Bbr,
        true,
        handler.clone(),
    )
    .await;

    // 1. Native UDP (small + oversized fragmented > 1400B) + TCP
    let out_native = Outbound::new(make_proxy(
        addr,
        ca.clone(),
        u1,
        "secret",
        Some(UdpRelayMode::Native),
        false,
        CongestionControl::Bbr,
        true,
    ))?;
    let flow = Flow::new(
        Target::from("127.0.0.1:5353".parse::<SocketAddr>().unwrap()),
        calibox_transport::Origin::new("test", addr),
    );
    let mut s = out_native.connect(flow.clone()).await?;
    s.write_all(b"hello tuic v5").await?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await?;
    assert_eq!(&buf[..n], b"hello tuic v5");
    assert_eq!(handler.last_user.load(Ordering::Relaxed), 1);

    let mut assoc = out_native
        .associate(flow.clone())
        .await?
        .expect("udp assoc");
    assoc.send(b"small-udp".to_vec()).await?;
    assert_eq!(assoc.recv().await?, b"small-udp");
    assert_eq!(
        assoc.reply_peer(),
        Some("127.0.0.1:5353".parse::<SocketAddr>().unwrap())
    );

    let big: Vec<u8> = (0..3200).map(|i| (i % 199) as u8).collect();
    assoc.send(big.clone()).await?;
    assert_eq!(assoc.recv().await?, big);
    drop(assoc);

    // 2. QUIC uni-stream UDP mode + empty password user index 1
    let out_quic = Outbound::new(make_proxy(
        addr,
        ca.clone(),
        u2,
        "",
        Some(UdpRelayMode::Quic),
        false,
        CongestionControl::NewReno,
        false,
    ))?;
    let mut assoc_q = out_quic.associate(flow.clone()).await?.expect("quic udp");
    assoc_q.send(b"quic-uni-udp".to_vec()).await?;
    assert_eq!(assoc_q.recv().await?, b"quic-uni-udp");
    assert_eq!(handler.last_user.load(Ordering::Relaxed), 2);
    drop(assoc_q);

    // 3. UDP-over-stream (UoT v2)
    let out_uot = Outbound::new(make_proxy(
        addr,
        ca.clone(),
        u1,
        "secret",
        None,
        true,
        CongestionControl::Cubic,
        false,
    ))?;
    let mut assoc_u = out_uot.associate(flow.clone()).await?.expect("uot v2 udp");
    assoc_u.send(b"uot-v2-payload".to_vec()).await?;
    assert_eq!(assoc_u.recv().await?, b"uot-v2-payload");
    drop(assoc_u);

    // 4. UDP-over-stream (UoT v1 `sp.udp-over-tcp.arpa`)
    let mut p_v1 = make_proxy(
        addr,
        ca,
        u1,
        "secret",
        None,
        true,
        CongestionControl::Cubic,
        false,
    );
    p_v1.udp_over_stream_version = Some(1);
    let out_uot_v1 = Outbound::new(p_v1)?;
    let mut assoc_v1 = out_uot_v1.associate(flow).await?.expect("uot v1 udp");
    assoc_v1.send(b"uot-v1-payload".to_vec()).await?;
    assert_eq!(assoc_v1.recv().await?, b"uot-v1-payload");
    drop(assoc_v1);

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wrong_password_rejected() -> Result<()> {
    let uuid = Uuid::new_v4();
    let handler = Arc::new(EchoHandler::default());
    let (addr, ca, server_task) = start_test_server(
        vec![User {
            name: None,
            uuid: uuid.to_string(),
            password: "correct".into(),
        }],
        CongestionControl::Cubic,
        false,
        handler,
    )
    .await;

    let bad = Outbound::new(make_proxy(
        addr,
        ca,
        uuid,
        "wrong",
        Some(UdpRelayMode::Native),
        false,
        CongestionControl::Cubic,
        false,
    ))?;
    let flow = Flow::new(
        Target::new(Host::Domain("echo.local".into()), 80),
        calibox_transport::Origin::new("test", addr),
    );
    let res = tokio::time::timeout(Duration::from_secs(5), bad.connect(flow)).await;
    if let Ok(Ok(mut stream)) = res {
        let mut buf = [0u8; 8];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), async {
            stream.write_all(b"ping").await?;
            stream.read(&mut buf).await
        })
        .await
            && n > 0
        {
            bail!("expected connection with wrong password to fail");
        }
    }

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn disable_sni_keeps_certificate_verification() -> Result<()> {
    let uuid = Uuid::new_v4();
    let (addr, ca, server_task) = start_test_server(
        vec![User {
            name: None,
            uuid: uuid.to_string(),
            password: "secret".into(),
        }],
        CongestionControl::Cubic,
        false,
        Arc::new(EchoHandler::default()),
    )
    .await;
    let proxy = |tls: ClientTls| {
        let mut proxy = make_proxy(
            addr,
            Vec::new(),
            uuid,
            "secret",
            None,
            false,
            CongestionControl::Cubic,
            false,
        );
        proxy.tls = tls;
        Outbound::new(proxy)
    };
    let trusted = ClientTls {
        server_name: Some("localhost".into()),
        ca: Some(ca),
        disable_sni: true,
        ..Default::default()
    };
    let flow = Flow::new(
        Target::from("127.0.0.1:5353".parse::<SocketAddr>().unwrap()),
        calibox_transport::Origin::new("test", addr),
    );
    for untrusted in [
        ClientTls {
            ca: None,
            ..trusted.clone()
        },
        ClientTls {
            server_name: Some("other.example".into()),
            ..trusted.clone()
        },
    ] {
        assert!(proxy(untrusted)?.connect(flow.clone()).await.is_err());
    }
    let mut stream = proxy(trusted)?.connect(flow).await?;
    stream.write_all(b"no-sni").await?;
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"no-sni");
    server_task.abort();
    Ok(())
}

#[test]
fn client_assoc_id_wraparound_skips_active_entries_and_detects_exhaustion() {
    use crate::client::alloc_unique_assoc_id;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU16;

    let next = AtomicU16::new(u16::MAX);
    let mut active = HashMap::new();
    active.insert(1u16, ());
    active.insert(2u16, ());

    // 65535 is free, then wraps 0 -> skips 1 & 2 -> returns 3 without overwriting 1 or 2.
    assert_eq!(alloc_unique_assoc_id(&next, &active).unwrap(), u16::MAX);
    assert_eq!(alloc_unique_assoc_id(&next, &active).unwrap(), 3);

    let full: HashMap<u16, ()> = (1..=u16::MAX).map(|id| (id, ())).collect();
    assert!(alloc_unique_assoc_id(&next, &full).is_err());
}

#[tokio::test]
async fn slow_udp_associate_neither_blocks_other_flows_nor_duplicates_session_and_preserves_pre_auth_packets()
-> Result<()> {
    use crate::config::{QuicTuning, build_client_tls, build_transport_config};
    use crate::protocol::derive_auth_token;
    use bytes::Bytes;

    struct SlowAssociateHandler {
        slow_started: Arc<tokio::sync::Notify>,
        slow_release: Arc<tokio::sync::Notify>,
        slow_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Handler for SlowAssociateHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            bail!("unused")
        }

        async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
            if flow.target.port == 9001 {
                self.slow_calls.fetch_add(1, Ordering::AcqRel);
                self.slow_started.notify_waiters();
                self.slow_release.notified().await;
            }
            let (tx, rx) = mpsc::channel(64);
            Ok(Some(Box::new(EchoAssociation {
                tx,
                rx,
                peer: flow.target.addr(),
            })))
        }
    }

    let uuid = Uuid::new_v4();
    let slow_started = Arc::new(tokio::sync::Notify::new());
    let slow_release = Arc::new(tokio::sync::Notify::new());
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let (cert, key) = generate_self_signed();
    let inbound = Inbound {
        users: vec![User {
            name: Some("u".into()),
            uuid: uuid.to_string(),
            password: "pw".into(),
        }],
        tls: ServerTls {
            certs: vec![Certificate {
                cert: Some(cert.clone()),
                key: Some(key),
                cert_file: None,
                key_file: None,
                server_names: None,
            }],
            alpn: None,
            client_ca_file: None,
            client_ca: None,
        },
        allow_udp: true,
        congestion_control: CongestionControl::Bbr,
        auth_timeout: Some(Duration::from_secs(3)),
        zero_rtt_handshake: false,
        heartbeat: Some(Duration::from_secs(2)),
        udp_idle_timeout: Some(Duration::from_secs(10)),
        idle_timeout: Some(Duration::from_secs(15)),
        keep_alive_period: None,
        stream_receive_window: None,
        connection_receive_window: None,
        max_concurrent_streams: None,
        initial_packet_size: None,
        disable_path_mtu_discovery: false,
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let addr = sock.local_addr()?;
    drop(sock);
    let server_fut = prepare(
        addr,
        "tuic-b5".into(),
        inbound,
        Arc::new(SlowAssociateHandler {
            slow_started: slow_started.clone(),
            slow_release: slow_release.clone(),
            slow_calls: slow_calls.clone(),
        }),
    )?;
    let server_task = tokio::spawn(server_fut);

    // 1. Slow `associate()` on port 9001 must not head-of-line block port 5353 on the same QUIC connection,
    //    and a 3-packet burst to `(assoc_1, port 9001)` must create only ONE backend association!
    let out = Outbound::new(make_proxy(
        addr,
        cert.clone(),
        uuid,
        "pw",
        Some(UdpRelayMode::Native),
        false,
        CongestionControl::Bbr,
        false,
    ))?;
    let slow_flow = Flow::new(
        Target::from("127.0.0.1:9001".parse::<SocketAddr>()?),
        calibox_transport::Origin::new("test", addr),
    );
    let fast_flow = Flow::new(
        Target::from("127.0.0.1:5353".parse::<SocketAddr>()?),
        calibox_transport::Origin::new("test", addr),
    );

    let mut slow_assoc = out.associate(slow_flow).await?.unwrap();
    let started_wait = slow_started.notified();
    slow_assoc.send(b"p1".to_vec()).await?;
    slow_assoc.send(b"p2".to_vec()).await?;
    slow_assoc.send(b"p3".to_vec()).await?;
    tokio::time::timeout(Duration::from_secs(2), started_wait).await?;

    // While `slow_assoc`'s server-side `associate()` is still blocked, `fast_assoc` completes immediately.
    let mut fast_assoc = out.associate(fast_flow).await?.unwrap();
    fast_assoc.send(b"fast-ping".to_vec()).await?;
    let fast_reply = tokio::time::timeout(Duration::from_millis(800), fast_assoc.recv()).await??;
    assert_eq!(fast_reply, b"fast-ping");

    slow_release.notify_waiters();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), slow_assoc.recv()).await??,
        b"p1"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), slow_assoc.recv()).await??,
        b"p2"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), slow_assoc.recv()).await??,
        b"p3"
    );
    assert_eq!(
        slow_calls.load(Ordering::Acquire),
        1,
        "burst packets to same (assoc_id, target) must create only one session"
    );
    drop((slow_assoc, fast_assoc, out));

    // 2. Packets (both fragmented QUIC datagram and QUIC uni-stream) arriving BEFORE `CMD_AUTHENTICATE`
    //    must be preserved and delivered once authentication succeeds!
    let proxy_cfg = make_proxy(
        addr,
        cert,
        uuid,
        "pw",
        Some(UdpRelayMode::Native),
        false,
        CongestionControl::Bbr,
        false,
    );
    let client_crypto = Arc::new(build_client_tls(&proxy_cfg.tls, false)?);
    let transport_cfg = Arc::new(build_transport_config(&QuicTuning::from_proxy(&proxy_cfg))?);
    let mut client_cfg = quinn::ClientConfig::new(client_crypto);
    client_cfg.transport_config(transport_cfg);
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_cfg);
    let conn = endpoint.connect(addr, "localhost")?.await?;

    let dst = Address::Socket("127.0.0.1:5354".parse()?);
    let pre_dgram_payload = vec![0x5Au8; 2000];
    for raw in fragment_packet(11, 1, &dst, &pre_dgram_payload, 1000)? {
        conn.send_datagram(Bytes::from(raw))?;
    }
    let uni_frame = PacketFrame {
        assoc_id: 12,
        pkt_id: 2,
        frag_total: 1,
        frag_id: 0,
        address: dst,
        payload: b"pre-auth-uni".to_vec(),
    }
    .encode()?;
    let mut uni_send = conn.open_uni().await?;
    uni_send.write_all(&uni_frame).await?;
    uni_send.finish()?;

    // Delay Authenticate slightly so both pre-auth packets reach the server first.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let token = derive_auth_token(&conn, &uuid, "pw")?;
    let mut auth_uni = conn.open_uni().await?;
    auth_uni
        .write_all(&encode_authenticate(&uuid, &token))
        .await?;
    auth_uni.finish()?;

    let mut defrag = Defragmenter::default();
    let got_dgram = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let d = conn.read_datagram().await?;
            let f = PacketFrame::decode_datagram(&d)?;
            if let Some(pkt) = defrag.push(f)? {
                return Ok::<_, anyhow::Error>(pkt);
            }
        }
    })
    .await??;
    assert_eq!(got_dgram.assoc_id, 11);
    assert_eq!(got_dgram.payload, pre_dgram_payload);

    let mut reply_uni = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni()).await??;
    let mut hdr = [0u8; 2];
    reply_uni.read_exact(&mut hdr).await?;
    let got_uni = PacketFrame::read_body_async(&mut reply_uni).await?;
    assert_eq!(got_uni.assoc_id, 12);
    assert_eq!(got_uni.payload, b"pre-auth-uni");

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn unknown_user_and_wrong_password_close_with_identical_code_and_reason() -> Result<()> {
    use crate::config::{QuicTuning, build_client_tls, build_transport_config};
    use crate::protocol::{ERROR_AUTH_FAILED, derive_auth_token};

    let valid_uuid = Uuid::new_v4();
    let unknown_uuid = Uuid::new_v4();
    let handler = Arc::new(EchoHandler::default());
    let (addr, ca, server_task) = start_test_server(
        vec![User {
            name: Some("alice".into()),
            uuid: valid_uuid.to_string(),
            password: "correct-password".into(),
        }],
        CongestionControl::Bbr,
        false,
        handler,
    )
    .await;

    let probe_close = |uuid: Uuid, password: &'static str, ca: Vec<String>| async move {
        let proxy_cfg = make_proxy(
            addr,
            ca,
            uuid,
            password,
            Some(UdpRelayMode::Native),
            false,
            CongestionControl::Bbr,
            false,
        );
        let client_crypto = Arc::new(build_client_tls(&proxy_cfg.tls, false)?);
        let transport_cfg = Arc::new(build_transport_config(&QuicTuning::from_proxy(&proxy_cfg))?);
        let mut client_cfg = quinn::ClientConfig::new(client_crypto);
        client_cfg.transport_config(transport_cfg);
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(client_cfg);
        let conn = endpoint.connect(addr, "localhost")?.await?;

        let token = derive_auth_token(&conn, &uuid, password)?;
        let mut uni = conn.open_uni().await?;
        uni.write_all(&encode_authenticate(&uuid, &token)).await?;
        uni.finish()?;

        let err = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await?;
        match err {
            quinn::ConnectionError::ApplicationClosed(close) => Ok(close),
            other => bail!("expected ApplicationClosed, got {other:?}"),
        }
    };

    let close_unknown = probe_close(unknown_uuid, "wrong-password", ca.clone()).await?;
    let close_wrong_pw = probe_close(valid_uuid, "wrong-password", ca).await?;

    assert_eq!(close_unknown.error_code, ERROR_AUTH_FAILED.into());
    assert_eq!(close_unknown.error_code, close_wrong_pw.error_code);
    assert_eq!(close_unknown.reason, close_wrong_pw.reason);

    server_task.abort();
    Ok(())
}

#[test]
fn unusable_settings_are_rejected() {
    use serde_json::json;
    let (cert, key) = generate_self_signed();
    let uuid = Uuid::new_v4().to_string();
    let limits = [
        json!({"idle-timeout": 0}),
        json!({"max-concurrent-streams": 0}),
        json!({"stream-receive-window": 0}),
        json!({"connection-receive-window": 0}),
    ];

    let proxy = |extra: &serde_json::Value| {
        let mut value = json!({"server": "127.0.0.1", "port": 443, "uuid": uuid});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        anyhow::Ok(crate::Outbound::new(serde_json::from_value(value)?).map(drop)?)
    };
    proxy(&json!({})).unwrap();
    proxy(&json!({"tls": {"ca": cert}})).unwrap();
    proxy(&json!({"tls": {"disable-cert-verify": true}})).unwrap();
    for bad in limits.iter().chain(&[
        json!({"password": ""}),
        json!({"tls": {"ca": cert, "disable-cert-verify": true}}),
        json!({"tls": {"ca": cert, "ca-file": "ca.pem"}}),
    ]) {
        assert!(proxy(bad).is_err(), "{bad}");
    }

    let inbound = |extra: &serde_json::Value| {
        let mut value = json!({
            "users": [{"uuid": uuid}],
            "tls": {"certs": [{"cert": cert, "key": key}]},
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value::<Inbound>(value)?.check()
    };
    inbound(&json!({})).unwrap();
    for bad in limits.iter().chain(&[
        json!({"users": [{"uuid": uuid, "password": ""}]}),
        json!({"tls": {
            "certs": [{"cert": cert, "key": key}],
            "client-ca": cert, "client-ca-file": "ca.pem",
        }}),
    ]) {
        assert!(inbound(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn address_domain_length_bounds() {
    let raw = [ATYP_DOMAIN, 0, 0x01, 0xBB];
    assert!(Address::decode_slice(&raw).is_err());
    let mut reader = &raw[..];
    assert!(Address::read_async(&mut reader).await.is_err());

    let dgram = [
        VERSION,
        crate::protocol::CMD_PACKET,
        0,
        1,
        0,
        1,
        1,
        0,
        0,
        0,
        ATYP_DOMAIN,
        0,
        0x01,
        0xBB,
    ];
    assert!(PacketFrame::decode_datagram(&dgram).is_err());
}
