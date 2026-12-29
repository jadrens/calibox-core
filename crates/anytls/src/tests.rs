use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::tls::{Certificate, ServerTls};
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{Flow, Handler, Host, Origin, Stream, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{FallbackTarget, Inbound, Proxy, User};
use crate::frame::{CMD_PSH, encode_frame, read_frame};
use crate::inbound::prepare_with_listener;
use crate::outbound::Outbound;
use crate::padding::{CHECK_MARK, DEFAULT_PADDING_SCHEME, PaddingFactory, md5_lower_hex};
use crate::tls::ClientTls;

struct TestBackend {
    echo_addr: SocketAddr,
    fallback_addr: SocketAddr,
    last_user: parking_lot::Mutex<Option<usize>>,
    fail_dial: AtomicUsize,
    udp_hits: Arc<AtomicUsize>,
}

#[async_trait]
impl Handler for TestBackend {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        *self.last_user.lock() = flow.origin.client.user;
        if self.fail_dial.load(Ordering::Relaxed) == 1
            && flow.target.port != self.fallback_addr.port()
        {
            anyhow::bail!("simulated remote dial refusal");
        }
        let addr = if flow.target.port == self.fallback_addr.port() {
            self.fallback_addr
        } else {
            self.echo_addr
        };
        let stream = TcpStream::connect(addr).await?;
        Ok(Box::new(stream))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        *self.last_user.lock() = flow.origin.client.user;
        self.udp_hits.fetch_add(1, Ordering::Relaxed);
        let peer = flow.target.addr();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        Ok(Some(Box::new(LoopbackDatagram { peer, tx, rx })))
    }
}

struct LoopbackDatagram {
    peer: Option<SocketAddr>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

#[async_trait]
impl Datagram for LoopbackDatagram {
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
            .ok_or_else(|| anyhow::anyhow!("closed"))
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.peer
    }
}

async fn spawn_echo_server(prefix: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if !prefix.is_empty() {
                        let _ = s.write_all(prefix).await;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });
    addr
}

fn generate_self_signed() -> (ServerTls, String) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let tls = ServerTls {
        certs: vec![Certificate {
            cert: Some(cert_pem.lines().map(String::from).collect()),
            key: Some(key_pem.lines().map(String::from).collect()),
            cert_file: None,
            key_file: None,
            server_names: Some(vec!["localhost".to_string()]),
        }],
        alpn: Some(vec!["h2".to_string()]),
        client_ca_file: None,
        client_ca: None,
    };
    (tls, cert_pem)
}

#[test]
fn padding_default_parse_and_md5() {
    let factory = PaddingFactory::default_scheme();
    assert_eq!(factory.stop(), 8);
    assert_eq!(
        factory.md5_hex(),
        md5_lower_hex(DEFAULT_PADDING_SCHEME.as_bytes())
    );
    assert_eq!(factory.generate_padding0_len(), 30);

    let p2 = factory.generate_record_payload_sizes(2);
    assert!(p2.contains(&CHECK_MARK));
    assert_eq!(p2.iter().filter(|&&x| x == CHECK_MARK).count(), 4);

    let with_comments = b"# mihomo yaml comment\nmeta=v2\nstop=3\n0=12-12\n1=100-200\n2=200-300\n";
    let parsed = PaddingFactory::parse(with_comments).unwrap();
    assert_eq!(parsed.stop(), 3);
    assert_eq!(parsed.generate_padding0_len(), 12);
    assert_eq!(parsed.md5_hex(), md5_lower_hex(with_comments));
}

#[test]
fn frame_codec_splits_large_payload() {
    let mut buf = Vec::new();
    let payload = vec![0xABu8; 70_000];
    encode_frame(&mut buf, CMD_PSH, 42, &payload);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let mut cursor = std::io::Cursor::new(buf);
        let f1 = read_frame(&mut cursor).await.unwrap().unwrap();
        let f2 = read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f1.cmd, CMD_PSH);
        assert_eq!(f1.stream_id, 42);
        assert_eq!(f1.data.len(), u16::MAX as usize);
        assert_eq!(f2.data.len(), 70_000 - u16::MAX as usize);
        assert!(read_frame(&mut cursor).await.unwrap().is_none());
    });
}

#[tokio::test]
async fn outbound_supports_all_tfo_modes_end_to_end() {
    let echo = spawn_echo_server(b"").await;
    let (server_tls, ca_pem) = generate_self_signed();
    let backend = Arc::new(TestBackend {
        echo_addr: echo,
        fallback_addr: echo,
        last_user: parking_lot::Mutex::new(None),
        fail_dial: AtomicUsize::new(0),
        udp_hits: Arc::new(AtomicUsize::new(0)),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let inbound = Inbound {
        users: vec![User {
            name: None,
            password: "secret".into(),
        }],
        tls: Some(server_tls),
        padding_scheme: None,
        fallback: None,
        fallback_for_alpn: None,
        allow_udp: true,
        tfo: calibox_transport::net::Tfo::On,
        congestion: None,
    };
    tokio::spawn(prepare_with_listener(listener, "anytls-tfo".into(), inbound, backend).unwrap());

    for raw_tfo in [
        serde_json::json!(false),
        serde_json::json!(true),
        serde_json::json!("auto"),
    ] {
        let cfg: Proxy = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1",
            "port": listen_addr.port(),
            "password": "secret",
            "tfo": raw_tfo,
            "disable-reuse": true,
            "tls": {
                "server-name": "localhost",
                "alpn": ["h2"],
                "ca": ca_pem.lines().collect::<Vec<_>>()
            }
        }))
        .unwrap();
        let out = Outbound::new(cfg).unwrap();
        let mut s = out
            .connect(Flow::new(
                Target::from(echo),
                Origin::new("test", "127.0.0.1:1010".parse().unwrap()),
            ))
            .await
            .unwrap();
        s.write_all(b"tfo-ok").await.unwrap();
        let mut buf = [0u8; 6];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tfo-ok");
    }
}

#[tokio::test]
async fn end_to_end_tcp_pool_reuse_padding_update_uot_and_fallback() {
    let echo = spawn_echo_server(b"").await;
    let fallback = spawn_echo_server(b"FB:").await;
    let (server_tls, ca_pem) = generate_self_signed();
    let backend = Arc::new(TestBackend {
        echo_addr: echo,
        fallback_addr: fallback,
        last_user: parking_lot::Mutex::new(None),
        fail_dial: AtomicUsize::new(0),
        udp_hits: Arc::new(AtomicUsize::new(0)),
    });

    let custom_padding = vec![
        "stop=4".to_string(),
        "0=16-16".to_string(),
        "1=120-200".to_string(),
        "2=200-300,c,300-400".to_string(),
        "3=100-150".to_string(),
    ];
    let expected_custom_md5 = md5_lower_hex(custom_padding.join("\n").as_bytes());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    let inbound = Inbound {
        users: vec![
            User {
                name: Some("alice".into()),
                password: "pw-alice".into(),
            },
            User {
                name: Some("bob".into()),
                password: "pw-bob".into(),
            },
        ],
        tls: Some(server_tls),
        padding_scheme: Some(custom_padding),
        fallback: Some(FallbackTarget {
            server: "127.0.0.1".into(),
            port: fallback.port(),
        }),
        fallback_for_alpn: None,
        allow_udp: true,
        tfo: Default::default(),
        congestion: None,
    };
    let server_fut =
        prepare_with_listener(listener, "anytls-test".into(), inbound, backend.clone()).unwrap();
    tokio::spawn(server_fut);

    let out = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "pw-bob".into(),
        tls: ClientTls {
            server_name: Some("localhost".into()),
            alpn: Some(vec!["h2".into()]),
            ca: Some(ca_pem.lines().map(String::from).collect()),
            ..Default::default()
        },
        idle_session_check_interval: Some(Duration::from_millis(100)),
        idle_session_timeout: Some(Duration::from_secs(5)),
        min_idle_session: 0,
        client_metadata: Some("test-client".into()),
        disable_reuse: false,
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })
    .unwrap();

    // 1. First stream connects, triggers `cmdUpdatePaddingScheme` hot-reload, and returns to idle pool on drop!
    {
        let mut s1 = out
            .connect(Flow::new(
                Target::from(echo),
                Origin::new("test", "127.0.0.1:1000".parse().unwrap()),
            ))
            .await
            .unwrap();
        s1.write_all(b"hello-1").await.unwrap();
        let mut b1 = [0u8; 7];
        s1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"hello-1");
        assert_eq!(*backend.last_user.lock(), Some(1)); // bob == index 1
    }

    // Verify dynamic `cmdUpdatePaddingScheme` updated the client's PaddingFactory!
    assert_eq!(
        out.client().shared_padding().current().md5_hex(),
        expected_custom_md5
    );
    assert_eq!(out.client().idle_count(), 1);
    assert_eq!(out.client().active_session_count(), 1);

    // 2. Second stream reuses the exact same pooled TLS session (`active_session_count == 1`)!
    {
        let mut s2 = out
            .connect(Flow::new(
                Target::from(echo),
                Origin::new("test", "127.0.0.1:1001".parse().unwrap()),
            ))
            .await
            .unwrap();
        assert_eq!(out.client().active_session_count(), 1);
        s2.write_all(b"hello-reused").await.unwrap();
        let mut b2 = [0u8; 12];
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"hello-reused");
    }

    // 3. Protocol v2 `CMD_SYNACK` error propagation when remote dial fails!
    backend.fail_dial.store(1, Ordering::Relaxed);
    {
        let mut s_fail = out
            .connect(Flow::new(
                Target::from(echo),
                Origin::new("test", "127.0.0.1:1003".parse().unwrap()),
            ))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = s_fail.read(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("simulated remote dial refusal"));
    }
    backend.fail_dial.store(0, Ordering::Relaxed);

    // 4. Test UoT v2 end-to-end (`is_connect = 0` packet mode)
    let mut udp = out
        .associate(Flow::new(
            Target::new(Host::Ip("127.0.0.1".parse().unwrap()), 5353),
            Origin::new("test", "127.0.0.1:1002".parse().unwrap()),
        ))
        .await
        .unwrap()
        .unwrap();
    udp.send(b"dns-ping".to_vec()).await.unwrap();
    let pong = udp.recv().await.unwrap();
    assert_eq!(pong, b"dns-ping");
    assert_eq!(udp.reply_peer(), Some("127.0.0.1:5353".parse().unwrap()));
    assert!(backend.udp_hits.load(Ordering::Relaxed) >= 1);

    // 5. Wrong-password / HTTP active probe fallback test (replays exact prefix bytes!)
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_inbound = Inbound {
        users: vec![User {
            name: None,
            password: "right".into(),
        }],
        tls: None,
        padding_scheme: None,
        fallback: Some(FallbackTarget {
            server: "127.0.0.1".into(),
            port: fallback.port(),
        }),
        fallback_for_alpn: None,
        allow_udp: true,
        tfo: Default::default(),
        congestion: None,
    };
    tokio::spawn(
        prepare_with_listener(fb_listener, "fb-test".into(), fb_inbound, backend).unwrap(),
    );
    let mut probe = TcpStream::connect(fb_addr).await.unwrap();
    let probe_msg = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    probe.write_all(probe_msg).await.unwrap();
    let mut resp = vec![0u8; 3 + probe_msg.len()];
    probe.read_exact(&mut resp).await.unwrap();
    assert!(resp.starts_with(b"FB:"));
    assert_eq!(&resp[3..], probe_msg);

    let decoded_tls: ClientTls = serde_json::from_value(serde_json::json!({
        "disable-sni": true,
        "server-name": "localhost",
        "ca": ca_pem.lines().collect::<Vec<_>>(),
        "alpn": ["h2"]
    }))
    .unwrap();
    assert!(decoded_tls.disable_sni);
    let nosni = |tls: ClientTls| {
        Outbound::new(Proxy {
            server: "127.0.0.1".into(),
            port: listen_addr.port(),
            password: "pw-alice".into(),
            tls,
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: 0,
            client_metadata: None,
            disable_reuse: true,
            allow_udp: false,
            tfo: Default::default(),
            happy_eyeballs: Default::default(),
            congestion: None,
        })
        .unwrap()
    };
    for untrusted in [
        ClientTls {
            ca: None,
            ..decoded_tls.clone()
        },
        ClientTls {
            server_name: Some("other.example".into()),
            ..decoded_tls.clone()
        },
    ] {
        let flow = Flow::new(
            Target::from(echo),
            Origin::new("test", "127.0.0.1:1008".parse().unwrap()),
        );
        assert!(nosni(untrusted).connect(flow).await.is_err());
    }
    let out_nosni = nosni(decoded_tls);
    let mut s_nosni = out_nosni
        .connect(Flow::new(
            Target::from(echo),
            Origin::new("test", "127.0.0.1:1009".parse().unwrap()),
        ))
        .await
        .unwrap();
    s_nosni.write_all(b"nosni-ok").await.unwrap();
    let mut b_nosni = [0u8; 8];
    s_nosni.read_exact(&mut b_nosni).await.unwrap();
    assert_eq!(&b_nosni, b"nosni-ok");
}

#[test]
fn b6_idle_timers_adopt_sub_5s_and_5s_values_and_reject_zero() {
    let parse = |json: serde_json::Value| -> Result<Outbound> {
        let cfg: Proxy = serde_json::from_value(json)?;
        Outbound::new(cfg)
    };

    let out = parse(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "password": "secret",
        "idle-session-check-interval": "500ms",
        "idle-session-timeout": 5
    }))
    .unwrap();
    assert_eq!(
        out.client().idle_check_interval(),
        Duration::from_millis(500)
    );
    assert_eq!(out.client().idle_timeout(), Duration::from_secs(5));

    let defaults = parse(serde_json::json!({
        "server": "127.0.0.1",
        "port": 443,
        "password": "secret"
    }))
    .unwrap();
    assert_eq!(
        defaults.client().idle_check_interval(),
        Duration::from_secs(30)
    );
    assert_eq!(defaults.client().idle_timeout(), Duration::from_secs(30));

    for bad in [
        serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "password": "secret",
            "idle-session-check-interval": 0
        }),
        serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "password": "secret",
            "idle-session-check-interval": "0s"
        }),
        serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "password": "secret",
            "idle-session-timeout": 0
        }),
        serde_json::json!({
            "server": "127.0.0.1",
            "port": 443,
            "password": "secret",
            "idle-session-timeout": "0s"
        }),
    ] {
        assert!(parse(bad).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn b3_slow_target_and_concurrent_syns_preserve_session_while_dead_link_switches() {
    use crate::frame::{CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK, format_settings};
    use crate::padding::SharedPadding;
    use crate::session::{Session, SessionClient};

    struct DelayBackend;

    #[async_trait]
    impl Handler for DelayBackend {
        async fn connect(&self, flow: Flow) -> Result<Stream> {
            match flow.target.port {
                8080 => tokio::time::sleep(Duration::from_secs(8)).await,
                9999 => tokio::time::sleep(Duration::from_secs(60)).await,
                _ => {}
            }
            let (a, mut b) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = b.read(&mut buf).await {
                    if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(a))
        }
    }

    let backend: Arc<dyn Handler> = Arc::new(DelayBackend);
    let padding = Arc::new(PaddingFactory::default_scheme());
    let dials = Arc::new(AtomicUsize::new(0));
    let dials_c = Arc::clone(&dials);
    let backend_c = Arc::clone(&backend);
    let padding_c = Arc::clone(&padding);
    let blackhole = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let blackhole_c = Arc::clone(&blackhole);

    let client = SessionClient::new(
        "pw".into(),
        "test/1".into(),
        Duration::from_secs(30),
        Duration::from_secs(30),
        0,
        Arc::new(move || {
            dials_c.fetch_add(1, Ordering::AcqRel);
            let backend = Arc::clone(&backend_c);
            let padding = Arc::clone(&padding_c);
            let bh = Arc::clone(&blackhole_c);
            Box::pin(async move {
                let (c_io, mut s_raw) = tokio::io::duplex(65536);
                let (mut proxy_s, server_io) = tokio::io::duplex(65536);
                // Strip client auth header `[32B hash || u16 pad0_len || pad0]` before `run_server`.
                tokio::spawn(async move {
                    let mut auth = [0u8; 34];
                    if s_raw.read_exact(&mut auth).await.is_err() {
                        return;
                    }
                    let pad0 = u16::from_be_bytes([auth[32], auth[33]]) as usize;
                    let mut skip = vec![0u8; pad0];
                    if pad0 > 0 && s_raw.read_exact(&mut skip).await.is_err() {
                        return;
                    }
                    let (mut sr, mut sw) = tokio::io::split(s_raw);
                    let (mut pr, mut pw) = tokio::io::split(proxy_s);
                    let bh2 = Arc::clone(&bh);
                    let c2s = async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh.load(Ordering::Acquire) {
                                std::future::pending::<()>().await;
                            }
                            if pw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let s2c = async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = pr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh2.load(Ordering::Acquire) {
                                std::future::pending::<()>().await;
                            }
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let _ = tokio::join!(
                        c2s,
                        s2c,
                        Session::run_server(
                            Box::new(server_io),
                            "in".into(),
                            "127.0.0.1:1".parse().unwrap(),
                            0,
                            true,
                            padding,
                            backend,
                        )
                    );
                });
                Ok(Box::new(c_io) as Stream)
            })
        }),
    );

    // 1. Warm session with stream 1 so `peer_version == 2` is negotiated and session enters `idle_pool`.
    {
        let mut s1 = client
            .create_stream(&Target::new("127.0.0.1", 80))
            .await
            .unwrap();
        s1.write_all(b"warm").await.unwrap();
        let mut out = [0u8; 4];
        s1.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"warm");
    }
    assert_eq!(dials.load(Ordering::Acquire), 1);

    // 2. Reused stream 2 dials a slow 8s target (> 3s) without killing the session!
    {
        let mut s_slow = client
            .create_stream(&Target::new("127.0.0.1", 8080))
            .await
            .unwrap();
        s_slow.write_all(b"slow-8s").await.unwrap();
        let mut out = [0u8; 7];
        s_slow.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"slow-8s");
    }
    assert_eq!(
        dials.load(Ordering::Acquire),
        1,
        "8s slow target must reuse the healthy v2 session via heartbeats"
    );

    // 3. Single hanging stream (> 35s) fails only itself while keeping a sibling stream and session alive!
    let (c_raw, mut s_raw) = tokio::io::duplex(65536);
    let sess = Session::new_client(
        99,
        Box::new(c_raw),
        "pw",
        "test/1",
        SharedPadding::default(),
    )
    .await
    .unwrap();
    let srv_task = tokio::spawn(async move {
        let mut hdr = [0u8; 34];
        s_raw.read_exact(&mut hdr).await.unwrap();
        let pad0 = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
        let mut skip = vec![0u8; pad0];
        if pad0 > 0 {
            s_raw.read_exact(&mut skip).await.unwrap();
        }
        while let Ok(Some(f)) = read_frame(&mut s_raw).await {
            match f.cmd {
                CMD_SETTINGS => {
                    let mut rep = Vec::new();
                    let ss = format_settings(&[("v", "2")]);
                    encode_frame(&mut rep, CMD_SERVER_SETTINGS, 0, &ss);
                    s_raw.write_all(&rep).await.unwrap();
                }
                CMD_SYN if f.stream_id == 1 || f.stream_id == 3 => {
                    let mut rep = Vec::new();
                    encode_frame(&mut rep, CMD_SYNACK, f.stream_id, &[]);
                    s_raw.write_all(&rep).await.unwrap();
                }
                crate::frame::CMD_HEART_REQUEST => {
                    let mut rep = Vec::new();
                    encode_frame(&mut rep, crate::frame::CMD_HEART_RESPONSE, f.stream_id, &[]);
                    s_raw.write_all(&rep).await.unwrap();
                }
                CMD_PSH if f.stream_id == 1 => {
                    // First PSH on stream 1 is target address; echo subsequent data payloads.
                    if f.data == b"alive" {
                        let mut rep = Vec::new();
                        encode_frame(&mut rep, CMD_PSH, 1, &f.data);
                        s_raw.write_all(&rep).await.unwrap();
                    }
                }
                _ => {}
            }
        }
    });
    let mut active_s1 = sess
        .open_stream(&Target::new("127.0.0.1", 80), None)
        .await
        .unwrap();
    tokio::task::yield_now().await;
    // Open stream 2 (never gets SYNACK) and stream 3 (gets immediate SYNACK) concurrently:
    // stream 3's SYNACK must NOT cancel stream 2's watcher!
    let mut hung_s2 = sess
        .open_stream(&Target::new("127.0.0.1", 9999), None)
        .await
        .unwrap();
    let _fast_s3 = sess
        .open_stream(&Target::new("127.0.0.1", 80), None)
        .await
        .unwrap();
    let mut tmp = [0u8; 8];
    let err = hung_s2.read(&mut tmp).await.unwrap_err();
    assert!(err.to_string().contains("synack timeout"));
    assert!(
        !sess.is_closed(),
        "per-stream synack timeout must not kill healthy session"
    );
    active_s1.write_all(b"alive").await.unwrap();
    let mut alive_out = [0u8; 5];
    active_s1.read_exact(&mut alive_out).await.unwrap();
    assert_eq!(&alive_out, b"alive");
    sess.close().await;
    srv_task.abort();

    // 4. Silently dead underlying tunnel IS detected via unanswered heartbeat and replaced with a new session!
    blackhole.store(true, Ordering::Release);
    {
        let mut s_dead = client
            .create_stream(&Target::new("127.0.0.1", 80))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        assert!(s_dead.read(&mut buf).await.is_err());
    }
    blackhole.store(false, Ordering::Release);
    {
        let mut s_fresh = client
            .create_stream(&Target::new("127.0.0.1", 80))
            .await
            .unwrap();
        s_fresh.write_all(b"recovered").await.unwrap();
        let mut out = [0u8; 9];
        s_fresh.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"recovered");
    }
    assert_eq!(
        dials.load(Ordering::Acquire),
        2,
        "dead session must be closed and replaced by a new underlying dial"
    );
}

struct DuplexEchoHandler;

#[async_trait]
impl Handler for DuplexEchoHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok(n) = server.read(&mut buf).await {
                if n == 0 || server.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        Ok(None)
    }
}

#[tokio::test]
async fn authenticated_sessions_exceed_handshake_cap_and_accept_new_connections() {
    let (server_tls, ca_pem) = generate_self_signed();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let inbound = Inbound {
        users: vec![User {
            name: None,
            password: "secret".into(),
        }],
        tls: Some(server_tls),
        padding_scheme: None,
        fallback: None,
        fallback_for_alpn: None,
        allow_udp: false,
        tfo: Default::default(),
        congestion: None,
    };
    tokio::spawn(
        prepare_with_listener(
            listener,
            "anytls-many".into(),
            inbound,
            Arc::new(DuplexEchoHandler),
        )
        .unwrap(),
    );

    let make_outbound = || {
        Outbound::new(Proxy {
            server: "127.0.0.1".into(),
            port: listen_addr.port(),
            password: "secret".into(),
            tls: ClientTls {
                server_name: Some("localhost".into()),
                alpn: Some(vec!["h2".into()]),
                ca: Some(ca_pem.lines().map(String::from).collect()),
                ..Default::default()
            },
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: 0,
            client_metadata: None,
            disable_reuse: true,
            allow_udp: false,
            tfo: Default::default(),
            happy_eyeballs: Default::default(),
            congestion: None,
        })
        .unwrap()
    };

    let out = Arc::new(make_outbound());
    let mut active_streams: Vec<Stream> = Vec::with_capacity(600);
    for batch in 0..10 {
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..60 {
            let out = Arc::clone(&out);
            let n = batch * 60 + idx;
            set.spawn(async move {
                let mut stream = out
                    .connect(Flow::new(
                        Target::new("127.0.0.1", 8080),
                        Origin::new("test", "127.0.0.1:10000".parse().unwrap()),
                    ))
                    .await
                    .unwrap();
                let msg = format!("ok-{n:03}");
                stream.write_all(msg.as_bytes()).await.unwrap();
                let mut reply = vec![0u8; msg.len()];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, msg.as_bytes());
                stream
            });
        }
        while let Some(res) = set.join_next().await {
            active_streams.push(res.unwrap());
        }
    }
    assert_eq!(active_streams.len(), 600);

    // With 600 authenticated connections still open, connection #601 must succeed.
    let mut extra = out
        .connect(Flow::new(
            Target::new("127.0.0.1", 8080),
            Origin::new("test", "127.0.0.1:10001".parse().unwrap()),
        ))
        .await
        .unwrap();
    extra.write_all(b"conn-601").await.unwrap();
    let mut buf = [0u8; 8];
    extra.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"conn-601");
    drop(extra);
    drop(active_streams);
}

#[tokio::test]
async fn stalled_handshakes_cap_at_512_reject_excess_and_recover_when_released() {
    use crate::inbound::HANDSHAKE_CONCURRENCY_LIMIT;

    let (server_tls, ca_pem) = generate_self_signed();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let inbound = Inbound {
        users: vec![User {
            name: None,
            password: "secret".into(),
        }],
        tls: Some(server_tls),
        padding_scheme: None,
        fallback: None,
        fallback_for_alpn: None,
        allow_udp: false,
        tfo: Default::default(),
        congestion: None,
    };
    tokio::spawn(
        prepare_with_listener(
            listener,
            "anytls-cap".into(),
            inbound,
            Arc::new(DuplexEchoHandler),
        )
        .unwrap(),
    );

    let mut stalled = Vec::with_capacity(HANDSHAKE_CONCURRENCY_LIMIT);
    for _ in 0..HANDSHAKE_CONCURRENCY_LIMIT {
        stalled.push(TcpStream::connect(listen_addr).await.unwrap());
    }

    // Wait briefly for the accept loop to dequeue all 512 sockets into `handle_connection`,
    // then confirm the 513th TCP socket is immediately closed by the server.
    let mut rejected = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut excess = TcpStream::connect(listen_addr).await.unwrap();
        let mut byte = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(100), excess.read(&mut byte)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                rejected = true;
                break;
            }
            Err(_) => drop(excess),
            Ok(Ok(_)) => panic!("unexpected data from unauthenticated server"),
        }
    }
    assert!(
        rejected,
        "connection beyond 512 stalled handshakes must be closed"
    );

    let out = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "secret".into(),
        tls: ClientTls {
            server_name: Some("localhost".into()),
            alpn: Some(vec!["h2".into()]),
            ca: Some(ca_pem.lines().map(String::from).collect()),
            ..Default::default()
        },
        idle_session_check_interval: None,
        idle_session_timeout: None,
        min_idle_session: 0,
        client_metadata: None,
        disable_reuse: true,
        allow_udp: false,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })
    .unwrap();

    assert!(
        out.connect(Flow::new(
            Target::new("127.0.0.1", 8080),
            Origin::new("test", "127.0.0.1:10002".parse().unwrap()),
        ))
        .await
        .is_err()
    );

    // Release the 512 stalled handshakes and verify new connections recover.
    drop(stalled);
    let mut recovered = None;
    for _ in 0..40 {
        if let Ok(s) = out
            .connect(Flow::new(
                Target::new("127.0.0.1", 8080),
                Origin::new("test", "127.0.0.1:10003".parse().unwrap()),
            ))
            .await
        {
            recovered = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let mut stream = recovered.expect("inbound must recover after stalled handshakes close");
    stream.write_all(b"recovered-ok").await.unwrap();
    let mut reply = [0u8; 12];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"recovered-ok");
}

#[tokio::test]
async fn inbound_accept_loop_survives_transient_listener_errors() {
    use crate::inbound::prepare_with_accept;

    let (server_tls, ca_pem) = generate_self_signed();
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let listen_addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = Arc::clone(&calls);
    let listener_cl = Arc::clone(&listener);

    let inbound = Inbound {
        users: vec![User {
            name: None,
            password: "secret".into(),
        }],
        tls: Some(server_tls),
        padding_scheme: None,
        fallback: None,
        fallback_for_alpn: None,
        allow_udp: false,
        tfo: Default::default(),
        congestion: None,
    };

    let server_fut = prepare_with_accept(
        move || {
            let step = calls_cl.fetch_add(1, Ordering::SeqCst);
            let listener = Arc::clone(&listener_cl);
            async move {
                match step {
                    0 => Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "simulated peer abort",
                    )),
                    1 => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "simulated accept timeout",
                    )),
                    _ => listener.accept().await,
                }
            }
        },
        "anytls-err".into(),
        inbound,
        Arc::new(DuplexEchoHandler),
    )
    .unwrap();
    let server_task = tokio::spawn(server_fut);

    let out = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen_addr.port(),
        password: "secret".into(),
        tls: ClientTls {
            server_name: Some("localhost".into()),
            alpn: Some(vec!["h2".into()]),
            ca: Some(ca_pem.lines().map(String::from).collect()),
            ..Default::default()
        },
        idle_session_check_interval: None,
        idle_session_timeout: None,
        min_idle_session: 0,
        client_metadata: None,
        disable_reuse: true,
        allow_udp: false,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })
    .unwrap();

    let mut stream = out
        .connect(Flow::new(
            Target::new("127.0.0.1", 8080),
            Origin::new("test", "127.0.0.1:10004".parse().unwrap()),
        ))
        .await
        .unwrap();
    stream.write_all(b"still-running").await.unwrap();
    let mut reply = [0u8; 13];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"still-running");
    assert!(calls.load(Ordering::SeqCst) >= 3);
    assert!(!server_task.is_finished());
    server_task.abort();
}

#[tokio::test]
async fn oversized_padding_scheme_from_server_closes_session_without_applying() {
    use crate::frame::{
        CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME,
        format_settings,
    };
    use crate::padding::SharedPadding;
    use crate::session::Session;

    for bad_scheme in [
        "stop=4\n1=2147483647-2147483647\n".to_owned(),
        format!(
            "stop=4\n1={}\n",
            std::iter::repeat_n("65535", 5)
                .collect::<Vec<_>>()
                .join(",")
        ),
    ] {
        let (c_raw, mut s_raw) = tokio::io::duplex(65536);
        let shared_padding = SharedPadding::default();
        let initial_md5 = shared_padding.current().md5_hex().to_owned();
        let sess = Session::new_client(1, Box::new(c_raw), "pw", "test/1", shared_padding.clone())
            .await
            .unwrap();

        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 34];
            s_raw.read_exact(&mut hdr).await.unwrap();
            let pad0 = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            if pad0 > 0 {
                let mut skip = vec![0u8; pad0];
                s_raw.read_exact(&mut skip).await.unwrap();
            }
            while let Ok(Some(f)) = read_frame(&mut s_raw).await {
                match f.cmd {
                    CMD_SETTINGS => {
                        let mut rep = Vec::new();
                        let ss = format_settings(&[("v", "2")]);
                        encode_frame(&mut rep, CMD_SERVER_SETTINGS, 0, &ss);
                        s_raw.write_all(&rep).await.unwrap();
                    }
                    CMD_SYN => {
                        let mut rep = Vec::new();
                        encode_frame(&mut rep, CMD_SYNACK, f.stream_id, &[]);
                        encode_frame(
                            &mut rep,
                            CMD_UPDATE_PADDING_SCHEME,
                            0,
                            bad_scheme.as_bytes(),
                        );
                        s_raw.write_all(&rep).await.unwrap();
                        break;
                    }
                    _ => {}
                }
            }
            // Keep server end open briefly so only client-initiated close can end the session.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let mut stream = sess
            .open_stream(&Target::new("127.0.0.1", 80), None)
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("session must close promptly after invalid padding update");
        assert!(matches!(read_res, Ok(0) | Err(_)));
        assert!(sess.is_closed());
        assert_eq!(shared_padding.current().md5_hex(), initial_md5);
        assert!(
            sess.open_stream(&Target::new("127.0.0.1", 80), None)
                .await
                .is_err()
        );
        srv.abort();
    }
}

#[test]
fn contradictory_settings_are_rejected() {
    use serde_json::json;
    let (mut server_tls, ca_pem) = generate_self_signed();
    let ca: Vec<_> = ca_pem.lines().map(str::to_owned).collect();
    let outbound = |password: &str, tls: serde_json::Value| {
        let config = json!({"server": "127.0.0.1", "port": 443, "password": password, "tls": tls});
        Outbound::new(serde_json::from_value(config).unwrap()).map(drop)
    };
    outbound("secret", json!({"ca": ca})).unwrap();
    assert!(outbound("", json!({"ca": ca})).is_err());
    assert!(outbound("secret", json!({"ca": ca, "ca-file": "ca.pem"})).is_err());
    assert!(outbound("secret", json!({"ca": ca, "disable-cert-verify": true})).is_err());

    server_tls.client_ca = Some(ca);
    crate::tls::build_server_config(&server_tls).unwrap();
    server_tls.client_ca_file = Some("ca.pem".into());
    let error = crate::tls::build_server_config(&server_tls).unwrap_err();
    assert!(error.to_string().contains("mutually exclusive"));
}
