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

#[test]
fn outbound_rejects_tfo() {
    let cfg = Proxy {
        server: "127.0.0.1".into(),
        port: 443,
        password: "secret".into(),
        tls: ClientTls::default(),
        idle_session_check_interval: Some(Duration::from_secs(30)),
        idle_session_timeout: Some(Duration::from_secs(30)),
        min_idle_session: 0,
        client_metadata: None,
        disable_reuse: false,
        allow_udp: true,
        tfo: calibox_transport::net::Tfo::Auto,
        happy_eyeballs: Default::default(),
        congestion: None,
    };
    assert!(Outbound::new(cfg).is_err());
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
