use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_proxy::{Inbound, Outbound, Proxy, serve};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use serde_json::{Value, from_value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy, duplex, split},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(5);
const HOST: &str = "target.invalid";

#[test]
fn public_contract() {
    fn check_serve<F>(_: fn(TcpListener, String, Inbound, Arc<dyn Handler>) -> F)
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
    }
    check_serve(serve);
    let build: fn(Proxy) -> Result<Outbound> = Outbound::new;
    let proxy = from_value(json!({"type":"https","server":"localhost","port":443})).unwrap();
    let _: Arc<dyn Handler> = Arc::new(build(proxy).unwrap());
    let invalid = json!({"type":"https","server":"localhost","port":443,
                         "tls":{"server_name":"proxy.invalid"}});
    assert!(from_value::<Proxy>(invalid).is_err());
}

#[derive(Default)]
struct Recorder {
    flows: Mutex<Vec<Flow>>,
    origin: Option<SocketAddr>,
}

#[async_trait]
impl Handler for Recorder {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        if flow.target.host == "blocked.invalid" {
            bail!("denied");
        }
        self.flows.lock().unwrap().push(flow);
        if let Some(addr) = self.origin {
            return Ok(Box::new(TcpStream::connect(addr).await?));
        }
        let (client, echo) = duplex(4096);
        let (mut rx, mut tx) = split(echo);
        tokio::spawn(async move { copy(&mut rx, &mut tx).await });
        Ok(Box::new(client))
    }

    async fn exchange(&self, flow: Flow, mut payload: Vec<u8>) -> Result<Vec<u8>> {
        self.flows.lock().unwrap().push(flow);
        payload.reverse();
        Ok(payload)
    }
}

fn flow(host: &str) -> Flow {
    Flow::new(
        Target::new(host, 8443),
        Origin::new("test", "127.0.0.1:12345".parse().unwrap()),
    )
}

async fn listen(config: Value, handler: Arc<dyn Handler>) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(serve(
        listener,
        "local".into(),
        from_value(config)?,
        handler,
    ));
    Ok(addr)
}

async fn tunnel_roundtrip(protocol: &str) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let auth = json!({"username":"unit","password":"test"});
    let mut inbound = json!({"type":protocol,"users":[auth]});
    let mut proxy = json!({"type":protocol,"auth":auth,"server":"127.0.0.1"});
    if protocol == "https" {
        let tls = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, tls.cert.pem())?;
        std::fs::write(&key, tls.key_pair.serialize_pem())?;
        inbound["tls"] = json!({"certs":[{"cert-file":cert, "key-file":key}]});
        proxy["tls"] = json!({"ca-file":cert, "server-name":"proxy.invalid"});
    }
    let recorder = Arc::new(Recorder::default());
    let addr = listen(inbound, recorder.clone()).await?;
    proxy["port"] = json!(addr.port());
    let outbound = Outbound::new(from_value(proxy.clone())?)?;
    for host in [HOST, "192.0.2.1", "2001:db8::1"] {
        let mut stream = outbound.connect(flow(host)).await?;
        stream.write_all(b"hello").await?;
        let mut data = [0; 5];
        stream.read_exact(&mut data).await?;
        assert_eq!(&data, b"hello");
        let last = recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(last.target.host, host);
        assert_eq!(last.target.port, 8443);
        assert_eq!(last.origin.client.inbound, "local");
        assert!(last.origin.client.source.ip().is_loopback());
    }
    assert!(outbound.connect(flow("blocked.invalid")).await.is_err());
    if protocol == "socks5" {
        let bytes = outbound.exchange(flow(HOST), vec![1, 2, 3]).await?;
        assert_eq!(bytes, [3, 2, 1]);
        let last = recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(last.target.host, HOST);
        assert_eq!(last.target.port, 8443);
    } else {
        assert!(outbound.exchange(flow(HOST), vec![1]).await.is_err());
    }
    if protocol == "https" {
        let mut invalid_name = proxy.clone();
        invalid_name["tls"]["server-name"] = json!("other.invalid");
        let invalid = Outbound::new(from_value(invalid_name)?)?;
        assert!(invalid.connect(flow(HOST)).await.is_err());
    }
    proxy["auth"]["password"] = json!("wrong");
    let bad_auth = Outbound::new(from_value(proxy)?)?;
    assert!(bad_auth.connect(flow(HOST)).await.is_err());
    assert!(recorder.flows.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn http_connect() -> Result<()> {
    timeout(LIMIT, tunnel_roundtrip("http")).await?
}

#[tokio::test]
async fn https_connect() -> Result<()> {
    timeout(LIMIT, tunnel_roundtrip("https")).await?
}

#[tokio::test]
async fn socks5_tcp_and_udp() -> Result<()> {
    timeout(LIMIT, tunnel_roundtrip("socks5")).await?
}

#[tokio::test]
async fn plain_http_forwards_body_and_rewrites_headers() -> Result<()> {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let recorder = Arc::new(Recorder {
            origin: Some(origin.local_addr()?),
            ..Recorder::default()
        });
        let addr = listen(json!({"type":"http"}), recorder.clone()).await?;
        let mut client = TcpStream::connect(addr).await?;
        client
            .write_all(
                b"POST http://target.invalid:8080/a?q=1 HTTP/1.1\r\n\
            Host: ignored.invalid\r\nConnection: close, X-Local\r\n\
            X-Local: drop\r\nProxy-Authorization: Basic dummy\r\n\
            Content-Length: 4\r\n\r\nbody",
            )
            .await?;
        let mut server = BufReader::new(origin.accept().await?.0);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(server.read_line(&mut headers).await?, 0);
        }
        let headers = headers.to_lowercase();
        assert!(headers.starts_with("post /a?q=1 http/1.1\r\n"));
        assert!(headers.contains("host: target.invalid:8080\r\n"));
        assert!(!headers.contains("x-local"));
        assert!(!headers.contains("proxy-authorization"));
        let mut body = [0; 4];
        server.read_exact(&mut body).await?;
        assert_eq!(&body, b"body");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let mut response = String::new();
        client.read_to_string(&mut response).await?;
        assert!(response.ends_with("\r\n\r\nok"));
        let last = recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(last.target.host, HOST);
        assert_eq!(last.target.port, 8080);
        assert_eq!(last.origin.client.source, client.local_addr()?);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn plain_http_routes_each_keep_alive_request() -> Result<()> {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let recorder = Arc::new(Recorder {
            origin: Some(origin.local_addr()?),
            ..Recorder::default()
        });
        let addr = listen(json!({"type":"http"}), recorder.clone()).await?;
        let mut client = TcpStream::connect(addr).await?;
        client
            .write_all(
                b"GET http://one.invalid/a HTTP/1.1\r\nHost: one.invalid\r\n\r\n\
            GET /b HTTP/1.1\r\nHost: two.invalid:8888\r\nConnection: close\r\n\r\n",
            )
            .await?;
        for path in ["/a", "/b"] {
            let mut server = BufReader::new(origin.accept().await?.0);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(server.read_line(&mut headers).await?, 0);
            }
            assert!(headers.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            server.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
        }
        let mut response = String::new();
        client.read_to_string(&mut response).await?;
        assert_eq!(response.matches("HTTP/1.1 204").count(), 2);
        let flows = recorder.flows.lock().unwrap();
        assert_eq!(flows.len(), 2);
        assert_eq!(
            (flows[0].target.host.to_string(), flows[0].target.port),
            ("one.invalid".to_owned(), 80)
        );
        assert_eq!(
            (flows[1].target.host.to_string(), flows[1].target.port),
            ("two.invalid".to_owned(), 8888)
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn marks_of_http_requests_stay_in_the_proxy() -> Result<()> {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let recorder = Arc::new(Recorder {
            origin: Some(origin.local_addr()?),
            ..Recorder::default()
        });
        let addr = listen(json!({"type":"mixed"}), recorder.clone()).await?;
        let mut client = TcpStream::connect(addr).await?;
        client
            .write_all(
                b"GET http://one.invalid/ HTTP/1.1\r\nHost: one.invalid\r\n\
            X-Calibox-Mark: work\r\n\r\n\
            GET http://two.invalid/ HTTP/1.1\r\nHost: two.invalid\r\nConnection: close\r\n\r\n",
            )
            .await?;
        for _ in 0..2 {
            let mut server = BufReader::new(origin.accept().await?.0);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(server.read_line(&mut headers).await?, 0);
            }
            assert!(!headers.to_lowercase().contains("calibox"), "{headers}");
            server.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
        }
        client.read_to_string(&mut String::new()).await?;
        // Each request has its own.
        let labels: Vec<_> = recorder.flows.lock().unwrap().drain(..).collect();
        let labels: Vec<_> = labels
            .iter()
            .map(|flow| flow.origin.ingress.label.as_deref())
            .collect();
        assert_eq!(labels, [Some("work"), None]);

        for (marks, status, label) in [
            ("x-calibox-mark:  dev tools \r\n", "200", Some("dev tools")),
            ("X-Calibox-Mark: a\r\nX-Calibox-Mark: b\r\n", "400", None),
            ("X-Calibox-Mark:\r\n", "400", None),
            ("X-Calibox-Mark: a/b\r\n", "400", None),
        ] {
            let mut client = BufReader::new(TcpStream::connect(addr).await?);
            let request = format!("CONNECT three.invalid:443 HTTP/1.1\r\n{marks}\r\n");
            client.write_all(request.as_bytes()).await?;
            let mut line = String::new();
            client.read_line(&mut line).await?;
            assert!(line.starts_with(&format!("HTTP/1.1 {status}")), "{line}");
            let flow = recorder.flows.lock().unwrap().pop();
            assert_eq!(flow.is_some(), status == "200");
            assert_eq!(flow.and_then(|f| f.origin.ingress.label).as_deref(), label);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn connect_preserves_early_bytes() -> Result<()> {
    timeout(LIMIT, async {
        let addr = listen(json!({"type":"http"}), Arc::new(Recorder::default())).await?;
        let mut client = BufReader::new(TcpStream::connect(addr).await?);
        client
            .write_all(
                b"CONNECT target.invalid:443 HTTP/1.1\r\nHost: target.invalid:443\r\n\r\nearly",
            )
            .await?;
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(client.read_line(&mut headers).await?, 0);
        }
        assert!(headers.starts_with("HTTP/1.1 200"));
        let mut bytes = [0; 5];
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"early");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn socks_udp_pins_source_and_discards_fragments() -> Result<()> {
    timeout(LIMIT, async {
        let recorder = Arc::new(Recorder::default());
        let addr = listen(json!({"type":"socks5"}), recorder.clone()).await?;
        let mut control = TcpStream::connect(addr).await?;
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut reply = [0; 12];
        control.read_exact(&mut reply).await?;
        assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::new(addr.ip(), u16::from_be_bytes([reply[10], reply[11]]));
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let mut packet = [0, 0, 1, 1, 192, 0, 2, 3, 0, 53, 1, 2];
        other.send_to(&packet, relay).await?;
        packet[2] = 0;
        let mut buf = [0; 64];
        for _ in 0..2 {
            socket.send_to(&packet, relay).await?;
            let (n, peer) = socket.recv_from(&mut buf).await?;
            assert_eq!(peer, relay);
            assert_eq!(&buf[..n], &[0, 0, 0, 1, 192, 0, 2, 3, 0, 53, 2, 1]);
            other.send_to(&packet, relay).await?;
        }
        let flows = recorder.flows.lock().unwrap();
        assert_eq!(flows.len(), 2);
        for flow in flows.iter() {
            assert_eq!(flow.origin.client.source, socket.local_addr()?);
            assert_eq!(flow.target.host, "192.0.2.3");
            assert_eq!(flow.target.port, 53);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn mixed_serves_http_and_socks5_with_shared_auth() -> Result<()> {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let recorder = Arc::new(Recorder {
            origin: Some(origin.local_addr()?),
            ..Recorder::default()
        });
        let users = json!([
            {"username": "alice", "password": "pw1"},
            {"username": "bob", "password": "pw2"}
        ]);
        let addr = listen(json!({"type": "mixed", "users": users}), recorder.clone()).await?;

        // 1. Plain HTTP via mixed port using alice (user index 0)
        let mut client = TcpStream::connect(addr).await?;
        let basic_alice =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "alice:pw1");
        client
            .write_all(
                format!(
                    "GET http://plain.invalid/hi HTTP/1.1\r\nHost: plain.invalid\r\n\
                     Proxy-Authorization: Basic {basic_alice}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut server = BufReader::new(origin.accept().await?.0);
        let mut req_headers = String::new();
        while !req_headers.ends_with("\r\n\r\n") {
            assert_ne!(server.read_line(&mut req_headers).await?, 0);
        }
        assert!(req_headers.starts_with("GET /hi HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let mut resp = String::new();
        client.read_to_string(&mut resp).await?;
        assert!(resp.ends_with("\r\n\r\nok"));
        let last = recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(
            (
                last.target.host.to_string(),
                last.target.port,
                last.origin.client.user
            ),
            ("plain.invalid".to_owned(), 80, Some(0))
        );

        // 2. HTTP CONNECT via mixed port using bob (user index 1)
        let echo_recorder = Arc::new(Recorder::default());
        let echo_addr = listen(
            json!({"type": "mixed", "users": users}),
            echo_recorder.clone(),
        )
        .await?;
        let http_out = Outbound::new(from_value(json!({
            "type": "http",
            "server": "127.0.0.1",
            "port": echo_addr.port(),
            "auth": {"username": "bob", "password": "pw2"}
        }))?)?;
        let mut s = http_out.connect(flow(HOST)).await?;
        s.write_all(b"http").await?;
        let mut buf = [0; 4];
        s.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"http");
        let last = echo_recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(
            (
                last.target.host.to_string(),
                last.target.port,
                last.origin.client.user
            ),
            (HOST.to_owned(), 8443, Some(1))
        );

        // 3. SOCKS5 CONNECT + UDP via same mixed port using alice (user index 0)
        let socks_out = Outbound::new(from_value(json!({
            "type": "socks5",
            "server": "127.0.0.1",
            "port": echo_addr.port(),
            "auth": {"username": "alice", "password": "pw1"}
        }))?)?;
        let mut s = socks_out.connect(flow(HOST)).await?;
        s.write_all(b"sock").await?;
        s.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"sock");
        let last = echo_recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(
            (
                last.target.host.to_string(),
                last.target.port,
                last.origin.client.user
            ),
            (HOST.to_owned(), 8443, Some(0))
        );

        let udp = socks_out.exchange(flow(HOST), vec![1, 2, 3]).await?;
        assert_eq!(udp, [3, 2, 1]);
        let last = echo_recorder.flows.lock().unwrap().pop().unwrap();
        assert_eq!(
            (
                last.target.host.to_string(),
                last.target.port,
                last.origin.client.user
            ),
            (HOST.to_owned(), 8443, Some(0))
        );

        // 4. Bad credentials rejected on both HTTP and SOCKS5
        for proto in ["http", "socks5"] {
            let bad = Outbound::new(from_value(json!({
                "type": proto,
                "server": "127.0.0.1",
                "port": echo_addr.port(),
                "auth": {"username": "alice", "password": "wrong"}
            }))?)?;
            assert!(bad.connect(flow(HOST)).await.is_err());
        }
        assert!(echo_recorder.flows.lock().unwrap().is_empty());

        // 5. Mixed validation enforces both HTTP Basic and SOCKS5 RFC 1929 constraints
        let colon: Inbound = from_value(json!({
            "type": "mixed",
            "users": [{"username": "a:b", "password": "pw"}]
        }))?;
        assert!(colon.check().is_err());
        let too_long: Inbound = from_value(json!({
            "type": "mixed",
            "users": [{"username": "a".repeat(256), "password": "pw"}]
        }))?;
        assert!(too_long.check().is_err());
        let empty_users: Inbound = from_value(json!({
            "type": "mixed",
            "users": []
        }))?;
        assert!(empty_users.check().is_err());
        for proto in ["http", "https", "socks5", "mixed"] {
            assert!(
                from_value::<Inbound>(json!({
                    "type": proto,
                    "auth": {"username": "a", "password": "b"}
                }))
                .is_err(),
                "{proto} inbound must reject single-user auth"
            );
        }
        let with_tls: Inbound = from_value(json!({
            "type": "mixed",
            "tls": {"certs": [{"cert-file": "c.pem", "key-file": "k.pem"}]}
        }))?;
        assert!(with_tls.check().is_err());
        let mixed_out: Proxy = from_value(json!({
            "type": "mixed",
            "server": "127.0.0.1",
            "port": 7890
        }))?;
        assert!(Outbound::new(mixed_out).is_err());
        Ok(())
    })
    .await?
}

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) + 1;
    for chunk in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let bytes = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[tokio::test]
async fn coalesced_outbound_handshake_and_payload_preserve_bytes_and_stream_types() -> Result<()> {
    timeout(LIMIT, async {
        // 1. SOCKS5 outbound: server coalesces CONNECT reply + 6 KiB early banner in a single write.
        let socks_listener = TcpListener::bind("127.0.0.1:0").await?;
        let socks_port = socks_listener.local_addr()?.port();
        let early_socks = deterministic_bytes(0x11, 6000);
        let tail_socks = deterministic_bytes(0x22, 4096);
        let early_socks_srv = early_socks.clone();
        let tail_socks_srv = tail_socks.clone();
        let socks_srv = tokio::spawn(async move {
            // Connection 1: no early bytes -> bare TcpStream.
            let (mut s1, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s1.read_exact(&mut g).await.unwrap();
            s1.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s1.read_exact(&mut req).await.unwrap();
            s1.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();

            // Connection 2: CONNECT reply + early payload coalesced in one write.
            let (mut s2, _) = socks_listener.accept().await.unwrap();
            s2.read_exact(&mut g).await.unwrap();
            s2.write_all(&[5, 0]).await.unwrap();
            s2.read_exact(&mut req).await.unwrap();
            let mut coalesced = vec![5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
            coalesced.extend_from_slice(&early_socks_srv);
            s2.write_all(&coalesced).await.unwrap();
            let mut ping = [0u8; 4];
            s2.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s2.write_all(&tail_socks_srv).await.unwrap();
        });

        let socks_out = Outbound::new(from_value(json!({
            "type": "socks5",
            "server": "127.0.0.1",
            "port": socks_port
        }))?)?;
        let clean = socks_out.connect(flow("127.0.0.1")).await?;
        assert!(
            (clean.as_ref() as &dyn std::any::Any).is::<TcpStream>(),
            "unprefixed SOCKS5 stream must remain raw TcpStream for splice"
        );
        drop(clean);

        let mut pref = socks_out.connect(flow("127.0.0.1")).await?;
        assert!(
            (pref.as_ref() as &dyn std::any::Any)
                .is::<calibox_transport::relay::PrefixedTcpStream>(),
            "coalesced SOCKS5 stream must be PrefixedTcpStream for splice"
        );
        pref.write_all(b"PING").await?;
        let mut got = Vec::new();
        pref.read_to_end(&mut got).await?;
        let mut expected = early_socks;
        expected.extend_from_slice(&tail_socks);
        assert_eq!(got, expected);
        socks_srv.await?;

        // 2. Plain HTTP outbound: 100 Continue + 200 OK + 9 KiB early payload coalesced in one write.
        let http_listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_port = http_listener.local_addr()?.port();
        let early_http = deterministic_bytes(0x33, 9000);
        let early_http_srv = early_http.clone();
        let http_srv = tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).await.unwrap();
                assert!(n > 0);
                hdr.extend_from_slice(&b[..n]);
            }
            let mut resp = b"HTTP/1.1 100 Continue\r\n\r\n\
                HTTP/1.1 200 Connection established\r\nProxy-Agent: calibox-test\r\n\r\n"
                .to_vec();
            resp.extend_from_slice(&early_http_srv);
            s.write_all(&resp).await.unwrap();
        });

        let http_out = Outbound::new(from_value(json!({
            "type": "http",
            "server": "127.0.0.1",
            "port": http_port
        }))?)?;
        let mut hstream = http_out.connect(flow(HOST)).await?;
        assert!(
            (hstream.as_ref() as &dyn std::any::Any)
                .is::<calibox_transport::relay::PrefixedTcpStream>(),
            "coalesced plain HTTP CONNECT stream must be PrefixedTcpStream for splice"
        );
        let mut hgot = Vec::new();
        hstream.read_to_end(&mut hgot).await?;
        assert_eq!(hgot, early_http);
        http_srv.await?;

        // 3. HTTPS outbound: TLS 1.3 server coalesces HTTP 200 + 24 KiB early payload, and NEVER exposes raw TCP.
        let dir = tempfile::tempdir()?;
        let tls_gen = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, tls_gen.cert.pem())?;
        std::fs::write(&key, tls_gen.key_pair.serialize_pem())?;
        let acceptor = calibox_link::tls::server_acceptor(&from_value(json!({
            "certs": [{"cert-file": cert, "key-file": key}]
        }))?)?;

        let https_listener = TcpListener::bind("127.0.0.1:0").await?;
        let https_port = https_listener.local_addr()?.port();
        let early_https = deterministic_bytes(0x44, 24_000);
        let early_https_srv = early_https.clone();
        let https_srv = tokio::spawn(async move {
            let (raw, _) = https_listener.accept().await.unwrap();
            let mut tls_s = acceptor.accept(raw).await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls_s.read(&mut b).await.unwrap();
                assert!(n > 0);
                hdr.extend_from_slice(&b[..n]);
            }
            let mut resp = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
            resp.extend_from_slice(&early_https_srv);
            tls_s.write_all(&resp).await.unwrap();
            tls_s.shutdown().await.unwrap();
        });

        let https_out = Outbound::new(from_value(json!({
            "type": "https",
            "server": "127.0.0.1",
            "port": https_port,
            "tls": {"ca-file": cert, "server-name": "proxy.invalid"}
        }))?)?;
        let s = https_out.connect(flow(HOST)).await?;
        let mut s = match calibox_transport::relay::take_raw_tcp(s) {
            Ok(_) => panic!("HTTPS outbound must never unwrap as raw TCP"),
            Err(s) => s,
        };
        let mut sgot = Vec::new();
        s.read_to_end(&mut sgot).await?;
        assert_eq!(sgot, early_https);
        https_srv.await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn half_close_and_large_bidirectional_transfer_across_socks5_http_https() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let tls_gen = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, tls_gen.cert.pem())?;
        std::fs::write(&key, tls_gen.key_pair.serialize_pem())?;

        for protocol in ["socks5", "http", "https"] {
            let origin = TcpListener::bind("127.0.0.1:0").await?;
            let origin_addr = origin.local_addr()?;
            let recorder = Arc::new(Recorder {
                origin: Some(origin_addr),
                ..Recorder::default()
            });
            let mut inbound = json!({"type": protocol});
            let mut proxy = json!({"type": protocol, "server": "127.0.0.1"});
            if protocol == "https" {
                inbound["tls"] = json!({"certs": [{"cert-file": cert, "key-file": key}]});
                proxy["tls"] = json!({"ca-file": cert, "server-name": "proxy.invalid"});
            }
            let addr = listen(inbound, recorder).await?;
            proxy["port"] = json!(addr.port());
            let outbound = Outbound::new(from_value(proxy)?)?;

            // A. Client half-closes first while server continues streaming 256 KiB download.
            let down_payload = deterministic_bytes(0x51, 256 * 1024);
            let down_srv = down_payload.clone();
            let accept_a = tokio::spawn(async move {
                let (mut srv, _) = origin.accept().await.unwrap();
                let mut req = Vec::new();
                srv.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, b"REQUEST-BEFORE-FIN");
                srv.write_all(&down_srv).await.unwrap();
                srv.shutdown().await.unwrap();
                origin
            });
            let mut client_a = outbound.connect(flow("127.0.0.1")).await?;
            client_a.write_all(b"REQUEST-BEFORE-FIN").await?;
            client_a.shutdown().await?;
            let mut got_down = Vec::new();
            client_a.read_to_end(&mut got_down).await?;
            assert_eq!(
                got_down, down_payload,
                "{protocol} client-half-close failed"
            );
            let origin = accept_a.await?;

            // B. Server half-closes first while client continues uploading 256 KiB.
            let up_payload = deterministic_bytes(0x62, 256 * 1024);
            let up_expected = up_payload.clone();
            let accept_b = tokio::spawn(async move {
                let (mut srv, _) = origin.accept().await.unwrap();
                srv.write_all(b"SERVER-BANNER-FIN").await.unwrap();
                srv.shutdown().await.unwrap();
                let mut got_up = Vec::new();
                srv.read_to_end(&mut got_up).await.unwrap();
                assert_eq!(got_up, up_expected);
                origin
            });
            let mut client_b = outbound.connect(flow("127.0.0.1")).await?;
            let mut banner = Vec::new();
            client_b.read_to_end(&mut banner).await?;
            assert_eq!(
                banner, b"SERVER-BANNER-FIN",
                "{protocol} server-half-close failed"
            );
            client_b.write_all(&up_payload).await?;
            client_b.shutdown().await?;
            let origin = accept_b.await?;

            // C. Large-block (1.5 MiB each way) simultaneous bidirectional transfer.
            let bidi_up = deterministic_bytes(0x73, 1536 * 1024);
            let bidi_down = deterministic_bytes(0x84, 1536 * 1024);
            let bidi_up_exp = bidi_up.clone();
            let bidi_down_srv = bidi_down.clone();
            let accept_c = tokio::spawn(async move {
                let (srv, _) = origin.accept().await.unwrap();
                let (mut srx, mut stx) = tokio::io::split(srv);
                let w = tokio::spawn(async move {
                    for chunk in bidi_down_srv.chunks(65_536) {
                        stx.write_all(chunk).await.unwrap();
                    }
                    stx.shutdown().await.unwrap();
                });
                let mut got = Vec::with_capacity(bidi_up_exp.len());
                srx.read_to_end(&mut got).await.unwrap();
                w.await.unwrap();
                assert_eq!(got, bidi_up_exp);
            });
            let client_c = outbound.connect(flow("127.0.0.1")).await?;
            let (mut crx, mut ctx) = tokio::io::split(client_c);
            let cw = tokio::spawn(async move {
                for chunk in bidi_up.chunks(49_152) {
                    ctx.write_all(chunk).await.unwrap();
                }
                ctx.shutdown().await.unwrap();
            });
            let mut cgot = Vec::with_capacity(bidi_down.len());
            crx.read_to_end(&mut cgot).await?;
            cw.await?;
            accept_c.await?;
            assert_eq!(
                cgot, bidi_down,
                "{protocol} large bidirectional transfer mismatch"
            );
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn outbound_peer_errors_reject_cleanly() -> Result<()> {
    timeout(LIMIT, async {
        // 1. SOCKS5 method rejection, command REP!=0, and mid-handshake EOF.
        let socks_err = TcpListener::bind("127.0.0.1:0").await?;
        let socks_port = socks_err.local_addr()?.port();
        let srv = tokio::spawn(async move {
            // Case 1: method rejected [5, 0xff].
            let (mut s, _) = socks_err.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[5, 0xff]).await.unwrap();
            drop(s);

            // Case 2: REP = 5 (Connection refused).
            let (mut s, _) = socks_err.accept().await.unwrap();
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            drop(s);

            // Case 3: immediate EOF.
            let (s, _) = socks_err.accept().await.unwrap();
            drop(s);
        });
        let socks_out = Outbound::new(from_value(json!({
            "type": "socks5",
            "server": "127.0.0.1",
            "port": socks_port
        }))?)?;
        for _ in 0..3 {
            assert!(socks_out.connect(flow("127.0.0.1")).await.is_err());
        }
        srv.await?;

        // 2. HTTP CONNECT 407, 502, malformed status line, and mid-header EOF.
        let http_err = TcpListener::bind("127.0.0.1:0").await?;
        let http_port = http_err.local_addr()?.port();
        let hsrv = tokio::spawn(async move {
            for reply in [
                &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
                &b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..],
                &b"NOT_HTTP_AT_ALL\r\n\r\n"[..],
                &b"HTTP/1.1 200 Partial"[..],
            ] {
                let (mut s, _) = http_err.accept().await.unwrap();
                let mut tmp = [0u8; 256];
                let _ = s.read(&mut tmp).await;
                let _ = s.write_all(reply).await;
                drop(s);
            }
        });
        let http_out = Outbound::new(from_value(json!({
            "type": "http",
            "server": "127.0.0.1",
            "port": http_port
        }))?)?;
        for _ in 0..4 {
            assert!(http_out.connect(flow(HOST)).await.is_err());
        }
        hsrv.await?;

        // 3. HTTPS untrusted CA certificate must fail certificate verification.
        let dir = tempfile::tempdir()?;
        let server_cert = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let other_ca = rcgen::generate_simple_self_signed(vec!["other-ca.invalid".into()])?;
        let srv_cert_file = dir.path().join("srv.pem");
        let srv_key_file = dir.path().join("srv.key");
        let wrong_ca_file = dir.path().join("wrong-ca.pem");
        std::fs::write(&srv_cert_file, server_cert.cert.pem())?;
        std::fs::write(&srv_key_file, server_cert.key_pair.serialize_pem())?;
        std::fs::write(&wrong_ca_file, other_ca.cert.pem())?;
        let addr = listen(
            json!({
                "type": "https",
                "tls": {"certs": [{"cert-file": srv_cert_file, "key-file": srv_key_file}]}
            }),
            Arc::new(Recorder::default()),
        )
        .await?;
        let untrusted = Outbound::new(from_value(json!({
            "type": "https",
            "server": "127.0.0.1",
            "port": addr.port(),
            "tls": {"ca-file": wrong_ca_file, "server-name": "proxy.invalid"}
        }))?)?;
        assert!(untrusted.connect(flow(HOST)).await.is_err());
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn https_outbound_via_dialer_proxy_preserves_coalesced_connect_payload() -> Result<()> {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir()?;
        let tls_gen = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()])?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, tls_gen.cert.pem())?;
        std::fs::write(&key, tls_gen.key_pair.serialize_pem())?;
        let inner_acceptor = calibox_link::tls::server_acceptor(&from_value(json!({
            "certs": [{"cert-file": cert, "key-file": key}]
        }))?)?;

        // Inner HTTPS proxy: writes HTTP 200 + 16 KiB early payload in one single TLS write.
        let inner_listener = TcpListener::bind("127.0.0.1:0").await?;
        let inner_addr = inner_listener.local_addr()?;
        let early = deterministic_bytes(0x91, 16 * 1024);
        let tail = deterministic_bytes(0x92, 4096);
        let early_srv = early.clone();
        let tail_srv = tail.clone();
        let inner_srv = tokio::spawn(async move {
            let (raw, _) = inner_listener.accept().await.unwrap();
            let mut tls = inner_acceptor.accept(raw).await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut b).await.unwrap();
                assert!(n > 0);
                hdr.extend_from_slice(&b[..n]);
            }
            let mut resp = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
            resp.extend_from_slice(&early_srv);
            tls.write_all(&resp).await.unwrap();
            tls.flush().await.unwrap();
            let mut ping = [0u8; 4];
            tls.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ECHO");
            tls.write_all(&tail_srv).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        // Outer HTTPS proxy acts as dialer-proxy so inner HTTPS Outbound receives a non-TcpStream socket.
        let outer_recorder = Arc::new(Recorder {
            origin: Some(inner_addr),
            ..Recorder::default()
        });
        let outer_addr = listen(
            json!({
                "type": "https",
                "tls": {"certs": [{"cert-file": cert, "key-file": key}]}
            }),
            outer_recorder,
        )
        .await?;
        let dialer_out = Arc::new(Outbound::new(from_value(json!({
            "type": "https",
            "server": "127.0.0.1",
            "port": outer_addr.port(),
            "tls": {"ca-file": cert, "server-name": "proxy.invalid"}
        }))?)?);
        let upstream = calibox_transport::Upstream {
            dialer: Some(calibox_transport::Dialer::new(dialer_out)),
            ..Default::default()
        };
        let chained_https = Outbound::new(from_value(json!({
            "type": "https",
            "server": "127.0.0.1",
            "port": inner_addr.port(),
            "tls": {"ca-file": cert, "server-name": "proxy.invalid"}
        }))?)?
        .with_upstream(upstream);

        let stream = chained_https.connect(flow(HOST)).await?;
        let mut stream = match calibox_transport::relay::take_raw_tcp(stream) {
            Ok(_) => panic!("chained HTTPS outbound must never unwrap as raw TCP"),
            Err(s) => s,
        };
        stream.write_all(b"ECHO").await?;
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await?;
        let mut expected = early;
        expected.extend_from_slice(&tail);
        assert_eq!(got, expected);
        inner_srv.await?;
        Ok(())
    })
    .await?
}

struct DirectTcpHandler;

#[async_trait]
impl Handler for DirectTcpHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = SocketAddr::new(
            flow.target
                .host
                .ip()
                .ok_or_else(|| anyhow::anyhow!("expected IP target"))?,
            flow.target.port,
        );
        Ok(Box::new(TcpStream::connect(addr).await?))
    }
}

#[tokio::test]
async fn socks5_rfc_edge_cases_and_error_replies() -> Result<()> {
    timeout(LIMIT, async {
        let no_auth_addr = listen(json!({"type": "socks5"}), Arc::new(DirectTcpHandler)).await?;
        let auth_addr = listen(
            json!({
                "type": "mixed",
                "users": [{"username": "alice", "password": "secret"}]
            }),
            Arc::new(DirectTcpHandler),
        )
        .await?;

        // 1. NMETHODS = 0 (05 00) returns 05 FF before closing on both no-auth and auth servers.
        for addr in [no_auth_addr, auth_addr] {
            let mut s = TcpStream::connect(addr).await?;
            s.write_all(&[5, 0]).await?;
            let mut rep = [0u8; 2];
            s.read_exact(&mut rep).await?;
            assert_eq!(rep, [5, 0xff]);
            let mut eof = [0u8; 1];
            assert_eq!(s.read(&mut eof).await?, 0);
        }

        // 2. RFC 1929 subnegotiation errors (empty username, empty password, both empty, bad version)
        //    all return 01 01 instead of closing silently.
        for subneg in [
            &[1u8, 0, 6, b's', b'e', b'c', b'r', b'e', b't'][..],
            &[1, 5, b'a', b'l', b'i', b'c', b'e', 0][..],
            &[1, 0, 0][..],
            &[
                2, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
            ][..],
            &[2][..],
        ] {
            let mut s = TcpStream::connect(auth_addr).await?;
            s.write_all(&[5, 1, 2]).await?;
            let mut method = [0u8; 2];
            s.read_exact(&mut method).await?;
            assert_eq!(method, [5, 2]);

            s.write_all(subneg).await?;
            let mut auth_rep = [0u8; 2];
            s.read_exact(&mut auth_rep).await?;
            assert_eq!(auth_rep, [1, 1], "subneg={subneg:?}");
            let mut eof = [0u8; 1];
            assert_eq!(s.read(&mut eof).await?, 0);
        }

        // 3. Request header with RSV != 0 (05 01 01 ...) or VER != 5 returns a failure reply
        //    instead of closing silently.
        for (req, expected_rep) in [
            (&[5u8, 1, 1, 1, 127, 0, 0, 1, 0, 80][..], 1u8),
            (&[4, 1, 0, 1, 127, 0, 0, 1, 0, 80][..], 1),
            (&[5, 1, 0, 3, 0, 0, 80][..], 1),
            (&[5, 1, 0, 9, 127, 0, 0, 1, 0, 80][..], 8),
            (&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80][..], 7),
        ] {
            let mut s = TcpStream::connect(no_auth_addr).await?;
            s.write_all(&[5, 1, 0]).await?;
            let mut method = [0u8; 2];
            s.read_exact(&mut method).await?;
            assert_eq!(method, [5, 0]);

            s.write_all(req).await?;
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).await?;
            assert_eq!(
                rep,
                [5, expected_rep, 0, 1, 0, 0, 0, 0, 0, 0],
                "req={req:?}"
            );
            let mut eof = [0u8; 1];
            assert_eq!(s.read(&mut eof).await?, 0);
        }

        // 4. Connecting to a refused port returns REP = 5 (Connection refused).
        let closed_probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        let closed_port = closed_probe.local_addr()?.port();
        drop(closed_probe);

        let mut s = TcpStream::connect(no_auth_addr).await?;
        s.write_all(&[5, 1, 0]).await?;
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await?;
        assert_eq!(method, [5, 0]);

        let port_be = closed_port.to_be_bytes();
        s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_be[0], port_be[1]])
            .await?;
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await?;
        assert_eq!(rep, [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut eof = [0u8; 1];
        assert_eq!(s.read(&mut eof).await?, 0);

        Ok(())
    })
    .await?
}

struct AlternatePortUdpHandler {
    alt_reply_peer: SocketAddr,
}

#[async_trait]
impl Handler for AlternatePortUdpHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        bail!("unused")
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        struct AltDatagram {
            reply: Option<Vec<u8>>,
            peer: SocketAddr,
        }
        #[async_trait]
        impl calibox_transport::udp::Datagram for AltDatagram {
            async fn send(&mut self, mut packet: Vec<u8>) -> Result<()> {
                packet.reverse();
                self.reply = Some(packet);
                Ok(())
            }
            async fn recv(&mut self) -> Result<Vec<u8>> {
                match self.reply.take() {
                    Some(pkt) => Ok(pkt),
                    None => std::future::pending().await,
                }
            }
            fn reply_peer(&self) -> Option<SocketAddr> {
                Some(self.peer)
            }
        }
        Ok(Some(Box::new(AltDatagram {
            reply: None,
            peer: self.alt_reply_peer,
        })))
    }
}

#[tokio::test]
async fn socks5_udp_preserves_alternate_reply_port_end_to_end() -> Result<()> {
    timeout(LIMIT, async {
        let alt_peer: SocketAddr = "127.0.0.1:19284".parse()?;
        let addr = listen(
            json!({"type": "socks5", "fullcone": true}),
            Arc::new(AlternatePortUdpHandler {
                alt_reply_peer: alt_peer,
            }),
        )
        .await?;
        let socks_out = Outbound::new(from_value(json!({
            "type": "socks5",
            "server": "127.0.0.1",
            "port": addr.port()
        }))?)?;

        let mut assoc = socks_out
            .associate(Flow::new(
                Target::new("127.0.0.1", 19283),
                Origin::new("test", "127.0.0.1:50000".parse()?),
            ))
            .await?
            .expect("SOCKS5 UDP association");
        assoc.send(vec![10, 20, 30]).await?;
        let got = assoc.recv().await?;
        assert_eq!(got, vec![30, 20, 10]);
        assert_eq!(assoc.reply_peer(), Some(alt_peer));
        Ok(())
    })
    .await?
}
