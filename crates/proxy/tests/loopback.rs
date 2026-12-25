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
