//! Real CLI and protocol listeners. Only the dialers can resolve edge.invalid.
use anyhow::{Context, Result, ensure};
use calibox_transport::{
    Flow, Handler, Stream,
    udp::{Association, Connected},
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    sync::mpsc,
    time::timeout,
};

struct Bridge(mpsc::UnboundedSender<String>);

#[async_trait::async_trait]
impl Handler for Bridge {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(flow.host == "edge.invalid");
        self.0.send(format!("{}-tcp", flow.inbound))?;
        Ok(Box::new(
            TcpStream::connect(("127.0.0.1", flow.port)).await?,
        ))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        ensure!(matches!(flow.host.as_str(), "edge.invalid" | "127.0.0.1"));
        self.0.send(format!("{}-udp", flow.inbound))?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(("127.0.0.1", flow.port)).await?;
        Ok(Some(Box::new(Connected(socket))))
    }
}

struct Echo;

#[async_trait::async_trait]
impl Handler for Echo {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(flow.host == "target.invalid");
        let (app, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(server);
            tokio::io::copy(&mut read, &mut write).await
        });
        Ok(Box::new(app))
    }
    async fn exchange(&self, flow: Flow, packet: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(flow.host == "target.invalid");
        Ok(packet)
    }
}

async fn listen(mut config: Value, handler: Arc<dyn Handler>) -> Result<u16> {
    loop {
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        config["listen"] = json!(addr);
        let listener = calibox_inbound::Listener::new(&serde_json::from_value(config.clone())?)?;
        match listener.start(handler.clone()).await {
            Ok(task) => {
                tokio::spawn(task);
                return Ok(addr.port());
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

struct Controller {
    addr: SocketAddr,
    secret: String,
    client: Client,
}

impl Controller {
    async fn request(&self, method: Method, path: &str, body: &str, status: u16) -> Result<Value> {
        let response = self
            .client
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(&self.secret)
            .body(body.to_owned())
            .send()
            .await?;
        assert_eq!(response.status().as_u16(), status, "{path}");
        let bytes = response.bytes().await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    async fn set(&self, node: &str, choice: &str, status: u16) -> Result<()> {
        self.request(
            Method::PUT,
            &format!("/dialers/{node}"),
            &json!({"name":choice}).to_string(),
            status,
        )
        .await?;
        Ok(())
    }
    async fn get(&self, path: &str) -> Result<Value> {
        self.request(Method::GET, path, "", 200).await
    }
}

fn flow(port: u16) -> Flow {
    Flow {
        user: None,
        inbound: "test".into(),
        source: ([127, 0, 0, 1], 1234).into(),
        host: "target.invalid".into(),
        port,
        ingress: Default::default(),
    }
}
async fn tcp(stream: &mut Stream) -> Result<()> {
    stream.write_u8(42).await?;
    assert_eq!(stream.read_u8().await?, 42);
    Ok(())
}
async fn udp(session: &mut Association) -> Result<()> {
    session.send(vec![9, 8, 7]).await?;
    assert_eq!(session.recv().await?, [9, 8, 7]);
    Ok(())
}

#[tokio::test]
async fn switches_live_tcp_udp_and_quic() -> Result<()> {
    timeout(Duration::from_secs(30), exercise()).await?
}

async fn exercise() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let secret = dir
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let ca = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&ca, cert.cert.pem())?;
    std::fs::write(&key, cert.key_pair.serialize_pem())?;
    let (tx, mut events) = mpsc::unbounded_channel();
    let bridge = Arc::new(Bridge(tx));
    let a = listen(json!({"type":"socks5","name":"a"}), bridge.clone()).await?;
    let b = listen(json!({"type":"socks5","name":"b"}), bridge.clone()).await?;
    let http = listen(json!({"type":"http","name":"http"}), bridge).await?;
    let socks = listen(json!({"type":"socks5","name":"edge"}), Arc::new(Echo)).await?;
    let https = listen(
        json!({"type":"https","name":"https","tls":{"certs":[{"cert-file":ca,"key-file":key}]}}),
        Arc::new(Echo),
    )
    .await?;
    let ss = listen(
        json!({"type":"ss","name":"ss","cipher":"aes-128-gcm","password":secret}),
        Arc::new(Echo),
    )
    .await?;
    let hy = listen(
        json!({"type":"hy2","name":"hy","tls":{"certs":[{"cert-file":ca,"key-file":key}]},"users":[{"auth":secret}]}),
        Arc::new(Echo),
    )
    .await?;
    let input = TcpListener::bind("127.0.0.1:0").await?;
    let control = TcpListener::bind("127.0.0.1:0").await?;
    let addr = input.local_addr()?;
    let api = Controller {
        addr: control.local_addr()?,
        secret,
        client: Client::builder().no_proxy().build()?,
    };
    let config = json!({
        "inbounds":[{"type":"socks5","name":"app","listen":addr}],
        "dns":{"enable":false},
        "api":{"enable":true,"listen":api.addr,"secret":api.secret},
        "outbounds":[
            {"name":"a","type":"socks5","server":"127.0.0.1","port":a},
            {"name":"b","type":"socks5","server":"127.0.0.1","port":b,"allowed-dialer-group":[]},
            {"name":"http","type":"http","server":"127.0.0.1","port":http},
            {"name":"edge","type":"socks5","server":"edge.invalid","port":socks,"dialer-proxy":"pool","allowed-dialer-group":["pool"]},
            {"name":"local","type":"socks5","server":"127.0.0.1","port":socks},
            {"name":"https","type":"https","server":"edge.invalid","port":https,"tls":{"ca-file":ca,"server-name":"localhost"},"dialer-proxy":"pool"},
            {"name":"hy","type":"hy2","server":"edge.invalid","port":hy,"password":api.secret,"tls":{"ca-file":ca,"server-name":"localhost"},"dialer-proxy":"a"},
            {"name":"ss","type":"ss","server":"edge.invalid","port":ss,"cipher":"aes-128-gcm","password":api.secret,"dialer-proxy":"a"},
            {"name":"uot","type":"ss","server":"edge.invalid","port":ss,"cipher":"aes-128-gcm","password":api.secret,"udp-over-tcp":true,"dialer-proxy":"http"}
        ],
        "groups":[
            {"name":"pool","type":"dialer","switch-behavior":"keep-conn","proxies":["a","b"]},
            {"name":"others","type":"dialer","proxies":["edge","http"]},
            {"name":"shown","type":"dialer","switch-behavior":"keep-conn","proxies":["a","b"],"enable-hidden":false}
        ],
        "route":["DST-PORT,9001,edge","DST-PORT,9002,hy","DST-PORT,9003,ss","DST-PORT,9004,uot","DST-PORT,9005,local","DST-PORT,9006,https","MATCH,REJECT"]
    });
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, config.to_string())?;
    drop((input, control));
    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&path)
        .kill_on_drop(true)
        .spawn()?;
    while TcpStream::connect(api.addr).await.is_err() || TcpStream::connect(addr).await.is_err() {
        ensure!(child.try_wait()?.is_none(), "CLI failed");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let client = calibox_outbound::build(&serde_json::from_value(
        json!({"type":"socks5","name":"app","server":"127.0.0.1","port":addr.port()}),
    )?)?;
    let denied = api
        .client
        .get(format!("http://{}/dialers", api.addr))
        .send()
        .await?;
    assert_eq!(denied.status(), 401);
    for method in [Method::PUT, Method::DELETE] {
        let denied = api
            .client
            .request(method, format!("http://{}/dialers/edge", api.addr))
            .send()
            .await?;
        assert_eq!(denied.status(), 401);
    }
    let groups = api.get("/group").await?;
    let groups = groups["proxies"].as_array().unwrap();
    assert!(groups.iter().any(|group| group["name"] == "shown"));
    assert!(!groups.iter().any(|group| group["name"] == "pool"));
    api.request(Method::GET, "/proxies/pool", "", 404).await?;
    api.request(Method::PUT, "/proxies/pool", r#"{"name":"b"}"#, 400)
        .await?;
    let proxies = api.get("/proxies").await?;
    assert!(proxies["proxies"].get("pool").is_none());
    assert!(proxies["proxies"]["shown"].is_object());
    assert!(
        !proxies["proxies"]["GLOBAL"]["all"]
            .as_array()
            .unwrap()
            .contains(&json!("pool"))
    );
    let snapshot = api.get("/dialers").await?;
    assert!(!snapshot.to_string().contains(&api.secret));
    let edge = &snapshot["dialers"]["edge"];
    assert_eq!(edge["default"], "pool");
    assert_eq!(
        edge["groups"],
        json!([{"name":"pool","all":["a","b"],"now":"a"}])
    );
    assert_eq!(snapshot["dialers"]["b"]["groups"], json!([]));
    assert_eq!(snapshot["dialers"]["a"]["now"], "DIRECT");
    api.set("b", "pool", 400).await?;
    api.set("b", "a", 400).await?;
    api.set("edge", "http", 400).await?;
    api.set("edge", "others", 400).await?;
    api.set("a", "edge", 400).await?; // indirect loop
    api.set("a", "pool", 400).await?;
    api.set("missing", "b", 404).await?;
    let mut old = client.connect(flow(9001)).await?;
    assert_eq!(events.recv().await.unwrap(), "a-tcp");
    let mut old_udp = client.associate(flow(9001)).await?.unwrap();
    udp(&mut old_udp).await?;
    assert_eq!(events.recv().await.unwrap(), "a-tcp");
    assert_eq!(events.recv().await.unwrap(), "a-udp");
    tokio::try_join!(api.set("edge", "b", 204), api.set("ss", "pool", 204))?;
    assert_eq!(api.get("/dialers/edge").await?["now"], "b");
    assert_eq!(api.get("/dialers/ss").await?["selected"], "pool");
    let mut new = client.connect(flow(9001)).await?;
    tcp(&mut new).await?;
    assert_eq!(events.recv().await.unwrap(), "b-tcp");
    assert_eq!(client.exchange(flow(9001), vec![1]).await?, [1]);
    assert_eq!(events.recv().await.unwrap(), "b-tcp");
    assert_eq!(events.recv().await.unwrap(), "b-udp");
    tcp(&mut old).await?;
    udp(&mut old_udp).await?;
    api.request(Method::DELETE, "/dialers/edge", "", 204)
        .await?;
    let mut restored = client.connect(flow(9001)).await?;
    tcp(&mut restored).await?;
    assert_eq!(events.recv().await.unwrap(), "a-tcp");

    let mut ss_stream = client.connect(flow(9003)).await?;
    tcp(&mut ss_stream).await?;
    assert_eq!(events.recv().await.unwrap(), "a-tcp");
    assert_eq!(client.exchange(flow(9003), vec![2]).await?, [2]);
    assert_eq!(events.recv().await.unwrap(), "a-udp");
    assert_eq!(client.exchange(flow(9004), vec![3]).await?, [3]);
    assert_eq!(events.recv().await.unwrap(), "http-tcp");

    let mut quic = client
        .associate(flow(9002))
        .await?
        .context("HY2 association")?;
    udp(&mut quic).await?;
    assert_eq!(events.recv().await.unwrap(), "a-udp");
    let mut old_quic_tcp = client.connect(flow(9002)).await?;
    tcp(&mut old_quic_tcp).await?;
    api.set("hy", "shown", 204).await?;
    api.request(Method::PUT, "/proxies/shown", r#"{"name":"b"}"#, 204)
        .await?;
    let mut another = client.connect(flow(9002)).await?;
    tcp(&mut another).await?;
    assert_eq!(events.recv().await.unwrap(), "b-udp");
    udp(&mut quic).await?;
    tcp(&mut old_quic_tcp).await?;
    api.set("hy", "http", 400).await?;
    assert_eq!(api.get("/dialers/hy").await?["now"], "b");
    let mut secured = client.connect(flow(9006)).await?;
    tcp(&mut secured).await?;
    assert_eq!(events.recv().await.unwrap(), "a-tcp");
    // Bridge rejects numeric TCP targets. Direct would succeed here.
    let mut direct = client.connect(flow(9005)).await?;
    api.set("local", "a", 204).await?;
    assert!(client.connect(flow(9005)).await.is_err());
    // No group sets keep-conn for this node, so its old connection is reset.
    assert!(tcp(&mut direct).await.is_err());
    tcp(&mut another).await?;
    child.kill().await?;
    Ok(())
}
