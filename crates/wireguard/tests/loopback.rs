use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use calibox_transport::{
    Deliver, Flow, Handler, Origin, Stream, Target,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    udp::{Association, Datagram},
};
use calibox_wireguard::Outbound;
use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, RecordType},
};
use serde_json::{Value, json};
use std::{
    net::{SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

const REFUSED: u16 = 9;

/// Answers every connection with an echo, and port 53 as a DNS server.
#[derive(Default)]
struct Internet {
    flows: Mutex<Vec<Flow>>,
}

fn dns_answer(query: &[u8], udp: bool) -> Vec<u8> {
    let query = Message::from_vec(query).unwrap();
    let question = query.queries()[0].clone();
    let mut reply = Message::new();
    reply
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .add_query(question.clone());
    if udp && question.name().to_string().starts_with("big.") {
        reply.set_truncated(true);
    } else if question.query_type() == RecordType::A {
        let data = RData::A("10.7.0.9".parse().unwrap());
        reply.add_answer(Record::from_rdata(question.name().clone(), 60, data));
    }
    reply.to_vec().unwrap()
}

async fn dns_over_tls(stream: tokio::io::DuplexStream) -> std::io::Result<()> {
    let cert = rcgen::generate_simple_self_signed(["dns.test".to_owned()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"dot".to_vec()];
    let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await?;
    while let Ok(len) = stream.read_u16().await {
        let mut query = vec![0; len.into()];
        stream.read_exact(&mut query).await?;
        let reply = dns_answer(&query, false);
        stream.write_u16(reply.len() as u16).await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
    }
    Ok(())
}

async fn dns_over_http(mut stream: tokio::io::DuplexStream) -> std::io::Result<()> {
    let mut request = Vec::new();
    let body = loop {
        request.push(stream.read_u8().await?);
        if request.ends_with(b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
            assert!(head.starts_with("post /dns-query "), "{head}");
            let len = head.split("content-length: ").nth(1).unwrap();
            let mut body = vec![0; len.lines().next().unwrap().parse().unwrap()];
            stream.read_exact(&mut body).await?;
            break body;
        }
    };
    let reply = dns_answer(&body, false);
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        reply.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&reply).await
}

struct Echo {
    port: u16,
    queue: (
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ),
}

#[async_trait::async_trait]
impl Datagram for Echo {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let reply = if self.port == 53 {
            dns_answer(&packet, true)
        } else {
            packet
        };
        Ok(self.queue.0.send(reply)?)
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        Ok(self.queue.1.recv().await.unwrap())
    }
}

#[async_trait::async_trait]
impl Handler for Internet {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let port = flow.target.port;
        self.flows.lock().unwrap().push(flow);
        ensure!(port != REFUSED, "refused");
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if port == 53 {
                let mut query = vec![0; server.read_u16().await?.into()];
                server.read_exact(&mut query).await?;
                let reply = dns_answer(&query, false);
                server.write_u16(reply.len() as u16).await?;
                return server.write_all(&reply).await;
            }
            if port == 853 {
                return dns_over_tls(server).await;
            }
            if port == 8053 {
                return dns_over_http(server).await;
            }
            let (mut rx, mut tx) = tokio::io::split(server);
            tokio::io::copy(&mut rx, &mut tx).await?;
            tx.shutdown().await
        });
        Ok(Box::new(client))
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let port = flow.target.port;
        self.flows.lock().unwrap().push(flow);
        Ok(Some(Box::new(Echo {
            port,
            queue: mpsc::unbounded_channel(),
        })))
    }
    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        self.flows.lock().unwrap().push(flow);
        // The later one of two pings is answered first.
        tokio::time::sleep(Duration::from_millis(200 - 100 * u64::from(echo.seq))).await;
        Ok(IcmpEchoReply {
            id: echo.id,
            seq: echo.seq,
            ttl: 33,
            payload: echo.payload,
        })
    }
}

struct Setup {
    addr: SocketAddr,
    internet: Arc<Internet>,
    server: Value,
    client: Value,
    task: JoinHandle<Result<()>>,
}

fn key_pair() -> (String, String) {
    let secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.as_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

fn serve(addr: SocketAddr, config: &Value, internet: Arc<Internet>) -> JoinHandle<Result<()>> {
    let config = serde_json::from_value(config.clone()).unwrap();
    let service = calibox_wireguard::prepare(
        addr,
        "wg-in".into(),
        config,
        None,
        128 << 10,
        32 << 10,
        internet,
    );
    tokio::spawn(service.unwrap())
}

/// The server binds this address later, and some tests bind it twice. The system never gives a
/// port from this range to another socket on its own.
async fn server_addr() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = std::process::id() as u16 % 10_000;
    loop {
        let port = 20_000 + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if UdpSocket::bind(addr).await.is_ok() {
            return addr;
        }
    }
}

impl Setup {
    async fn new() -> Self {
        let addr = server_addr().await;
        let ((server_key, server_public), (client_key, client_public)) = (key_pair(), key_pair());
        let shared = STANDARD.encode(rand::random::<[u8; 32]>());
        let server = json!({
            "private-key": server_key,
            "forward-icmp": "route",
            "peers": [
                { "public-key": key_pair().1, "allowed-ips": ["10.0.0.0/24"] },
                {
                    "public-key": client_public, "preshared-key": shared,
                    "allowed-ips": ["10.0.0.2/32", "fd00::2/128"],
                },
            ],
        });
        let client = json!({
            "server": "127.0.0.1", "port": addr.port(), "private-key": client_key,
            "public-key": server_public, "preshared-key": shared,
            "addresses": ["10.0.0.2/32", "fd00::2/128"],
        });
        let internet = Arc::new(Internet::default());
        let task = serve(addr, &server, internet.clone());
        Self {
            addr,
            internet,
            server,
            client,
            task,
        }
    }

    fn outbound(&self, changes: Value) -> Outbound {
        let mut config = self.client.clone();
        config
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        Outbound::new(serde_json::from_value(config).unwrap(), 1 << 20).unwrap()
    }
}

fn flow(host: &str, port: u16) -> Flow {
    Flow::new(
        Target::new(host, port),
        Origin::new("test", "127.0.0.1:1".parse().unwrap()),
    )
}

async fn echo(stream: Stream, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| (i * 31 / 7) as u8).collect();
    let (mut rx, mut tx) = tokio::io::split(stream);
    let send = async {
        tx.write_all(&data).await.unwrap();
        tx.shutdown().await.unwrap();
    };
    let mut received = Vec::new();
    let (_, result) = timeout(Duration::from_secs(60), async {
        tokio::join!(send, rx.read_to_end(&mut received))
    })
    .await
    .expect("transfer timed out");
    result.unwrap();
    assert!(
        received == data,
        "received {} of {len} bytes",
        received.len()
    );
}

/// Forwards datagrams both ways, and lets `edit` change or drop them. `true` means to the server.
async fn relay(
    server: SocketAddr,
    edit: impl Fn(bool, &mut Vec<u8>) -> bool + Send + 'static,
) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut buf, mut client) = (vec![0; 65535], None);
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut data = buf[..n].to_vec();
            let up = from != server;
            if up {
                client = Some(from);
            }
            if edit(up, &mut data) {
                let to = if up { server } else { client.unwrap() };
                socket.send_to(&data, to).await.unwrap();
            }
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn carries_tcp() {
    let setup = Setup::new().await;
    let outbound = Arc::new(setup.outbound(json!({})));
    echo(
        outbound.connect(flow("1.2.3.4", 80)).await.unwrap(),
        20 << 20,
    )
    .await;
    echo(
        outbound.connect(flow("2001:db8::1", 443)).await.unwrap(),
        1 << 20,
    )
    .await;
    let many = (0..40).map(|i| {
        let outbound = outbound.clone();
        tokio::spawn(async move {
            echo(
                outbound.connect(flow("1.2.3.4", 1000 + i)).await.unwrap(),
                200_000,
            )
            .await
        })
    });
    for task in many.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    let flows = setup.internet.flows.lock().unwrap();
    assert_eq!(flows.len(), 42);
    assert_eq!(
        flows[0].target,
        calibox_transport::Target::new("1.2.3.4", 80)
    );
    assert_eq!(flows[0].origin.client.inbound, "wg-in");
    assert_eq!(flows[0].origin.client.source.ip().to_string(), "10.0.0.2");
    assert_eq!(flows[1].origin.client.source.ip().to_string(), "fd00::2");
}

#[tokio::test(flavor = "multi_thread")]
async fn carries_udp() {
    let setup = Setup::new().await;
    let outbound = setup.outbound(json!({}));
    for (host, sizes) in [
        ("1.2.3.4", &[1, 1200, 1392][..]),
        ("2001:db8::1", &[1, 1372][..]),
    ] {
        let mut udp = outbound.associate(flow(host, 5000)).await.unwrap().unwrap();
        for size in sizes {
            udp.send(vec![7; *size]).await.unwrap();
            let reply = timeout(Duration::from_secs(5), udp.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, vec![7; *size]);
        }
    }
    let disabled = setup.outbound(json!({ "allow-udp": false }));
    assert!(
        disabled
            .associate(flow("1.2.3.4", 5000))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resolves_domains_through_the_tunnel() {
    let setup = Setup::new().await;
    let outbound = setup.outbound(json!({ "dns": ["10.7.0.1"] }));
    for host in ["example.test", "big.example.test", "EXAMPLE.test."] {
        echo(outbound.connect(flow(host, 80)).await.unwrap(), 1000).await;
    }
    let flows = setup.internet.flows.lock().unwrap();
    let targets: Vec<_> = flows
        .iter()
        .filter(|f| f.target.port == 80)
        .map(|f| f.target.host.to_string())
        .collect();
    assert_eq!(targets, ["10.7.0.9"; 3]);
    // Two names with two record types each over UDP, and one name again over TCP.
    assert_eq!(flows.iter().filter(|f| f.target.port == 53).count(), 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn supports_encrypted_dns_and_server_names() {
    let setup = Setup::new().await;
    let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(|host, port| {
        Box::pin(async move {
            assert_eq!(
                host, "dns.test",
                "only the server may be looked up outside the tunnel"
            );
            Ok(vec![SocketAddr::new("10.7.0.1".parse().unwrap(), port)])
        })
    });
    for (server, port) in [
        ("tcp://10.7.0.1", 53),
        ("tls://10.7.0.1?disable-cert-verify=true", 853),
        ("tls://dns.test?disable-cert-verify=true", 853),
        ("http://10.7.0.1:8053/dns-query", 8053),
    ] {
        setup.internet.flows.lock().unwrap().clear();
        let outbound =
            setup
                .outbound(json!({ "dns": [server] }))
                .with_upstream(calibox_transport::Upstream {
                    resolver: Some(resolver.clone()),
                    ..Default::default()
                });
        echo(
            outbound.connect(flow("example.test", 80)).await.unwrap(),
            1000,
        )
        .await;
        let flows = setup.internet.flows.lock().unwrap();
        assert!(
            flows
                .iter()
                .any(|f| f.target.host == "10.7.0.1" && f.target.port == port),
            "{server}"
        );
        assert_eq!(flows.last().unwrap().target.host, "10.7.0.9", "{server}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_the_next_dns_server() {
    let setup = Setup::new().await;
    // The first one refuses connections.
    let servers = json!(["tcp://10.7.0.2:9", "10.7.0.1"]);
    let outbound = setup.outbound(json!({ "dns": servers }));
    echo(
        outbound.connect(flow("example.test", 80)).await.unwrap(),
        1000,
    )
    .await;
}

/// Several at once, because both sides have to lose the right packets to get stuck.
#[tokio::test(flavor = "multi_thread")]
async fn survives_packet_loss() {
    let transfers = (0..16).map(|_| {
        tokio::spawn(async {
            let setup = Setup::new().await;
            let port = relay(setup.addr, |_, data| {
                data.len() < 200 || rand::random::<u8>() >= 5
            })
            .await;
            let outbound = setup.outbound(json!({ "port": port }));
            echo(
                outbound.connect(flow("1.2.3.4", 80)).await.unwrap(),
                300_000,
            )
            .await;
        })
    });
    for transfer in transfers.collect::<Vec<_>>() {
        transfer.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_and_strips_reserved_bytes() {
    let setup = Setup::new().await;
    let port = relay(setup.addr, |up, data| {
        if up {
            assert_eq!(data[1..4], [1, 2, 3]);
            data[1..4].fill(0);
        } else {
            data[1..4].copy_from_slice(&[1, 2, 3]);
        }
        true
    })
    .await;
    let outbound = setup.outbound(json!({ "port": port, "reserved": [1, 2, 3] }));
    echo(
        outbound.connect(flow("1.2.3.4", 80)).await.unwrap(),
        100_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_wrong_keys_and_addresses() {
    let setup = Setup::new().await;
    let shared = STANDARD.encode([1; 32]);
    let wrong_shared = setup.outbound(json!({ "preshared-key": shared }));
    let unknown_client = setup.outbound(json!({ "private-key": key_pair().0 }));
    // Belongs to the other peer.
    let spoofed = setup.outbound(json!({ "addresses": ["10.0.0.3"] }));
    let (a, b, c) = tokio::join!(
        wrong_shared.connect(flow("1.2.3.4", 80)),
        unknown_client.connect(flow("1.2.3.4", 80)),
        spoofed.connect(flow("1.2.3.4", 80)),
    );
    assert!(a.err().unwrap().to_string().contains("handshake timed out"));
    assert!(b.err().unwrap().to_string().contains("handshake timed out"));
    assert!(
        c.err()
            .unwrap()
            .to_string()
            .contains("connection to 1.2.3.4:80 timed out")
    );
    assert!(setup.internet.flows.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_refused_connections() {
    let setup = Setup::new().await;
    let outbound = setup.outbound(json!({}));
    let refused = timeout(Duration::from_secs(5), async {
        let mut stream = outbound.connect(flow("1.2.3.4", REFUSED)).await?;
        anyhow::Ok(stream.read(&mut [0; 1]).await?)
    });
    assert!(!matches!(refused.await.expect("must fail fast"), Ok(n) if n > 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn opens_a_new_tunnel_after_a_network_change() {
    let setup = Setup::new().await;
    let outbound = setup.outbound(json!({}));
    let mut old = outbound.connect(flow("1.2.3.4", 80)).await.unwrap();
    outbound.on_network_changed();
    let read = timeout(Duration::from_secs(1), old.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(read.is_err());
    echo(
        outbound.connect(flow("1.2.3.4", 80)).await.unwrap(),
        100_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovers_after_a_server_restart() {
    let mut setup = Setup::new().await;
    let outbound = setup.outbound(json!({}));
    echo(outbound.connect(flow("1.2.3.4", 80)).await.unwrap(), 1000).await;
    setup.task.abort();
    let _ = (&mut setup.task).await;
    setup.task = serve(setup.addr, &setup.server, setup.internet.clone());
    timeout(Duration::from_secs(40), async {
        while outbound.connect(flow("1.2.3.4", 80)).await.is_err() {}
    })
    .await
    .expect("the tunnel did not recover");
    echo(outbound.connect(flow("1.2.3.4", 80)).await.unwrap(), 1000).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn carries_pings() {
    let setup = Setup::new().await;
    let client = setup.outbound(json!({}));
    let ping = |host, seq: u16, len| {
        let echo = IcmpEchoRequest {
            id: 7,
            seq,
            payload: vec![seq as u8; len],
            ipv6: false,
        };
        timeout(
            Duration::from_secs(5),
            client.ping_icmp(flow(host, 0), echo),
        )
    };
    for host in ["192.0.2.1", "2001:db8::1"] {
        // Two programs with the same number do not get the answer of the other one.
        let (first, second) = tokio::join!(ping(host, 0, 56), ping(host, 1, 1000));
        for (reply, seq, len) in [(first, 0, 56), (second, 1, 1000)] {
            let expected = IcmpEchoReply {
                id: 7,
                seq,
                ttl: 33,
                payload: vec![seq as u8; len],
            };
            assert_eq!(reply.unwrap().unwrap(), expected);
        }
        let flows = std::mem::take(&mut *setup.internet.flows.lock().unwrap());
        assert_eq!(flows.len(), 2);
        for flow in flows {
            assert_eq!(flow.target.host.text(), host);
            assert_eq!(flow.origin.client.source.is_ipv6(), host.contains(':'));
        }
    }
    let error = ping("192.0.2.1", 0, 2000).await.unwrap().unwrap_err();
    assert!(error.to_string().contains("too large"), "{error}");
}

/// A TCP packet that opens a connection, with a segment size of 1460.
fn syn(from: SocketAddrV4, to: SocketAddrV4) -> Vec<u8> {
    fn check(data: &[u8]) -> [u8; 2] {
        let words = data
            .chunks(2)
            .map(|word| u32::from(word[0]) << 8 | u32::from(word[1]));
        let sum: u32 = words.sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        (!((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes()
    }
    let ends = [from.ip().octets(), to.ip().octets()].concat();
    let mut tcp = [from.port().to_be_bytes(), to.port().to_be_bytes()].concat();
    tcp.extend([
        0, 0, 0, 1, 0, 0, 0, 0, 0x60, 2, 0xff, 0xff, 0, 0, 0, 0, 2, 4, 5, 180,
    ]);
    let sum = check(&[&ends[..], &[0, 6, 0, 24], &tcp].concat());
    tcp[16..18].copy_from_slice(&sum);
    let mut ip = vec![0x45, 0, 0, 44, 0, 1, 0x40, 0, 64, 6, 0, 0];
    ip.extend(ends);
    let sum = check(&ip);
    ip[10..12].copy_from_slice(&sum);
    [ip, tcp].concat()
}

#[tokio::test]
async fn passes_packets_of_other_connections() {
    let setup = Setup::new().await;
    let outbound = setup.outbound(json!({}));
    let client: SocketAddrV4 = "10.213.0.2:40000".parse().unwrap();
    let target: SocketAddrV4 = "93.184.216.34:80".parse().unwrap();
    let flow = Flow::new(SocketAddr::from(target), Origin::new("test", client.into()));
    let (sender, mut delivered) = mpsc::unbounded_channel();
    let deliver: Deliver = Arc::new(move |packet| drop(sender.send(packet)));
    let passing = outbound.open_packets(flow, deliver).await.unwrap().unwrap();
    assert!(passing.send(syn(client, target)));
    let answer = timeout(Duration::from_secs(5), delivered.recv());
    let answer = answer.await.unwrap().unwrap();
    let ends = calibox_wireguard::nat::tcp_ends(&answer).unwrap();
    assert_eq!(ends, (target.into(), client.into()));
    assert_eq!(answer[33] & 0x12, 0x12, "not an answer to the first packet");
    // It confirms the first packet.
    assert_eq!(answer[28..32], [0, 0, 0, 2]);

    assert!(!passing.is_closed());
    // The client can use another address, such as a Fake-IP. It never sees the real one.
    let fake: SocketAddrV4 = "198.18.0.7:80".parse().unwrap();
    let client: SocketAddrV4 = "10.213.0.2:40001".parse().unwrap();
    let flow = Flow::new(SocketAddr::from(target), Origin::new("test", client.into()));
    let (sender, mut delivered) = mpsc::unbounded_channel();
    let deliver: Deliver = Arc::new(move |packet| drop(sender.send(packet)));
    let other = outbound.open_packets(flow, deliver).await.unwrap().unwrap();
    assert!(other.send(syn(client, fake)));
    let answer = timeout(Duration::from_secs(5), delivered.recv());
    let answer = answer.await.unwrap().unwrap();
    let ends = calibox_wireguard::nat::tcp_ends(&answer).unwrap();
    assert_eq!(ends, (fake.into(), client.into()));
    assert_eq!(answer[33] & 0x12, 0x12);
    let sum = |data: &[u8]| {
        let words = data
            .chunks(2)
            .map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)));
        let sum: u32 = words.sum();
        (sum & 0xffff) + (sum >> 16)
    };
    assert_eq!(sum(&answer[..20]), 0xffff);
    let len = answer.len() as u16 - 20;
    let pseudo = [&answer[12..20], &[0, 6], &len.to_be_bytes()].concat();
    assert_eq!(sum(&[&pseudo[..], &answer[20..]].concat()), 0xffff);

    outbound.on_network_changed();
    assert!(passing.is_closed());
    assert!(!passing.send(syn(client, target)));
}
