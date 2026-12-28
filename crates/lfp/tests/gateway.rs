//! The server needs root and changes the network, so each test runs in a network namespace of its
//! own (`unshare --net`). A second namespace is the internet, with one website in it.
#![cfg(target_os = "linux")]

use anyhow::{Context, Result, ensure};
use calibox_lfp::{Buffers, Outbound, Server};
use calibox_transport::{
    Deliver, Flow, Handler, Origin, PacketCount, PacketFlow, Path, Stream, Target, Upstream,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    udp::{Association, Connected},
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::broadcast,
    task::JoinHandle,
    time::timeout,
};

const SITE: &str = "203.0.113.2";
const SITE_V6: &str = "2001:db8::2";
const OWN: &str = "203.0.113.1";
/// Behind the same interface, but private.
const PRIVATE: &str = "10.99.0.2";
const PORT: u16 = 8080;
const USER: &str = "00000000-0000-4000-8000-000000000001";
const STRANGER: &str = "00000000-0000-4000-8000-000000000002";
const DOWNLOAD: usize = 8 << 20;
const UPLOAD: usize = 2 << 20;
const BUFFERS: Buffers = Buffers {
    tcp: 1 << 20,
    relay: 1 << 16,
};
/// Bytes per second on a line that is limited.
const RATE: f64 = 2.5e6;
/// Between the client and the server, in each direction.
const DELAY: Duration = Duration::from_millis(20);

fn run(command: &str) {
    let mut words = command.split(' ');
    let output = Command::new(words.next().unwrap())
        .args(words)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{command}: {error}");
}

/// Starts the website. Its thread never leaves the other namespace.
fn internet() {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: no pointers are involved.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        // SAFETY: as above.
        let id = unsafe { libc::syscall(libc::SYS_gettid) };
        let (ready, wait) = mpsc::channel();
        send.send((id, ready)).unwrap();
        wait.recv().unwrap();
        run("ip link set lo up");
        run("ip link set site mtu 1400 up");
        run(&format!("ip addr add {SITE}/24 dev site"));
        run(&format!("ip addr add {PRIVATE}/24 dev site"));
        run(&format!("ip addr add {SITE_V6}/64 dev site nodad"));
        let udp = UdpSocket::bind(("::", PORT)).unwrap();
        let tcp = std::net::TcpListener::bind(("::", PORT)).unwrap();
        send.send((0, mpsc::channel().0)).unwrap();
        std::thread::spawn(move || {
            let mut buf = [0; 2048];
            while let Ok((len, peer)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&buf[..len], peer);
            }
        });
        for stream in tcp.incoming().flatten() {
            let _ = std::thread::Builder::new().spawn(move || serve(stream));
        }
    });
    // A new namespace takes this over from the machine.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0").unwrap();
    run("ip link add outside type veth peer name site");
    let (id, ready) = receive.recv().unwrap();
    run(&format!("ip link set site netns {id}"));
    // Smaller than the packets in the tunnel, as at some cloud providers.
    run("ip link set outside mtu 1400 up");
    run(&format!("ip addr add {OWN}/24 dev outside"));
    run("ip addr add 10.99.0.1/24 dev outside");
    run("ip addr add 2001:db8::1/64 dev outside nodad");
    ready.send(()).unwrap();
    receive.recv().unwrap();
}

/// The round trip that the kernel has measured, in microseconds.
fn tcp_round_trip(stream: &std::net::TcpStream) -> u32 {
    // SAFETY: the structure consists of numbers.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: the pointers are valid, and `len` is the size of the structure.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    assert_eq!(result, 0);
    info.tcpi_rtt
}

/// The first byte says what the client wants.
fn serve(mut stream: std::net::TcpStream) -> std::io::Result<()> {
    let tcp = tcp_round_trip(&stream);
    stream.set_nodelay(true)?;
    let mut order = [0];
    stream.read_exact(&mut order)?;
    match order[0] {
        // How long the client takes to answer, as in a TLS handshake.
        b'r' => {
            let mut best = u32::MAX;
            for _ in 0..5 {
                let start = Instant::now();
                stream.write_all(b"?")?;
                stream.read_exact(&mut order)?;
                best = best.min(start.elapsed().as_micros() as u32);
            }
            stream.write_all(&tcp.to_be_bytes())?;
            stream.write_all(&best.to_be_bytes())
        }
        b'd' => stream.write_all(&pattern(DOWNLOAD)),
        b'u' => {
            let mut data = vec![0; UPLOAD];
            stream.read_exact(&mut data)?;
            stream.write_all(&[u8::from(data == pattern(UPLOAD))])
        }
        // Whatever comes.
        b's' => std::io::copy(&mut stream, &mut std::io::sink()).map(|_| ()),
        b'p' => write!(stream, "{}", stream.peer_addr()?.ip().to_canonical()),
        _ => {
            while stream.read(&mut order)? > 0 {
                stream.write_all(&order)?;
            }
            Ok(())
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31) >> 7) as u8 ^ i as u8).collect()
}

/// A slow line to the server. A message on the channel cuts all connections.
struct Line {
    address: SocketAddr,
    cut: broadcast::Sender<()>,
}

impl Line {
    async fn new(server: SocketAddr) -> Result<Self> {
        Self::with_rate(server, f64::INFINITY).await
    }

    async fn with_rate(server: SocketAddr, rate: f64) -> Result<Self> {
        let limited = rate.is_finite();
        // Large buffers would hide how long packets wait in the queues of LFP.
        let socket = move || -> std::io::Result<TcpSocket> {
            let socket = TcpSocket::new_v4()?;
            if limited {
                socket.set_recv_buffer_size(32 * 1024)?;
                socket.set_send_buffer_size(32 * 1024)?;
            }
            Ok(socket)
        };
        let listener = socket()?;
        listener.bind("127.0.0.1:0".parse()?)?;
        let listener = listener.listen(16)?;
        let address = listener.local_addr()?;
        let cut = broadcast::channel(4).0;
        let cuts = cut.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let mut cut = cuts.subscribe();
                tokio::spawn(async move {
                    let server = socket()?.connect(server).await?;
                    client.set_nodelay(true)?;
                    server.set_nodelay(true)?;
                    let (client_read, client_write) = client.into_split();
                    let (server_read, server_write) = server.into_split();
                    tokio::select! {
                        result = delayed(client_read, server_write, rate) => result,
                        result = delayed(server_read, client_write, rate) => result,
                        _ = cut.recv() => Ok(()),
                    }
                });
            }
        });
        Ok(Self { address, cut })
    }
}

async fn delayed(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    rate: f64,
) -> std::io::Result<()> {
    let (send, mut receive) = tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(4096);
    let read = async move {
        loop {
            let mut data = vec![0; 16384];
            let len = from.read(&mut data).await?;
            data.truncate(len);
            tokio::time::sleep(Duration::from_secs_f64(len as f64 / rate)).await;
            if len == 0 || send.send((Instant::now() + DELAY, data)).await.is_err() {
                return Ok(());
            }
        }
    };
    let write = async move {
        while let Some((due, data)) = receive.recv().await {
            tokio::time::sleep_until(due.into()).await;
            to.write_all(&data).await?;
        }
        Ok(())
    };
    tokio::try_join!(read, write).map(|_| ())
}

async fn free_address() -> Result<SocketAddr> {
    Ok(TcpListener::bind("127.0.0.1:0").await?.local_addr()?)
}

type Serving = (SocketAddr, JoinHandle<Result<()>>);

async fn server(transport: Value, more: Value) -> Result<Serving> {
    serve_with(transport, more, Arc::new(KernelOnly)).await
}

async fn serve_with(transport: Value, more: Value, rules: Arc<dyn Handler>) -> Result<Serving> {
    let mut config = json!({ "users": [{ "uuid": USER }], "transport": transport });
    config
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    let address = free_address().await?;
    let server = Server::new("in", serde_json::from_value(config)?, None)?;
    let serving = server.start(address, None, "in".into(), BUFFERS, rules);
    let serving = serving.await?;
    Ok((address, tokio::spawn(serving)))
}

fn client(server: SocketAddr, transport: Value, uuid: &str) -> Result<Outbound> {
    let config = json!({
        "server": server.ip().to_string(), "port": server.port(), "uuid": uuid,
        "transport": transport,
    });
    let config = serde_json::from_value(config)?;
    Outbound::new("out", config, Upstream::default(), 1 << 20, None)
}

fn flow(host: &str) -> Flow {
    let origin = Origin::new("test", ([127, 0, 0, 1], 1).into());
    Flow::new(Target::new(host, PORT), origin)
}

async fn open(client: &dyn Handler, host: &str, order: u8) -> Result<Stream> {
    let mut stream = timeout(Duration::from_secs(5), client.connect(flow(host))).await??;
    stream.write_all(&[order]).await?;
    Ok(stream)
}

/// All that the website sends. The connection is closed afterwards.
async fn fetch(client: &dyn Handler, host: &str, order: u8) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut stream = open(client, host, order).await?;
    stream.read_to_end(&mut data).await?;
    Ok(data)
}

/// What the website measures with TCP and with the application, in milliseconds.
async fn round_trips(client: &dyn Handler) -> Result<(f64, f64)> {
    let mut stream = open(client, SITE, b'r').await?;
    for _ in 0..5 {
        stream.read_u8().await?;
        stream.write_all(b"!").await?;
    }
    let tcp = stream.read_u32().await?;
    let application = stream.read_u32().await?;
    Ok((f64::from(tcp) / 1000., f64::from(application) / 1000.))
}

struct KernelOnly;

#[async_trait::async_trait]
impl Handler for KernelOnly {
    async fn connect(&self, _: Flow) -> Result<Stream> {
        anyhow::bail!("the kernel forwards everything")
    }
    async fn path(&self, _: &Flow, _: &'static str) -> Path {
        Path::Kernel
    }
}

/// Leaves IPv6 to the kernel, and notes all other flows.
#[derive(Default)]
struct Proxy(Mutex<Vec<(&'static str, Flow)>>);

impl Proxy {
    fn note(&self, network: &'static str, flow: &Flow) {
        self.0.lock().unwrap().push((network, flow.clone()));
    }
}

#[async_trait::async_trait]
impl Handler for Proxy {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.note("tcp", &flow);
        Direct.connect(flow).await
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        self.note("udp", &flow);
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(flow.target.addr().unwrap()).await?;
        Ok(Some(Box::new(Connected(socket))))
    }
    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        self.note("icmp", &flow);
        Ok(IcmpEchoReply {
            id: echo.id,
            seq: echo.seq,
            ttl: 33,
            payload: echo.payload,
        })
    }
    async fn path(&self, flow: &Flow, _: &'static str) -> Path {
        if flow.target.host.ip().unwrap().is_ipv6() {
            Path::Kernel
        } else {
            Path::Handler
        }
    }
}

struct Direct;

#[async_trait::async_trait]
impl Handler for Direct {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let address = format!("{}:{}", flow.target.host, flow.target.port);
        Ok(Box::new(TcpStream::connect(address).await?))
    }
}

async fn vless() -> Result<(calibox_dirtls::Outbound, Line)> {
    let config = json!({ "users": [{ "uuid": USER }], "transport": { "type": "tcp" } });
    let server = calibox_dirtls::Server::new(serde_json::from_value(config)?)?;
    let listener = server.bind("127.0.0.1:0".parse()?).await?;
    let line = Line::new(listener.local_addr()?).await?;
    tokio::spawn(server.serve(listener, "in".into(), Arc::new(Direct)));
    let config = json!({
        "server": "127.0.0.1", "port": line.address.port(), "uuid": USER,
        "transport": { "type": "tcp" },
    });
    let client = calibox_dirtls::Outbound::new(serde_json::from_value(config)?)?;
    Ok((client, line))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn website_measures_the_same_round_trip_with_tcp_and_tls() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let (address, _server) = server(tcp.clone(), json!({})).await?;
    let line = Line::new(address).await?;
    let lfp = client(line.address, tcp, USER)?;
    let (vless, _line) = vless().await?;
    let distance = DELAY.as_secs_f64() * 2000.;

    let (tcp, application) = round_trips(&vless).await?;
    println!("VLESS: TCP {tcp:.1} ms, application {application:.1} ms");
    assert!(tcp < distance / 4. && application >= distance);

    let (tcp, application) = round_trips(&lfp).await?;
    println!("LFP: TCP {tcp:.1} ms, application {application:.1} ms");
    assert!(tcp >= distance && application >= distance);
    assert!((tcp - application).abs() < distance / 4.);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn large_transfers_do_not_hold_up_new_connections() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let (address, _server) = server(tcp.clone(), json!({})).await?;
    let line = Line::with_rate(address, RATE).await?;
    let lfp = Arc::new(client(line.address, tcp, USER)?);
    let distance = DELAY.as_secs_f64() * 2000.;
    for order in [b'd', b's'] {
        let moved = Arc::new(AtomicUsize::new(0));
        let (busy, count) = (lfp.clone(), moved.clone());
        let transfer = tokio::spawn(async move {
            let data = pattern(16 * 1024);
            let mut buf = vec![0; 16 * 1024];
            loop {
                let mut stream = open(&*busy, SITE, order).await?;
                loop {
                    let len = if order == b'd' {
                        stream.read(&mut buf).await?
                    } else {
                        stream.write(&data).await?
                    };
                    if len == 0 {
                        break;
                    }
                    count.fetch_add(len, Relaxed);
                }
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        });
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (start, before) = (Instant::now(), moved.load(Relaxed));
        // One connection says little, because the load goes up and down.
        let mut sites = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let lfp = lfp.clone();
            sites.spawn(async move {
                let mut measured = Vec::new();
                while start.elapsed() < Duration::from_secs(8) {
                    measured.push(round_trips(&*lfp).await?);
                }
                anyhow::Ok(measured)
            });
        }
        let (mut tcp, mut application) = (Vec::new(), Vec::new());
        while let Some(measured) = sites.join_next().await {
            for (first, second) in measured?? {
                tcp.push(first);
                application.push(second);
            }
        }
        let speed = (moved.load(Relaxed) - before) as f64 / start.elapsed().as_secs_f64();
        assert!(!transfer.is_finished());
        transfer.abort();
        let at = |values: &mut Vec<f64>, part: f64| {
            values.sort_by(f64::total_cmp);
            values[(values.len() as f64 * part) as usize]
        };
        let [(tcp, slow_tcp), (application, slow_application)] =
            [&mut tcp, &mut application].map(|all| (at(all, 0.5), at(all, 0.9)));
        println!(
            "{}: {:.1} MB/s, TCP {tcp:.0} ms (90%: {slow_tcp:.0}), \
             application {application:.0} ms (90%: {slow_application:.0})",
            order as char,
            speed / 1e6
        );
        assert!(speed > RATE / 2.);
        // Packets wait for 200 ms at most, and then in the buffers of the line.
        assert!(tcp < distance + 260. && application < distance + 260.);
        assert!((tcp - application).abs() < distance);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn carries_tcp_and_udp_but_not_to_private_networks() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    // The server has these networks itself.
    for net in ["10.99.0.0/24", "10.99.0.128/25", "10.0.0.0/8"] {
        let Err(error) = server(tcp.clone(), json!({ "pool": [net] })).await else {
            panic!("{net} was accepted");
        };
        assert!(error.to_string().contains("of outside"), "{error}");
    }
    let pool = json!({ "pool": ["10.213.0.0/16", "fd6c:6670:1::/64"] });
    let (address, serving) = server(tcp.clone(), pool).await?;
    let client = client(address, tcp, USER)?;

    assert_eq!(fetch(&client, SITE, b'p').await?, OWN.as_bytes());
    assert_eq!(fetch(&client, SITE_V6, b'p').await?, b"2001:db8::1");

    let start = Instant::now();
    let data = fetch(&client, SITE, b'd').await?;
    ensure!(data == pattern(DOWNLOAD), "the download is damaged");
    println!("download: {:?}", start.elapsed());
    let start = Instant::now();
    let mut stream = open(&client, SITE, b'u').await?;
    stream.write_all(&pattern(UPLOAD)).await?;
    ensure!(stream.read_u8().await? == 1, "the upload is damaged");
    println!("upload: {:?}", start.elapsed());

    for host in [SITE, SITE_V6] {
        let mut udp = client.associate(flow(host)).await?.context("no UDP")?;
        for len in [1, 600, 1200] {
            udp.send(pattern(len)).await?;
            let answer = timeout(Duration::from_secs(5), udp.recv()).await??;
            assert_eq!(answer, pattern(len));
        }
    }

    let ping = |host| {
        let echo = IcmpEchoRequest {
            id: 7,
            seq: 1,
            payload: pattern(1000),
            ipv6: false,
        };
        timeout(Duration::from_secs(2), client.ping_icmp(flow(host), echo))
    };
    for host in [SITE, SITE_V6] {
        let reply = ping(host).await??;
        assert_eq!((reply.id, reply.seq), (7, 1));
        assert_eq!(reply.payload, pattern(1000));
    }
    assert!(ping(PRIVATE).await.is_err());

    // The website listens on this address too, and the server on all of its own.
    let own = TcpListener::bind((OWN, PORT)).await?;
    let wait = Duration::from_secs(2);
    let (private, server, reached) = tokio::join!(
        timeout(wait, client.connect(flow(PRIVATE))),
        timeout(wait, client.connect(flow(OWN))),
        timeout(wait, own.accept()),
    );
    assert!(private.is_err() && server.is_err() && reached.is_err());

    let is_open = || {
        let interfaces = std::fs::read_to_string("/proc/self/net/dev").unwrap();
        interfaces.contains("lfp0:")
    };
    let forwards = || {
        let setting = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
        setting.starts_with('1')
    };
    assert!(is_open() && forwards());
    // The client closes the tunnel, so nothing keeps the gateway once the server stops.
    drop((stream, client));
    tokio::time::sleep(Duration::from_secs(1)).await;
    serving.abort();
    let _ = serving.await;
    timeout(Duration::from_secs(15), async {
        while is_open() || forwards() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("the gateway was left behind")?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn connections_survive_a_new_connection_to_the_server() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let (address, serving) = server(tcp.clone(), json!({ "allow-private": true })).await?;
    let line = Line::new(address).await?;
    let client = client(line.address, tcp.clone(), USER)?;
    let mut stream = open(&client, PRIVATE, b'e').await?;
    let mut echo = async |byte: u8| -> Result<()> {
        stream.write_u8(byte).await?;
        let answer = timeout(Duration::from_secs(10), stream.read_u8()).await??;
        ensure!(answer == byte, "wrong answer");
        Ok(())
    };
    echo(1).await?;
    line.cut.send(())?;
    echo(2).await?;
    client.on_network_changed();
    echo(3).await?;

    // As a reload does: the new server takes over the interface.
    serving.abort();
    let _ = serving.await;
    let config = json!({
        "users": [{ "uuid": USER }], "transport": tcp, "allow-private": true,
    });
    let again = Server::new("in", serde_json::from_value(config)?, None)?;
    let rules = Arc::new(KernelOnly);
    let serving = again.start(address, None, "in".into(), BUFFERS, rules);
    tokio::spawn(serving.await?);
    echo(4).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn only_reality_with_fallbacks_hides_that_a_user_is_unknown() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use x25519_dalek::{PublicKey, StaticSecret};

    internet();
    let tcp = json!({ "type": "tcp" });
    let (address, _server) = server(tcp.clone(), json!({})).await?;
    let stranger = client(address, tcp, STRANGER)?;
    let error = stranger.connect(flow(SITE)).await.err().context("let in")?;
    assert!(format!("{error:#}").contains("does not know"), "{error:#}");
    // Something else than LFP gets no answer.
    let mut probe = TcpStream::connect(address).await?;
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
    let mut answer = Vec::new();
    let _ = probe.read_to_end(&mut answer).await;
    assert!(answer.is_empty());

    let cover = cover().await?;
    let hidden = TcpListener::bind("127.0.0.1:0").await?;
    let private = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&private).to_bytes();
    let reality = |fallbacks: Value| {
        json!({ "type": "reality", "config": {
            "private-key": URL_SAFE_NO_PAD.encode(private.to_bytes()),
            "server-name": "cover.example",
            "target": cover.to_string(),
            "fallbacks": fallbacks,
        }})
    };
    let outside = json!({ "type": "reality", "config": {
        "public-key": URL_SAFE_NO_PAD.encode(public), "server-name": "cover.example",
    }});

    let (address, _server) = server(reality(json!([])), json!({})).await?;
    let user = client(address, outside.clone(), USER)?;
    let mut text = String::new();
    let mut stream = open(&user, SITE, b'p').await?;
    stream.read_to_string(&mut text).await?;
    assert_eq!(text, OWN);
    let stranger = client(address, outside.clone(), STRANGER)?;
    let error = stranger.connect(flow(SITE)).await.err().context("let in")?;
    assert!(format!("{error:#}").contains("does not know"), "{error:#}");

    let fallbacks = json!([{ "dest": hidden.local_addr()?.to_string() }]);
    let (address, _server) = server(reality(fallbacks), json!({})).await?;
    let user = client(address, outside.clone(), USER)?;
    text.clear();
    let mut stream = open(&user, SITE, b'p').await?;
    stream.read_to_string(&mut text).await?;
    assert_eq!(text, OWN);
    let stranger = client(address, outside, STRANGER)?;
    let wait = Duration::from_secs(5);
    let (connected, reached) = tokio::join!(
        timeout(wait, stranger.connect(flow(SITE))),
        timeout(wait, hidden.accept()),
    );
    assert!(!matches!(connected, Ok(Ok(_))));
    let (mut hidden, _) = reached??;
    // The fallback sees all that the client has sent.
    assert_eq!(hidden.read_u8().await?, 0x11);
    Ok(())
}

/// The website that REALITY pretends to be.
async fn cover() -> Result<SocketAddr> {
    let certified = rcgen::generate_simple_self_signed(vec!["cover.example".to_owned()])?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(anyhow::Error::msg)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    let _ = stream.read(&mut [0; 1024]).await;
                }
            });
        }
    });
    Ok(address)
}

#[derive(Default)]
struct Counting {
    up: AtomicUsize,
    down: AtomicUsize,
    closed: AtomicBool,
}

struct Count(Arc<Counting>);

impl PacketCount for Count {
    fn upload(&self, len: usize) -> bool {
        self.0.up.fetch_add(len, Relaxed);
        !self.0.closed.load(Relaxed)
    }
    fn download(&self, len: usize) -> bool {
        self.0.down.fetch_add(len, Relaxed);
        !self.0.closed.load(Relaxed)
    }
}

struct CountedKernel(Arc<Counting>);

#[async_trait::async_trait]
impl Handler for CountedKernel {
    async fn connect(&self, _: Flow) -> Result<Stream> {
        anyhow::bail!("the kernel forwards everything")
    }
    async fn path(&self, _: &Flow, _: &'static str) -> Path {
        Path::Kernel
    }
    async fn count_packets(
        &self,
        _: Flow,
        _: &'static str,
    ) -> Result<Option<Box<dyn PacketCount>>> {
        Ok(Some(Box::new(Count(self.0.clone()))))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn counts_and_closes_connections_in_the_kernel() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let counting = Arc::new(Counting::default());
    let rules = Arc::new(CountedKernel(counting.clone()));
    let (address, _serving) = serve_with(tcp.clone(), json!({}), rules).await?;
    let client = client(address, tcp, USER)?;

    let data = fetch(&client, SITE, b'd').await?;
    ensure!(data == pattern(DOWNLOAD), "the download is damaged");
    let down = counting.down.load(Relaxed);
    // With the headers, and perhaps some packets that were sent again.
    ensure!((DOWNLOAD..DOWNLOAD * 5 / 4).contains(&down), "{down}");
    let mut stream = open(&client, SITE, b'u').await?;
    stream.write_all(&pattern(UPLOAD)).await?;
    ensure!(stream.read_u8().await? == 1, "the upload is damaged");
    let up = counting.up.load(Relaxed);
    ensure!(up >= UPLOAD, "{up}");

    let mut stream = open(&client, SITE, b'r').await?;
    stream.read_u8().await?;
    counting.closed.store(true, Relaxed);
    stream.write_all(b"!").await?;
    let end = timeout(Duration::from_secs(5), stream.read_u8()).await?;
    ensure!(end.is_err(), "the connection goes on");
    Ok(())
}

/// Sends TCP through another tunnel, packet by packet.
struct Chained(Outbound);

#[async_trait::async_trait]
impl Handler for Chained {
    async fn connect(&self, _: Flow) -> Result<Stream> {
        anyhow::bail!("the tunnel was not used")
    }
    async fn path(&self, _: &Flow, _: &'static str) -> Path {
        Path::Tunnel
    }
    async fn open_packets(
        &self,
        flow: Flow,
        deliver: Deliver,
    ) -> Result<Option<Box<dyn PacketFlow>>> {
        self.0.open_packets(flow, deliver).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn passes_connections_through_another_tunnel() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let (exit, _exit) = server(tcp.clone(), json!({})).await?;
    let rules = Arc::new(Chained(client(exit, tcp.clone(), USER)?));
    let (entry, _entry) = serve_with(tcp.clone(), json!({}), rules).await?;
    let line = Line::new(entry).await?;
    let client = client(line.address, tcp, USER)?;

    let data = fetch(&client, SITE, b'd').await?;
    ensure!(data == pattern(DOWNLOAD), "the download is damaged");
    let mut stream = open(&client, SITE, b'u').await?;
    stream.write_all(&pattern(UPLOAD)).await?;
    ensure!(stream.read_u8().await? == 1, "the upload is damaged");
    // Nobody ended the connection on the way.
    let (tcp, application) = round_trips(&client).await?;
    let distance = DELAY.as_secs_f64() * 2000.;
    println!("LFP in LFP: TCP {tcp:.1} ms, application {application:.1} ms");
    assert!(tcp >= distance && (tcp - application).abs() < distance / 4.);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root in a network namespace of its own"]
async fn turns_packets_into_connections_for_other_outbounds() -> Result<()> {
    internet();
    let tcp = json!({ "type": "tcp" });
    let pool = json!({ "pool": ["10.213.0.0/16", "fd6c:6670:1::/64"] });
    let rules = Arc::new(Proxy::default());
    let (address, _serving) = serve_with(tcp.clone(), pool, rules.clone()).await?;
    let client = client(address, tcp, USER)?;

    assert_eq!(fetch(&client, SITE, b'p').await?, OWN.as_bytes());
    let data = fetch(&client, SITE, b'd').await?;
    ensure!(data == pattern(DOWNLOAD), "the download is damaged");
    let mut stream = open(&client, SITE, b'u').await?;
    stream.write_all(&pattern(UPLOAD)).await?;
    ensure!(stream.read_u8().await? == 1, "the upload is damaged");

    let mut udp = client.associate(flow(SITE)).await?.context("no UDP")?;
    // The last one is sent in fragments.
    for len in [1, 1200, 1900] {
        udp.send(pattern(len)).await?;
        let answer = timeout(Duration::from_secs(5), udp.recv()).await??;
        assert_eq!(answer, pattern(len));
    }
    let echo = IcmpEchoRequest {
        id: 7,
        seq: 1,
        payload: pattern(100),
        ipv6: false,
    };
    let reply = timeout(Duration::from_secs(5), client.ping_icmp(flow(SITE), echo)).await??;
    assert_eq!((reply.id, reply.seq, reply.ttl), (7, 1, 33));

    let seen = std::mem::take(&mut *rules.0.lock().unwrap());
    let networks: Vec<_> = seen.iter().map(|(network, _)| *network).collect();
    assert_eq!(networks, ["tcp", "tcp", "tcp", "udp", "icmp"]);
    for (network, flow) in seen {
        assert_eq!(flow.target.host.text(), SITE);
        let origin = flow.origin.client;
        assert_eq!((&*origin.inbound, origin.user), ("in", Some(0)));
        // The address that this tunnel has got, so that clients can be told apart.
        assert_eq!(origin.source.ip().to_string(), "10.213.0.2", "{network}");
    }

    // At the same time, the kernel forwards what it can.
    assert_eq!(fetch(&client, SITE_V6, b'p').await?, b"2001:db8::1");
    assert!(rules.0.lock().unwrap().is_empty());
    // Private networks stay out of reach on both ways.
    let private = timeout(Duration::from_secs(1), client.connect(flow(PRIVATE)));
    assert!(private.await.is_err() && rules.0.lock().unwrap().is_empty());
    Ok(())
}
