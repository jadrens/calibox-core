//! End-to-end tests inside private user + network namespaces.
//!
//! Each test starts itself again under `unshare -Urnm`, where it may open raw sockets, install
//! nf_tables rules and create TUN devices without touching the host. Local hosts that forbid
//! unprivileged namespaces skip these tests with a note on stderr; under `CI=true` skipping is
//! forbidden and any missing capability fails the test immediately.
//!
//! Two namespaces are joined by a TUN pair with a forwarding thread in between, which can also
//! drop packets and see what is on the wire.

use std::fs::File;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use calibox_transport::ftcp::{FtcpMode, FtcpModes};
use calibox_transport::net::BindOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::ftcp::segment::{ACK, RST, SYN, parse_ipv4, parse_tcp};
use super::super::{PacketCarrier, bind_carrier_for_client, bind_carrier_for_server};
use super::RawCarrier;
use super::nft::{RstGuard, RstScope};
use crate::config::{AdtpMode, CarrierKind, CarrierOptions, ClientConfig, ServerConfig};
use crate::engine::{AdtpClientPool, AdtpListener};
use crate::error::AdtpError;

const INSIDE: &str = "CALIBOX_ADTP_RAW_NETNS";
const PORT: u16 = 4433;

/// Bypasses the test harness's output capture, so a skip shows up in every log.
fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "raw Fake-TCP: {text}");
}

fn is_ci_env(val: Option<&std::ffi::OsStr>) -> bool {
    val.is_some_and(|v| {
        let s = v.to_string_lossy();
        let trimmed = s.trim();
        !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
    })
}

fn in_ci() -> bool {
    is_ci_env(std::env::var_os("CI").as_deref())
}

/// Returns true in the namespace; outside, runs `test` there and returns false.
fn namespaced(test: &str) -> bool {
    if std::env::var_os(INSIDE).is_some() {
        ip("link set lo up");
        let probe = RstGuard::install(&RstScope {
            v4: true,
            v6: true,
            local_ip: None,
            local_port: 1,
            peer: None,
        });
        if let Err(e) = probe {
            assert!(
                !in_ci(),
                "raw Fake-TCP: {test} cannot skip when CI is set (RstGuard probe failed: {e})"
            );
            note(&format!("{test} skipped: {e}"));
            return false;
        }
        return true;
    }
    let unshare_probe = Command::new("unshare")
        .args(["-Urnm", "ip", "link", "set", "lo", "up"])
        .output();
    let available = unshare_probe.as_ref().is_ok_and(|o| o.status.success());
    let has_tun = std::path::Path::new("/dev/net/tun").exists();
    if !available || !has_tun {
        let detail = match &unshare_probe {
            Ok(o) if !o.status.success() => format!(
                "unshare -Urnm exited with {}: {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => format!("failed to run unshare: {e}"),
            Ok(_) => "/dev/net/tun is missing".to_owned(),
        };
        assert!(
            !in_ci(),
            "raw Fake-TCP: {test} cannot skip when CI is set ({detail})"
        );
        note(&format!(
            "{test} skipped: no unprivileged namespaces or no /dev/net/tun ({detail})"
        ));
        return false;
    }
    let status = Command::new("unshare")
        .arg("-Urnm")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--include-ignored", "--nocapture"])
        .arg(format!("carrier::raw::netns_tests::{test}"))
        .env(INSIDE, "1")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{test} failed inside its namespace");
    note(&format!("{test} ran in its own namespace"));
    false
}

fn ip(args: &str) {
    let out = Command::new("ip").args(args.split(' ')).output().unwrap();
    assert!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A TUN device with address `.host` in the calling thread's namespace.
fn tun(host: u8) -> File {
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: i16,
        pad: [u8; 22],
    }
    let file = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .unwrap();
    let mut req = IfReq {
        name: *b"path0\0\0\0\0\0\0\0\0\0\0\0",
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as i16,
        pad: [0; 22],
    };
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) };
    assert_eq!(rc, 0, "TUNSETIFF: {}", std::io::Error::last_os_error());
    ip(&format!("addr add 10.77.0.{host}/24 dev path0"));
    ip(&format!("addr add fd77::{host}/64 dev path0 nodad"));
    ip("link set path0 up txqueuelen 2000");
    file
}

/// What the wire saw, and what it should lose.
#[derive(Default)]
struct Wire {
    rst: AtomicUsize,
    syn: AtomicUsize,
    drop_syn: AtomicUsize,
    drop_syn_ack: AtomicUsize,
    /// How long a packet travels.
    delay: Duration,
    /// When the first SYN since the last look passed, and the payload of the first and any later
    /// ones.
    opened: Mutex<Option<Instant>>,
    syn_data: AtomicUsize,
    drop_syn_data: AtomicBool,
}

impl Wire {
    fn passes(&self, pkt: &[u8]) -> bool {
        let at = match pkt.first().map(|b| b >> 4) {
            Some(6) if pkt.get(6) == Some(&6) => 40,
            Some(4) => match parse_ipv4(pkt) {
                Some((_, _, at)) => at,
                None => return true,
            },
            _ => return true,
        };
        let Some(tcp) = parse_tcp(&pkt[at..]) else {
            return true;
        };
        if tcp.flags & RST != 0 {
            self.rst.fetch_add(1, Ordering::Relaxed);
        }
        let drops = match tcp.flags & (SYN | ACK) {
            SYN => {
                self.syn.fetch_add(1, Ordering::Relaxed);
                self.opened.lock().unwrap().get_or_insert_with(Instant::now);
                let data = pkt.len() - at - tcp.header_len;
                self.syn_data.fetch_add(data, Ordering::Relaxed);
                if data > 0 && self.drop_syn_data.load(Ordering::Relaxed) {
                    return false;
                }
                &self.drop_syn
            }
            f if f == SYN | ACK => &self.drop_syn_ack,
            _ => return true,
        };
        drops
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_err()
    }
}

fn pump(from: File, to: File, wire: Arc<Wire>) {
    let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
    let delay = wire.delay;
    std::thread::spawn(move || {
        let mut from = from;
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = from.read(&mut buf) {
            if wire.passes(&buf[..n]) {
                let _ = tx.send((Instant::now() + delay, buf[..n].to_vec()));
            }
        }
    });
    std::thread::spawn(move || {
        let mut to = to;
        for (due, pkt) in rx {
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            let _ = to.write_all(&pkt);
        }
    });
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Run `server` in a second namespace (10.77.0.2, fd77::2) and `client` in this one
/// (10.77.0.1, fd77::1) once the server says it is ready.
fn joined<S, C>(
    wire: &Arc<Wire>,
    server: impl FnOnce(tokio::sync::oneshot::Sender<()>) -> S + Send + 'static,
    client: C,
) -> C::Output
where
    S: Future<Output = ()>,
    C: Future,
{
    let near = tun(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let far_wire = Arc::clone(wire);
    let near_twin = near.try_clone().unwrap();
    std::thread::spawn(move || {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        ip("link set lo up");
        let far = tun(2);
        pump(near_twin, far.try_clone().unwrap(), Arc::clone(&far_wire));
        pump(far, near, far_wire);
        runtime().block_on(server(ready_tx));
    });
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            ready_rx.await.expect("server side failed");
            client.await
        })
        .await
        .expect("timed out")
    })
}

fn raw_only() -> CarrierOptions {
    CarrierOptions {
        ftcp_mode: FtcpMode::Raw.into(),
        ..Default::default()
    }
}

fn server_cfg(mode: FtcpMode, listen: &str) -> ServerConfig {
    ServerConfig {
        listen_addr: listen.parse().unwrap(),
        psks: vec![[7; 32]],
        carrier: CarrierKind::Ftcp,
        ftcp_mode: mode.into(),
        ..Default::default()
    }
}

fn client_cfg(ftcp: FtcpMode, server: &str, mode: AdtpMode) -> ClientConfig {
    ClientConfig {
        server_addr: server.parse().unwrap(),
        psk: Some([7; 32]),
        carrier: CarrierKind::Ftcp,
        ftcp_mode: ftcp.into(),
        mode,
        handshake_timeout_ms: 5_000,
        ..Default::default()
    }
}

async fn echo_server(cfg: ServerConfig, ready: tokio::sync::oneshot::Sender<()>) {
    let listener = AdtpListener::bind(cfg).await.unwrap();
    let _ = ready.send(());
    while let Ok(conn) = listener.accept().await {
        tokio::spawn(async move {
            while let Ok(stream) = conn.accept_stream().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
    }
}

/// Send `len` patterned bytes through one stream and compare the echo.
async fn echo(pool: &AdtpClientPool, len: usize, seed: usize) {
    let data: Vec<u8> = (0..len)
        .map(|i| ((i * 31 + seed) ^ (i >> 9)) as u8)
        .collect();
    let (mut r, mut w) = tokio::io::split(pool.open_stream().await.unwrap());
    let mut back = Vec::with_capacity(len);
    let (sent, got) = tokio::join!(
        async {
            w.write_all(&data).await?;
            w.shutdown().await
        },
        r.read_to_end(&mut back)
    );
    sent.unwrap();
    got.unwrap();
    assert!(back == data, "echo differs: {} of {len} bytes", back.len());
}

#[test]
fn adtp_transfers_over_ipv4_and_ipv6_with_several_carriers() {
    if !namespaced("adtp_transfers_over_ipv4_and_ipv6_with_several_carriers") {
        return;
    }
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        // Wildcard IPv6 is dual-stack: one carrier serves both families.
        |ready| echo_server(server_cfg(FtcpMode::Raw, "[::]:4433"), ready),
        async {
            let mut alive = Vec::new();
            for server in ["10.77.0.2:4433", "[fd77::2]:4433"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let pool =
                        AdtpClientPool::new(client_cfg(FtcpMode::Raw, server, mode)).unwrap();
                    echo(&pool, 3 << 20, 1).await;
                    alive.push(pool);
                }
            }
            // Independent carriers on their own ports, at the same time.
            let pools: Vec<_> = (0..4)
                .map(|_| {
                    let cfg = client_cfg(FtcpMode::Raw, "10.77.0.2:4433", AdtpMode::Fec);
                    AdtpClientPool::new(cfg).unwrap()
                })
                .collect();
            tokio::join!(
                echo(&pools[0], 1 << 20, 10),
                echo(&pools[1], 1 << 20, 11),
                echo(&pools[2], 1 << 20, 12),
                echo(&pools[3], 1 << 20, 13),
            );
            // Counted before any carrier closes, late packets to a closed port do get an RST.
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel RSTs reached the wire"
            );
        },
    );
    assert!(wire.syn.load(Ordering::Relaxed) >= 8);
}

/// The only interfaces here are loopback and a TUN, so the driver cannot work.
#[test]
fn uses_the_next_mode_without_a_driver() {
    if !namespaced("uses_the_next_mode_without_a_driver") {
        return;
    }
    let modes = || FtcpModes::List(vec![FtcpMode::Driver, FtcpMode::Raw]);
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        move |ready| {
            let mut cfg = server_cfg(FtcpMode::Raw, "0.0.0.0:4433");
            cfg.ftcp_mode = modes();
            echo_server(cfg, ready)
        },
        async {
            let mut cfg = client_cfg(FtcpMode::Raw, "10.77.0.2:4433", AdtpMode::Fec);
            cfg.ftcp_mode = modes();
            let pool = AdtpClientPool::new(cfg).unwrap();
            echo(&pool, 1 << 20, 5).await;
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);

            // A port in use is an error, not a reason to try TUN.
            let _busy = std::net::TcpListener::bind("0.0.0.0:4433").unwrap();
            let mut cfg = server_cfg(FtcpMode::Raw, "0.0.0.0:4433");
            cfg.ftcp_mode = FtcpModes::List(vec![FtcpMode::Raw, FtcpMode::Tun]);
            let error = AdtpListener::bind(cfg).await.err().unwrap();
            assert!(
                matches!(&error, AdtpError::Io(e) if e.kind() == std::io::ErrorKind::AddrInUse),
                "{error}"
            );
        },
    );
    assert!(wire.syn.load(Ordering::Relaxed) >= 1);
}

#[test]
fn interoperates_with_the_tun_carrier() {
    if !namespaced("interoperates_with_the_tun_carrier") {
        return;
    }
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| async {
            // The raw server on its port, the TUN one on the next. The latter names its address
            // because a wildcard needs the nft_fib module.
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(echo_server(server_cfg(FtcpMode::Tun, "10.77.0.2:4434"), tx));
            rx.await.unwrap();
            echo_server(server_cfg(FtcpMode::Raw, "0.0.0.0:4433"), ready).await;
        },
        async {
            let mut alive = Vec::new();
            for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                for (client, server) in [
                    (FtcpMode::Tun, "10.77.0.2:4433"),
                    (FtcpMode::Raw, "10.77.0.2:4434"),
                ] {
                    let pool = AdtpClientPool::new(client_cfg(client, server, mode)).unwrap();
                    echo(&pool, 2 << 20, 3).await;
                    alive.push(pool);
                }
            }
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel RSTs reached the wire"
            );
        },
    );
}

async fn recv(carrier: &dyn PacketCarrier) -> (Vec<u8>, SocketAddr) {
    let mut buf = vec![0u8; 65_536];
    let (n, src) = tokio::time::timeout(Duration::from_secs(5), carrier.recv_inner(&mut buf))
        .await
        .expect("nothing received")
        .unwrap();
    buf.truncate(n);
    (buf, src)
}

/// Echo single carrier packets, without ADTP and its own retries.
async fn packet_echo(ready: tokio::sync::oneshot::Sender<()>) {
    let mut ready = Some(ready);
    loop {
        // Back from a restart: the port was unprotected for a moment.
        let carrier = bind_carrier_for_server(
            CarrierKind::Ftcp,
            SocketAddr::from(([0, 0, 0, 0], PORT)),
            &raw_only(),
        )
        .await
        .unwrap();
        if let Some(ready) = ready.take() {
            let _ = ready.send(());
        }
        loop {
            let mut buf = vec![0u8; 2048];
            let (n, src) = carrier.recv_inner(&mut buf).await.unwrap();
            if &buf[..n] == b"restart" {
                break;
            }
            if &buf[..n] == b"whoami" {
                carrier
                    .send_inner(src, src.to_string().as_bytes())
                    .await
                    .unwrap();
                continue;
            }
            carrier.send_inner(src, &buf[..n]).await.unwrap();
        }
        drop(carrier);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[test]
fn handshake_survives_loss_and_a_restarted_server() {
    if !namespaced("handshake_survives_loss_and_a_restarted_server") {
        return;
    }
    let wire = Arc::new(Wire::default());
    wire.drop_syn.store(1, Ordering::Relaxed);
    wire.drop_syn_ack.store(1, Ordering::Relaxed);
    let seen = Arc::clone(&wire);
    joined(&wire, packet_echo, async move {
        let server: SocketAddr = "10.77.0.2:4433".parse().unwrap();
        let client = bind_carrier_for_client(
            CarrierKind::Ftcp,
            "0.0.0.0:0".parse().unwrap(),
            server,
            &raw_only(),
        )
        .await
        .unwrap();
        // One send only: the carrier has to repeat the SYN by itself, twice.
        client.send_inner(server, b"first").await.unwrap();
        assert_eq!(recv(&*client).await, (b"first".to_vec(), server));
        assert_eq!(seen.syn.load(Ordering::Relaxed), 3);
        assert_eq!(seen.rst.load(Ordering::Relaxed), 0);

        // While the server is away its kernel answers with a real RST at the exact sequence
        // number. The client opens a new connection by itself.
        client.send_inner(server, b"restart").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.send_inner(server, b"lost").await.unwrap();
        let mut buf = [0u8; 64];
        let quiet =
            tokio::time::timeout(Duration::from_millis(400), client.recv_inner(&mut buf)).await;
        assert!(quiet.is_err());
        assert!(seen.rst.load(Ordering::Relaxed) >= 1);
        let syns = seen.syn.load(Ordering::Relaxed);
        client.send_inner(server, b"again").await.unwrap();
        assert_eq!(recv(&*client).await, (b"again".to_vec(), server));
        assert!(seen.syn.load(Ordering::Relaxed) > syns);
    });
}

#[test]
fn honours_interface_source_address_and_mark() {
    if !namespaced("honours_interface_source_address_and_mark") {
        return;
    }
    joined(&Arc::new(Wire::default()), packet_echo, async {
        ip("addr add 10.77.0.9/24 dev path0");
        ip("rule add fwmark 0x77 table 77");
        ip("route add blackhole default table 77");
        let server: SocketAddr = "10.77.0.2:4433".parse().unwrap();
        // The peer address seen by the server, or None if nothing came back.
        let whoami = |bind: BindOptions| async move {
            let opts = CarrierOptions { bind, ..raw_only() };
            let any = "0.0.0.0:0".parse().unwrap();
            let client = bind_carrier_for_client(CarrierKind::Ftcp, any, server, &opts)
                .await
                .ok()?;
            client.send_inner(server, b"whoami").await.ok()?;
            let mut buf = [0u8; 64];
            let got = tokio::time::timeout(Duration::from_millis(500), client.recv_inner(&mut buf));
            let (n, _) = got.await.ok()?.unwrap();
            let addr: SocketAddr = std::str::from_utf8(&buf[..n]).unwrap().parse().unwrap();
            Some(addr.ip().to_string())
        };
        let plain = BindOptions::default();
        assert_eq!(whoami(plain.clone()).await.as_deref(), Some("10.77.0.1"));
        let source = plain
            .clone()
            .with_ips(Some("10.77.0.9".parse().unwrap()), None);
        assert_eq!(whoami(source).await.as_deref(), Some("10.77.0.9"));
        let path = plain.clone().with_interface(Some("path0"));
        assert_eq!(whoami(path).await.as_deref(), Some("10.77.0.1"));
        assert_eq!(whoami(plain.clone().with_interface(Some("lo"))).await, None);
        // Only mark 0x77 is routed into the black hole.
        assert!(
            whoami(plain.clone().with_routing_mark(Some(0x78)))
                .await
                .is_some()
        );
        assert_eq!(whoami(plain.with_routing_mark(Some(0x77))).await, None);
    });
}

/// `interface-name` of an inbound: Fake-TCP on that interface, and nothing on the others.
#[test]
fn a_server_listens_on_one_interface() {
    if !namespaced("a_server_listens_on_one_interface") {
        return;
    }
    let on = |interface| BindOptions::default().with_interface(Some(interface));
    let server = move |ready| async move {
        let listen = |listen, interface| ServerConfig {
            bind: on(interface),
            ..server_cfg(FtcpMode::Raw, listen)
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(echo_server(listen("0.0.0.0:4434", "lo"), tx));
        rx.await.unwrap();
        echo_server(listen("0.0.0.0:4433", "path0"), ready).await;
    };
    let wire = Arc::new(Wire::default());
    joined(&wire, server, async {
        for (server, heard) in [("10.77.0.2:4433", true), ("10.77.0.2:4434", false)] {
            let syns = wire.syn.load(Ordering::Relaxed);
            let pool = AdtpClientPool::new(ClientConfig {
                bind: on("path0"),
                ..client_cfg(FtcpMode::Raw, server, AdtpMode::Fec)
            })
            .unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(2), echo(&pool, 1 << 20, 5));
            assert_eq!(echoed.await.is_ok(), heard, "{server}");
            assert!(wire.syn.load(Ordering::Relaxed) > syns, "not Fake-TCP");
        }
    });
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )
}

fn refused(port: u16) -> bool {
    connect(port).is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// The kernel's own TCP as the peer: over loopback its segments are merged far beyond the MTU
/// and carry partial checksums.
#[test]
fn kernel_peer_gro_partial_checksums_and_cleanup() {
    if !namespaced("kernel_peer_gro_partial_checksums_and_cleanup") {
        return;
    }
    let rt = runtime();
    assert!(refused(PORT));
    rt.block_on(async {
        let bind = || {
            RawCarrier::bind_with_role(
                SocketAddr::from(([0, 0, 0, 0], PORT)),
                true,
                None,
                &CarrierOptions::default(),
            )
        };
        let carrier = bind().unwrap();
        // The port is taken, for a second carrier and for ordinary programs.
        assert!(bind().is_err());
        assert!(std::net::TcpListener::bind(("127.0.0.1", PORT)).is_err());

        // Every sender puts whole frames into each packet, so a frame fills one MSS here and the
        // kernel may merge and split the stream only between frames. Ten is its initial window:
        // the carrier sends no bare ACKs, ADTP's own packets carry them.
        const FRAMES: usize = 10;
        let sniffer = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::RAW,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        sniffer.set_nonblocking(true).unwrap();
        let peer = std::thread::spawn(|| {
            let mut s = connect(PORT).unwrap();
            let mss = socket2::SockRef::from(&s).tcp_mss().unwrap() as usize;
            let mut data = Vec::new();
            for i in 0..FRAMES {
                data.extend_from_slice(&(mss as u16 - 2).to_be_bytes());
                data.extend(std::iter::repeat_n(i as u8, mss - 2));
            }
            s.write_all(&data).unwrap();
            let mut reply = [0u8; 6];
            s.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"\0\x04pong");
            mss
        });
        let mut src = None;
        for i in 0..FRAMES {
            let (pkt, from) = recv(&carrier).await;
            assert!(
                pkt.len() > 500 && pkt.iter().all(|b| *b == i as u8),
                "frame {i}"
            );
            src = Some(from);
        }
        assert_eq!(carrier.bad_checksums.load(Ordering::Relaxed), 0);
        carrier.send_inner(src.unwrap(), b"pong").await.unwrap();
        let mss = tokio::task::spawn_blocking(move || peer.join().unwrap())
            .await
            .unwrap();
        let mut largest = 0;
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = (&sniffer).read(&mut buf) {
            largest = largest.max(n);
        }
        assert!(largest > 2 * mss, "no merged segment, largest is {largest}");

        // Only this port is quiet; the kernel still refuses connections elsewhere.
        assert!(refused(PORT + 1));
        drop(carrier);
    });
    assert!(refused(PORT), "the RST rule outlived the carrier");

    // SIGKILL runs no destructor, and still nothing stays behind.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--ignored",
            "carrier::raw::netns_tests::hold_a_server",
        ])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while refused(PORT) {
        assert!(Instant::now() < deadline, "helper did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !refused(PORT) {
        assert!(
            Instant::now() < deadline,
            "the RST rule outlived a killed process"
        );
    }
}

#[test]
#[ignore = "helper process of kernel_peer_gro_partial_checksums_and_cleanup"]
fn hold_a_server() {
    if std::env::var_os(INSIDE).is_none() {
        return;
    }
    let (tx, _rx) = tokio::sync::oneshot::channel();
    runtime().block_on(packet_echo(tx));
}

fn cpu_seconds() -> f64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let s = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    s(u.ru_utime) + s(u.ru_stime)
}

/// `cargo test --release -p calibox-adtp --lib -- --ignored raw::netns_tests::bench`
#[test]
#[ignore = "benchmark"]
fn bench_against_udp_on_loopback() {
    if !namespaced("bench_against_udp_on_loopback") {
        return;
    }
    // Real packet sizes, both ends on one host: the CPU is what runs out.
    ip("link set lo mtu 1500");
    const LEN: usize = 256 << 20;
    for round in 0..3 {
        for mode in [AdtpMode::Retransmit, AdtpMode::Fec] {
            for (port, kind) in [(5000, CarrierKind::Udp), (6000, CarrierKind::Ftcp)] {
                let port = port + round * 2 + u16::from(mode == AdtpMode::Fec);
                let addr = format!("127.0.0.1:{port}");
                let done = Arc::new(AtomicBool::new(false));
                let (stop, listen) = (Arc::clone(&done), addr.clone());
                let (ready_tx, ready_rx) = std::sync::mpsc::channel();
                let sink = std::thread::spawn(move || {
                    runtime().block_on(async {
                        let mut cfg = server_cfg(FtcpMode::Raw, &listen);
                        (cfg.carrier, cfg.mode) = (kind, mode);
                        if kind == CarrierKind::Udp {
                            cfg.ftcp_mode = FtcpModes::Auto;
                        }
                        let l = AdtpListener::bind(cfg).await.unwrap();
                        ready_tx.send(()).unwrap();
                        let conn = l.accept().await.unwrap();
                        let mut s = conn.accept_stream().await.unwrap();
                        let mut buf = vec![0u8; 256 << 10];
                        let mut got = 0;
                        while got < LEN {
                            got += s.read(&mut buf).await.unwrap();
                        }
                        s.write_all(b"k").await.unwrap();
                        while !stop.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    });
                });
                ready_rx.recv().unwrap();
                let (secs, cpu) = runtime().block_on(async {
                    let mut cfg = client_cfg(FtcpMode::Raw, &addr, mode);
                    (cfg.carrier, cfg.mode) = (kind, mode);
                    if kind == CarrierKind::Udp {
                        cfg.ftcp_mode = FtcpModes::Auto;
                    }
                    let pool = AdtpClientPool::new(cfg).unwrap();
                    let mut s = pool.open_stream().await.unwrap();
                    let chunk = vec![0x5au8; 256 << 10];
                    let (t, c) = (Instant::now(), cpu_seconds());
                    for _ in 0..LEN / chunk.len() {
                        s.write_all(&chunk).await.unwrap();
                    }
                    s.read_exact(&mut [0u8]).await.unwrap();
                    (t.elapsed().as_secs_f64(), cpu_seconds() - c)
                });
                done.store(true, Ordering::Relaxed);
                sink.join().unwrap();
                note(&format!(
                    "{mode:?} {kind:?}: {:.0} Mbit/s, {:.2} CPU s/GiB",
                    LEN as f64 * 8.0 / 1e6 / secs,
                    cpu * f64::from(1u32 << 30) / LEN as f64
                ));
            }
        }
    }
}

#[test]
fn multi_socket_raw_carrier_transfers_across_three_tcp_flows() {
    if !namespaced("multi_socket_raw_carrier_transfers_across_three_tcp_flows") {
        return;
    }
    let seen = Arc::new(Wire::default());
    let seen_srv = Arc::clone(&seen);
    let server = "10.77.0.2:4433".parse::<SocketAddr>().unwrap();
    joined(
        &seen,
        move |ready| async move {
            let mut cfg = server_cfg(FtcpMode::Raw, "0.0.0.0:4433");
            cfg.max_paths = 8;
            let listener = AdtpListener::bind(cfg).await.unwrap();
            let _ = ready.send(());
            let conn = listener.accept().await.unwrap();
            let mut s = conn.accept_stream().await.unwrap();
            let mut data = Vec::new();
            s.read_to_end(&mut data).await.unwrap();
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(seen_srv.rst.load(Ordering::Relaxed), 0);
        },
        async {
            let mut cli = client_cfg(FtcpMode::Raw, &server.to_string(), AdtpMode::Fec);
            cli.sockets = 3;
            let pool = AdtpClientPool::new(cli).unwrap();
            let conn = pool.connect().await.unwrap();
            let wait_paths = async {
                loop {
                    if conn.stats().active_paths == 3 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), wait_paths)
                .await
                .expect("raw multi-socket must validate all 3 Fake-TCP flows");
            let payload: Vec<u8> = (0..(128 * 1024 + 5))
                .map(|i| (i * 17 % 251) as u8)
                .collect();
            let mut s = conn.open_stream().await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);
            assert_eq!(conn.stats().active_paths, 3);
            assert!(conn.stats().path_switches >= 2);
            conn.close(0, "done");
        },
    );
}

/// Drop whatever connection tracking takes for invalid, like many firewalls do.
/// Returns `true` when the table is installed. Under `CI`, failure is always fatal.
fn strict_firewall() -> bool {
    let hooks = ["input", "forward", "output"].map(|hook| {
        format!(
            "chain {hook} {{ type filter hook {hook} priority 0; ct state invalid counter drop; }}\n"
        )
    });
    let rules = format!("table inet strict {{ {} }}", hooks.concat());
    let out = Command::new("nft").arg(rules).output();
    let out = out.expect("nft is missing");
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !in_ci() && stderr.contains("No such file or directory") {
            note("strict_firewall skipped outside CI: nft_ct kernel module is not loaded");
            return false;
        }
        panic!("{stderr}");
    }
    true
}

fn dropped_as_invalid() -> bool {
    let out = Command::new("nft")
        .args(["list", "table", "inet", "strict"])
        .output()
        .unwrap();
    let rules = String::from_utf8(out.stdout).unwrap();
    assert_eq!(rules.matches("counter packets").count(), 3);
    rules.matches("counter packets 0 ").count() != 3
}

/// The start of a `ClientHello`, which may go out early.
fn client_hello(len: usize) -> Vec<u8> {
    let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
    hello.extend((hello.len()..len).map(|i| i as u8));
    hello
}

fn fast_open_saves_a_round_trip(mode: FtcpMode) {
    const DELAY: Duration = Duration::from_millis(80);
    let wire = Arc::new(Wire {
        delay: DELAY,
        ..Default::default()
    });
    let seen = Arc::clone(&wire);
    let server = move |ready| {
        let _ = strict_firewall();
        let listen_addr = if mode == FtcpMode::Tun && !in_ci() {
            "10.77.0.2:4433"
        } else {
            "0.0.0.0:4433"
        };
        let cfg = ServerConfig {
            tfo: true,
            replay_window_ms: 1000,
            ..server_cfg(mode, listen_addr)
        };
        echo_server(cfg, ready)
    };
    joined(&wire, server, async move {
        let has_strict_fw = strict_firewall();
        // A server does not take early data when it has just started.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let cfg = ClientConfig {
            tfo: true,
            ..client_cfg(mode, "10.77.0.2:4433", AdtpMode::Fec)
        };
        // Pools stay open, so that a closed port does not disturb the counters.
        let mut pools = Vec::new();
        for (what, len, lossy, moved, in_syn, round_trips) in [
            ("no cookie yet", 517, false, false, 0..1, 2.0),
            ("fits into the SYN", 517, false, false, 517..1400, 1.0),
            ("does not fit", 1792, false, false, 1200..1440, 2.0),
            ("SYNs with data get lost", 517, true, false, 517..1400, 3.0),
            ("remembered", 517, false, false, 0..1, 2.0),
            ("another network", 517, false, true, 517..1400, 1.0),
        ] {
            seen.drop_syn_data.store(lossy, Ordering::Relaxed);
            let pool = AdtpClientPool::new(cfg.clone()).unwrap();
            if moved {
                pool.on_network_changed();
            }
            *seen.opened.lock().unwrap() = None;
            seen.syn_data.store(0, Ordering::Relaxed);
            let hello = client_hello(len);
            let stream = pool.open_stream().await.unwrap();
            let mut stream = stream.early_gate().watch(stream);
            stream.write_all(&hello).await.unwrap();
            stream.flush().await.unwrap();
            let mut back = vec![0; len];
            stream.read_exact(&mut back).await.unwrap();
            assert!(back == hello);
            let took = seen.opened.lock().unwrap().unwrap().elapsed();
            let took = took.as_secs_f64() / (2 * DELAY).as_secs_f64();
            let data = seen.syn_data.load(Ordering::Relaxed);
            note(&format!(
                "{mode}, {what}: {data} bytes in the SYN, {took:.2} RTT"
            ));
            assert!(in_syn.contains(&data), "{what}: {data} bytes in the SYN");
            assert!(
                took > round_trips - 0.1 && took < round_trips + 0.6,
                "{what}: {took:.2} RTT"
            );
            pools.push(pool);
        }
        echo(&pools[1], 1 << 20, 3).await;
        echo(&pools[3], 1 << 20, 4).await;
        if has_strict_fw {
            assert!(!dropped_as_invalid());
        }
    });
}

#[test]
fn fast_open_saves_a_round_trip_with_raw() {
    if namespaced("fast_open_saves_a_round_trip_with_raw") {
        fast_open_saves_a_round_trip(FtcpMode::Raw);
    }
}

#[test]
fn fast_open_saves_a_round_trip_with_tun() {
    if namespaced("fast_open_saves_a_round_trip_with_tun") {
        fast_open_saves_a_round_trip(FtcpMode::Tun);
    }
}

#[test]
fn ci_env_forbids_silent_skip() {
    use std::ffi::OsStr;
    assert!(!is_ci_env(None));
    assert!(!is_ci_env(Some(OsStr::new(""))));
    assert!(!is_ci_env(Some(OsStr::new("   "))));
    assert!(!is_ci_env(Some(OsStr::new("0"))));
    assert!(!is_ci_env(Some(OsStr::new("false"))));
    assert!(!is_ci_env(Some(OsStr::new("FALSE"))));
    assert!(is_ci_env(Some(OsStr::new("true"))));
    assert!(is_ci_env(Some(OsStr::new("TRUE"))));
    assert!(is_ci_env(Some(OsStr::new("1"))));
}
