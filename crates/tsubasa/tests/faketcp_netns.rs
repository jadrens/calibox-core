// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Linux network-namespace end-to-end tests for `calibox-tsubasa` FakeTCP, TLS 1.3 segment
//! mimicry, stranger TCP handoff (`TCP_SAVE_SYN` / `SO_ATTACH_FILTER` / `TCP_REPAIR` -> `look_site`),
//! outbound `BindOptions`, and `transport: auto` UDP <-> FakeTCP failover.
//!
//! Modeled on `crates/adtp/src/carrier/raw/netns_tests.rs` and executed in CI's `netns` job.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::future::Future;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::net::BindOptions;
use calibox_transport::udp::Association;
use calibox_transport::{Flow, Handler, Origin, Stream, Upstream};
use calibox_tsubasa::faketcp::wire::{FLAG_RST, FLAG_SYN, parse_segment};
use calibox_tsubasa::{Inbound, LookMode, Outbound, Proxy, Transport, prepare_with_interface};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const INSIDE: &str = "CALIBOX_TSUBASA_FAKETCP_NETNS";
const PORT_FTCP: u16 = 4433;
const PORT_AUTO: u16 = 4434;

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

fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "tsubasa FakeTCP netns: {text}");
}

/// Ensures the test executes inside a fresh network namespace with `CAP_NET_RAW` + `CAP_NET_ADMIN`.
fn namespaced(test: &str) -> bool {
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(
            std::path::Path::new("/dev/net/tun").exists(),
            "/dev/net/tun is required for tsubasa FakeTCP netns tests"
        );
        ip("link set lo up");
        return true;
    }

    if std::env::var_os(INSIDE).is_some() {
        ip("link set lo up");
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
            "tsubasa FakeTCP: {test} cannot skip when CI is set ({detail})"
        );
        note(&format!("{test} skipped outside CI ({detail})"));
        return false;
    }

    let status = Command::new("unshare")
        .arg("-Urnm")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--include-ignored", "--nocapture", test])
        .env(INSIDE, "1")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{test} failed inside its namespace");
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

#[derive(Default)]
struct Wire {
    syn: AtomicUsize,
    rst: AtomicUsize,
    udp_packets: AtomicUsize,
    bad_tcp_csum: AtomicUsize,
    drop_udp: AtomicBool,
    delay: Duration,
}

impl Wire {
    fn passes(&self, pkt: &[u8]) -> bool {
        let Some(&first) = pkt.first() else {
            return false;
        };
        let proto = match first >> 4 {
            4 if pkt.len() >= 20 => pkt[9],
            6 if pkt.len() >= 40 => pkt[6],
            _ => return true,
        };
        if proto == libc::IPPROTO_UDP as u8 {
            self.udp_packets.fetch_add(1, Ordering::Relaxed);
            return !self.drop_udp.load(Ordering::Acquire);
        }
        if proto == libc::IPPROTO_TCP as u8
            && let Ok(seg) = parse_segment(pkt)
            && (seg.src_port == PORT_FTCP
                || seg.dst_port == PORT_FTCP
                || seg.src_port == PORT_AUTO
                || seg.dst_port == PORT_AUTO)
        {
            if !seg.is_sound() {
                self.bad_tcp_csum.fetch_add(1, Ordering::Relaxed);
            }
            if (seg.flags & FLAG_SYN) != 0 && (seg.flags & 0x10) == 0 {
                self.syn.fetch_add(1, Ordering::Relaxed);
            }
            if (seg.flags & FLAG_RST) != 0 {
                self.rst.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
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
            let wait = due.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
            let _ = to.write_all(&pkt);
        }
    });
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn joined<R, S, C>(
    wire: &Arc<Wire>,
    server: impl FnOnce(tokio::sync::oneshot::Sender<R>) -> S + Send + 'static,
    client: impl FnOnce(R) -> C,
) -> C::Output
where
    R: Send + 'static,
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
    runtime().block_on(async move {
        tokio::time::timeout(Duration::from_secs(60), async move {
            let info = ready_rx.await.expect("server side failed to start");
            client(info).await
        })
        .await
        .expect("netns test timed out")
    })
}

struct EchoHandler {
    udp_echo: SocketAddr,
}

#[async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let s = TcpStream::connect(flow.target.to_string()).await?;
        Ok(Box::new(s))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        sock.connect(self.udp_echo).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(sock))))
    }
}

async fn spawn_local_services() -> (SocketAddr, SocketAddr, SocketAddr) {
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_addr = udp_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cover_addr = cover.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cover.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 512];
                let n = s.read(&mut req).await.unwrap_or(0);
                let mut reply = b"COVER-SITE-ECHO:".to_vec();
                reply.extend_from_slice(&req[..n]);
                let _ = s.write_all(&reply).await;
                let _ = s.shutdown().await;
            });
        }
    });

    (tcp_addr, udp_addr, cover_addr)
}

fn make_flow(addr: SocketAddr) -> Flow {
    Flow::new(
        addr,
        Origin::new("netns-test", "127.0.0.1:33333".parse().unwrap()),
    )
}

async fn verify_tcp_echo(outbound: &Outbound, tcp_addr: SocketAddr, size: usize) {
    let payload: Vec<u8> = (0..size)
        .map(|i| ((i * 131 + i / 17) & 0xFF) as u8)
        .collect();
    let s = outbound.connect(make_flow(tcp_addr)).await.unwrap();
    let (mut r, mut w) = tokio::io::split(s);
    let (wres, got) = tokio::join!(
        async {
            w.write_all(&payload).await?;
            w.shutdown().await
        },
        async {
            let mut out = Vec::with_capacity(size);
            r.read_to_end(&mut out).await?;
            Ok::<Vec<u8>, std::io::Error>(out)
        }
    );
    wres.unwrap();
    let got = got.unwrap();
    assert_eq!(got.len(), payload.len());
    assert!(got == payload);
}

#[test]
#[ignore = "run inside isolated Linux netns on CI"]
fn faketcp_ipv4_ipv6_tls_look_and_stranger_handoff() {
    if !namespaced("faketcp_ipv4_ipv6_tls_look_and_stranger_handoff") {
        return;
    }
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| async move {
            let (tcp_addr, udp_addr, cover_addr) = spawn_local_services().await;
            let inbound = Inbound {
                password: Some("example-netns-ftcp-pw".into()),
                transport: Transport::Faketcp,
                look: LookMode::Tls,
                look_site: Some(cover_addr.to_string()),
                allow_udp: true,
                idle_timeout: Some(30),
                ..Default::default()
            };
            let listen: SocketAddr = format!("[::]:{PORT_FTCP}").parse().unwrap();
            let srv = prepare_with_interface(
                listen,
                "netns-ftcp-in".into(),
                inbound,
                None,
                Arc::new(EchoHandler { udp_echo: udp_addr }),
            )
            .unwrap();
            let _ = ready.send((tcp_addr, udp_addr));
            let _ = srv.await;
        },
        |(tcp_addr, udp_addr)| async move {
            // 1. IPv4 FakeTCP + TLS 1.3 look + interface binding (`path0`).
            let v4_proxy = Proxy {
                server: "10.77.0.2".into(),
                port: PORT_FTCP,
                password: "example-netns-ftcp-pw".into(),
                transport: Transport::Faketcp,
                look: LookMode::Tls,
                look_name: Some("www.example.com".into()),
                allow_udp: true,
                idle_timeout: Some(30),
                ..Default::default()
            };
            let upstream = Upstream {
                bind: BindOptions::default().with_interface(Some("path0")),
                ..Default::default()
            };
            let v4_out = Outbound::new(v4_proxy)
                .unwrap()
                .with_upstream(upstream)
                .unwrap();
            verify_tcp_echo(&v4_out, tcp_addr, 512 * 1024).await;
            assert!(v4_out.is_pq_upgraded());

            let mut assoc = v4_out
                .associate(make_flow(udp_addr))
                .await
                .unwrap()
                .unwrap();
            assoc.send(b"faketcp-udp-payload".to_vec()).await.unwrap();
            let udp_back = assoc.recv().await.unwrap();
            assert_eq!(udp_back, b"faketcp-udp-payload");

            // 2. IPv6 FakeTCP + Obfuscated auto-TLS prefix (`server` auto-detects wire format!).
            let v6_proxy = Proxy {
                server: "fd77::2".into(),
                port: PORT_FTCP,
                password: "example-netns-ftcp-pw".into(),
                transport: Transport::Faketcp,
                obfs: true,
                pq: true,
                idle_timeout: Some(30),
                ..Default::default()
            };
            let v6_out = Outbound::new(v6_proxy).unwrap();
            verify_tcp_echo(&v6_out, tcp_addr, 512 * 1024).await;
            assert!(v6_out.is_pq_upgraded());

            // 3. Stranger real kernel TCP connection must be transparently relayed to `look_site`
            //    with byte-0 fidelity and zero proxy identity leakage.
            let mut stranger = TcpStream::connect(format!("10.77.0.2:{PORT_FTCP}"))
                .await
                .unwrap();
            let greeting = b"GET /probe HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
            stranger.write_all(greeting).await.unwrap();
            let mut cover_reply = Vec::new();
            stranger.read_to_end(&mut cover_reply).await.unwrap();
            let mut expected = b"COVER-SITE-ECHO:".to_vec();
            expected.extend_from_slice(greeting);
            assert_eq!(cover_reply, expected);
        },
    );

    assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
    assert_eq!(wire.udp_packets.load(Ordering::Relaxed), 0);
    assert!(wire.syn.load(Ordering::Relaxed) >= 3);
}

#[test]
#[ignore = "run inside isolated Linux netns on CI"]
fn transport_auto_failover_when_udp_blocked() {
    if !namespaced("transport_auto_failover_when_udp_blocked") {
        return;
    }
    let wire = Arc::new(Wire::default());
    wire.drop_udp.store(true, Ordering::Release);

    joined(
        &wire,
        |ready| async move {
            let (tcp_addr, udp_addr, _) = spawn_local_services().await;
            let inbound = Inbound {
                password: Some("example-netns-auto-pw".into()),
                transport: Transport::Auto,
                look: LookMode::Quic,
                allow_udp: true,
                idle_timeout: Some(30),
                ..Default::default()
            };
            let listen: SocketAddr = format!("0.0.0.0:{PORT_AUTO}").parse().unwrap();
            let srv = prepare_with_interface(
                listen,
                "netns-auto-in".into(),
                inbound,
                None,
                Arc::new(EchoHandler { udp_echo: udp_addr }),
            )
            .unwrap();
            let _ = ready.send(tcp_addr);
            let _ = srv.await;
        },
        |tcp_addr| {
            let wire = Arc::clone(&wire);
            async move {
                // With UDP blocked on the link, `transport: auto` falls back to FakeTCP + TLS 1.3 look.
                let auto_proxy = Proxy {
                    server: "10.77.0.2".into(),
                    port: PORT_AUTO,
                    password: "example-netns-auto-pw".into(),
                    transport: Transport::Auto,
                    look: LookMode::Quic,
                    look_name: Some("www.example.com".into()),
                    idle_timeout: Some(30),
                    ..Default::default()
                };
                let auto_out = Outbound::new(auto_proxy).unwrap();
                verify_tcp_echo(&auto_out, tcp_addr, 256 * 1024).await;
                assert!(wire.syn.load(Ordering::Relaxed) >= 1);

                // Unblock UDP; when a new `transport: auto` client connects while UDP is healthy,
                // it uses UDP directly without opening any FakeTCP connection.
                wire.drop_udp.store(false, Ordering::Release);
                let syns_before = wire.syn.load(Ordering::Relaxed);
                let healthy_out = Outbound::new(Proxy {
                    server: "10.77.0.2".into(),
                    port: PORT_AUTO,
                    password: "example-netns-auto-pw".into(),
                    transport: Transport::Auto,
                    look: LookMode::Quic,
                    look_name: Some("www.example.com".into()),
                    idle_timeout: Some(30),
                    ..Default::default()
                })
                .unwrap();
                verify_tcp_echo(&healthy_out, tcp_addr, 256 * 1024).await;
                assert_eq!(
                    wire.syn.load(Ordering::Relaxed),
                    syns_before,
                    "healthy UDP must not open FakeTCP connections"
                );
            }
        },
    );

    assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
}
