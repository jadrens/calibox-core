//! End-to-end tests inside private user + network namespaces.
//!
//! Each test starts itself again under `unshare -Urnm`, where it may open raw sockets, install
//! nf_tables rules and create TUN devices without touching the host. Local hosts that forbid
//! unprivileged namespaces skip these tests with a note on stderr; under `CI=true` skipping is
//! forbidden and any missing capability fails the test immediately.
//!
//! Two namespaces are joined by a TUN pair with a forwarding thread in between, which can also
//! drop packets and see what is on the wire.

use std::collections::HashMap;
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

use super::super::ftcp::carrier::FtcpCarrier;
use super::super::ftcp::segment::{ACK, FIN, RST, SYN, Tcp, parse_ipv4, parse_tcp};
use super::super::{PacketCarrier, bind_carrier_for_client, bind_carrier_for_server};
use super::RawDevice;
use super::nft::{RstGuard, RstScope};
use crate::config::{
    AdtpMode, CarrierKind, CarrierOptions, CipherSuite, ClientConfig, ServerConfig,
};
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
    /// When `> 0`, drops every `loss_mod`-th non-SYN TCP segment on `PORT` (e.g. `20` => 5% loss).
    loss_mod: AtomicUsize,
    loss_seq: AtomicUsize,
    tls_ch_seen: AtomicUsize,
    tls_app_seen: AtomicUsize,
    check_single_segment_app_records: AtomicBool,
    bad_app_record_framing: AtomicUsize,
    /// The TCP streams that passed, by source and destination port, if wanted.
    streams: Option<Mutex<HashMap<(u16, u16), Observed>>>,
}

/// One direction of a connection, as an observer puts it together who sees segments before some
/// of them are lost.
#[derive(Default)]
struct Observed {
    first: u32,
    bytes: Vec<Option<u8>>,
    arrived: Vec<bool>,
    /// So many bytes have arrived without a hole.
    whole: usize,
    sent: usize,
    sacks: usize,
    closed: bool,
}

impl Observed {
    fn segment(&mut self, tcp: &Tcp, payload: &[u8], passes: bool) {
        self.sent += payload.len();
        self.sacks += usize::from(!tcp.sack.blocks().is_empty());
        self.closed |= tcp.flags & FIN != 0;
        let at = tcp.seq.wrapping_sub(self.first) as usize;
        let end = at + payload.len();
        if end > self.bytes.len() {
            self.bytes.resize(end, None);
            self.arrived.resize(end, false);
        }
        for (seen, byte) in self.bytes[at..end].iter_mut().zip(payload) {
            assert_eq!(*seen.get_or_insert(*byte), *byte, "the same bytes differ");
        }
        if passes {
            self.arrived[at..end].fill(true);
        }
        while self.arrived.get(self.whole) == Some(&true) {
            self.whole += 1;
        }
    }
}

impl Wire {
    fn observe(&self, tcp: &Tcp, payload: &[u8], passes: bool) {
        let Some(streams) = &self.streams else {
            return;
        };
        let mut streams = streams.lock().unwrap();
        let ports = (tcp.src_port, tcp.dst_port);
        let first = || Observed {
            first: tcp.seq,
            ..Default::default()
        };
        let stream = streams.entry(ports).or_insert_with(first);
        stream.segment(tcp, payload, passes);
        // Whoever closes does not wait for holes any more.
        let closed = stream.closed;
        if let Some(other) = streams.get(&(ports.1, ports.0))
            && !closed
            && !other.closed
        {
            let acked = tcp.ack.wrapping_sub(other.first) as usize;
            assert!(
                acked <= other.whole,
                "acknowledged {acked} of {}",
                other.whole
            );
        }
    }

    fn passes(&self, pkt: &[u8]) -> bool {
        let (at, pkt_end) = match pkt.first().map(|b| b >> 4) {
            Some(6) if pkt.get(6) == Some(&6) && pkt.len() >= 40 => {
                let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                (40, (40 + plen).min(pkt.len()))
            }
            Some(4) => match parse_ipv4(pkt) {
                Some((_, _, at)) => {
                    let tot = usize::from(u16::from_be_bytes([pkt[2], pkt[3]])).min(pkt.len());
                    (at, tot.max(at))
                }
                None => return true,
            },
            _ => return true,
        };
        let Some(tcp) = parse_tcp(&pkt[at..pkt_end]) else {
            return true;
        };
        if tcp.flags & RST != 0 {
            self.rst.fetch_add(1, Ordering::Relaxed);
        }
        let payload = &pkt[(at + tcp.header_len).min(pkt_end)..pkt_end];
        if (tcp.src_port == PORT || tcp.dst_port == PORT) && payload.len() >= 5 {
            if payload[0..3] == [0x16, 0x03, 0x01] {
                self.tls_ch_seen.fetch_add(1, Ordering::Relaxed);
            } else if payload[0..3] == [0x17, 0x03, 0x03] {
                self.tls_app_seen.fetch_add(1, Ordering::Relaxed);
                if self
                    .check_single_segment_app_records
                    .load(Ordering::Relaxed)
                {
                    let rlen = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
                    if 5 + rlen != payload.len() {
                        self.bad_app_record_framing.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        let drops = match tcp.flags & (SYN | ACK) {
            SYN => {
                self.syn.fetch_add(1, Ordering::Relaxed);
                self.opened.lock().unwrap().get_or_insert_with(Instant::now);
                let data = payload.len();
                self.syn_data.fetch_add(data, Ordering::Relaxed);
                if data > 0 && self.drop_syn_data.load(Ordering::Relaxed) {
                    return false;
                }
                &self.drop_syn
            }
            f if f == SYN | ACK => &self.drop_syn_ack,
            _ => {
                let m = self.loss_mod.load(Ordering::Relaxed);
                if m > 0 && (tcp.src_port == PORT || tcp.dst_port == PORT) {
                    let seq = self.loss_seq.fetch_add(1, Ordering::Relaxed) + 1;
                    self.observe(&tcp, payload, seq % m != 0);
                    if seq % m == 0 {
                        return false;
                    }
                }
                return true;
            }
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
            let addr = SocketAddr::from(([0, 0, 0, 0], PORT));
            RawDevice::open(addr, true, None, &CarrierOptions::default()).map(Arc::new)
        };
        let device = bind().unwrap();
        let carrier = FtcpCarrier::new(device.clone(), true, &CarrierOptions::default());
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
        assert_eq!(device.sockets.bad_checksums.load(Ordering::Relaxed), 0);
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
        drop((carrier, device));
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

fn make_target_cert() -> (rustls::pki_types::CertificateDer<'static>, Vec<u8>) {
    let mut names = vec!["www.example.com".to_owned(), "alt.example.com".to_owned()];
    names.extend((0..64).map(|n| format!("san-{n}.example.com")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    (
        certified.cert.der().clone(),
        certified.signing_key.serialize_der(),
    )
}

/// Starts a real TLS 1.3 (+ non-TLS byte-0 echo) `target` server on `127.0.0.1:0` in the calling
/// thread's network namespace.
fn spawn_tls13_target_in_current_netns(
    cert: rustls::pki_types::CertificateDer<'static>,
    key_der: Vec<u8>,
) -> SocketAddr {
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_der);
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
    let tls_cfg = Arc::new(tls_cfg);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let tls_cfg = Arc::clone(&tls_cfg);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut first = [0u8; 1];
                if stream.peek(&mut first).is_err() {
                    return;
                }
                if first == [0x16] {
                    let Ok(conn) = rustls::ServerConnection::new(tls_cfg) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\ntarget-origin-ok";
                    let _ = tls.write_all(resp);
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                } else {
                    let mut s = stream;
                    let mut raw = [0u8; 512];
                    if let Ok(n) = s.read(&mut raw)
                        && n > 0
                    {
                        let mut out = b"PLAIN-TARGET:".to_vec();
                        out.extend_from_slice(&raw[..n]);
                        let _ = s.write_all(&out);
                    }
                }
            });
        }
    });
    addr
}

/// Counts kernel TCP sockets in the calling thread's network namespace bound to `local_port`.
/// Returns `(listen_sockets, non_listen_sockets)`.
fn count_netns_tcp_sockets_on_port(local_port: u16) -> (usize, usize) {
    let suffix = format!(":{local_port:04X}");
    let mut listen = 0usize;
    let mut other = 0usize;
    for path in ["/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"] {
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let _slot = cols.next();
            let Some(local) = cols.next() else { continue };
            let _rem = cols.next();
            let Some(state) = cols.next() else { continue };
            if local.ends_with(&suffix) {
                if state.eq_ignore_ascii_case("0A") {
                    listen += 1;
                } else if !state.eq_ignore_ascii_case("06") {
                    // Ignore `06` (`TCP_TIME_WAIT` `inet_timewait_sock`, inode 0, no open fd)
                    // left for 60s by normal closed stranger-relay `TcpStream` connections;
                    // every live or leaked socket (`ESTABLISHED`, `CLOSE_WAIT`, `FIN_WAIT*`,
                    // `LAST_ACK`, `_repair_fd`) has a non-`06` state and is counted here.
                    other += 1;
                }
            }
        }
    }
    (listen, other)
}

fn tls_server_cfg(listen: &str, target: SocketAddr) -> ServerConfig {
    ServerConfig {
        listen_addr: listen.parse().unwrap(),
        psks: vec![[0x5a; 32]],
        carrier: CarrierKind::FtcpTls,
        target: Some(target.to_string()),
        ftcp_mode: FtcpMode::Raw.into(),
        cipher: CipherSuite::ChaCha20Poly1305,
        ..Default::default()
    }
}

fn tls_client_cfg(ftcp: FtcpMode, server: &str, mode: AdtpMode) -> ClientConfig {
    ClientConfig {
        server_addr: server.parse().unwrap(),
        psk: Some([0x5a; 32]),
        carrier: CarrierKind::FtcpTls,
        sni: Some("www.example.com".to_owned()),
        ftcp_mode: ftcp.into(),
        cipher: CipherSuite::ChaCha20Poly1305,
        mode,
        handshake_timeout_ms: 8_000,
        ..Default::default()
    }
}

#[test]
fn ftcp_tls_transfers_relays_strangers_and_leaves_no_rst_or_sockets() {
    if !namespaced("ftcp_tls_transfers_relays_strangers_and_leaves_no_rst_or_sockets") {
        return;
    }
    let (target_cert, target_key) = make_target_cert();
    let client_trust_cert = target_cert.clone();
    let wire = Arc::new(Wire::default());
    let (check_close_tx, check_close_rx) = tokio::sync::oneshot::channel::<()>();
    let (closed_ok_tx, closed_ok_rx) = tokio::sync::oneshot::channel::<()>();

    joined(
        &wire.clone(),
        move |ready| async move {
            let target_addr = spawn_tls13_target_in_current_netns(target_cert, target_key);
            let listener = AdtpListener::bind(tls_server_cfg("[::]:4433", target_addr))
                .await
                .unwrap();
            let (listen_before, non_listen_before) = count_netns_tcp_sockets_on_port(PORT);
            assert!(listen_before >= 1, "expected kernel listener on {PORT}");
            assert_eq!(non_listen_before, 0);
            let _ = ready.send(());

            let accept_loop = tokio::spawn(async move {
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
            });

            check_close_rx.await.unwrap();
            // Wait for `CLOSING_DRAIN_WAIT` (250ms) and stranger relays to finish releasing sockets.
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let (_, active) = count_netns_tcp_sockets_on_port(PORT);
                if active == 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "server still has {active} non-listen sockets on port {PORT} after close"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            accept_loop.abort();
            let _ = accept_loop.await;
            let close_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let (listen_after, active_after) = count_netns_tcp_sockets_on_port(PORT);
                if (listen_after, active_after) == (0, 0) {
                    break;
                }
                assert!(
                    Instant::now() < close_deadline,
                    "sockets remained on port {PORT} after dropping listener: ({listen_after}, {active_after})"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = closed_ok_tx.send(());
        },
        async move {
            // Allow background TargetRecordProber to measure `target`'s multi-record TLS 1.3 flight.
            tokio::time::sleep(Duration::from_millis(120)).await;

            // 1. Stranger TLS 1.3 client connects to the ADTP listener port (`10.77.0.2:4433`),
            //    verifies `target`'s real X.509 certificate, and receives `target`'s HTTP response.
            let cert_for_stranger = client_trust_cert.clone();
            let (stranger_tx, stranger_rx) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(cert_for_stranger).unwrap();
                let tls_cli = Arc::new(
                    rustls::ClientConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
                );
                let sni = rustls::pki_types::ServerName::try_from("www.example.com")
                    .unwrap()
                    .to_owned();
                let tcp = TcpStream::connect_timeout(
                    &"10.77.0.2:4433".parse().unwrap(),
                    Duration::from_secs(5),
                )
                .unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let conn = rustls::ClientConnection::new(tls_cli, sni).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                tls.write_all(b"GET /probe HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
                    .unwrap();
                tls.flush().unwrap();
                let mut body = Vec::new();
                let _ = tls.read_to_end(&mut body);
                let _ = stranger_tx.send(String::from_utf8(body).unwrap());
            });
            let stranger_resp = stranger_rx.await.unwrap();
            assert!(
                stranger_resp.starts_with("HTTP/1.1 200 OK")
                    && stranger_resp.ends_with("target-origin-ok"),
                "unexpected stranger TLS response: {stranger_resp:?}"
            );

            // 2. Non-TLS stranger is forwarded verbatim from byte 0 to `target` without consuming
            //    or prepending a single byte.
            let (plain_tx, plain_rx) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut tcp = TcpStream::connect_timeout(
                    &"10.77.0.2:4433".parse().unwrap(),
                    Duration::from_secs(5),
                )
                .unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.write_all(b"SSH-2.0-Prober\r\n").unwrap();
                let mut got = Vec::new();
                let _ = tcp.read_to_end(&mut got);
                let _ = plain_tx.send(got);
            });
            assert_eq!(plain_rx.await.unwrap(), b"PLAIN-TARGET:SSH-2.0-Prober\r\n");

            // 2b. Wrong-PSK Chrome 155 ClientHello is forwarded from byte 0 to `target` (which
            //     replies with its own TLS 1.3 ServerHello instead of an ADTP ServerFlight).
            let (bad_psk_tx, bad_psk_rx) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut wrong_hs = crate::carrier::ftcp_tls::handshake::ClientHandshake::new(
                    &[0xaa; 32],
                    "www.example.com",
                    &[0x42; 64],
                    false,
                    true,
                    crate::engine_now_ms_fallback(),
                )
                .unwrap();
                let mut tcp = TcpStream::connect_timeout(
                    &"10.77.0.2:4433".parse().unwrap(),
                    Duration::from_secs(5),
                )
                .unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.write_all(wrong_hs.client_hello_record()).unwrap();
                let mut chunk = [0u8; 4096];
                let mut total = 0usize;
                let rejected = loop {
                    let n = tcp.read(&mut chunk).unwrap();
                    assert!(n > 0, "target closed before completing ServerHello flight");
                    if total == 0 {
                        assert_eq!(&chunk[0..3], &[0x16, 0x03, 0x03]);
                    }
                    total += n;
                    // `target` does not know PSK, so once the first `0x17` record finishes
                    // arriving across TCP segments, `ClientHandshake` rejects `target`'s flight.
                    match wrong_hs.on_rx_bytes(&chunk[..n]) {
                        Ok(None) => continue,
                        Ok(Some(_)) => break false,
                        Err(_) => break true,
                    }
                };
                assert!(total >= 90 && rejected);
                let _ = bad_psk_tx.send(());
            });
            bad_psk_rx.await.unwrap();

            // 3. Normal `adtp-ftcp-tls` transfers over IPv4 & IPv6 (`FtcpMode::Raw`) and IPv4
            //    (`FtcpMode::Tun`) in both `Fec` and `Retransmit` modes, verifying on-the-wire
            //    single-segment `0x17` record framing and zero spurious kernel `RST`s.
            let mut conns = Vec::new();
            let mut pools = Vec::new();
            for (ftcp, server, mode, seed) in [
                (FtcpMode::Raw, "10.77.0.2:4433", AdtpMode::Fec, 1usize),
                (FtcpMode::Raw, "10.77.0.2:4433", AdtpMode::Retransmit, 2),
                (FtcpMode::Raw, "[fd77::2]:4433", AdtpMode::Fec, 3),
                (FtcpMode::Raw, "[fd77::2]:4433", AdtpMode::Retransmit, 4),
                (FtcpMode::Tun, "10.77.0.2:4433", AdtpMode::Fec, 5),
            ] {
                let pool = AdtpClientPool::new(tls_client_cfg(ftcp, server, mode)).unwrap();
                let conn = pool.get_connection().await.unwrap();
                wire.check_single_segment_app_records
                    .store(true, Ordering::Relaxed);
                echo(&pool, 1 << 20, seed).await;
                wire.check_single_segment_app_records
                    .store(false, Ordering::Relaxed);
                conns.push(conn);
                pools.push(pool);
            }

            assert!(wire.tls_ch_seen.load(Ordering::Relaxed) >= 6);
            assert!(wire.tls_app_seen.load(Ordering::Relaxed) > 500);
            assert_eq!(
                wire.bad_app_record_framing.load(Ordering::Relaxed),
                0,
                "a steady-state TLS 0x17 record spanned more than one TCP segment"
            );
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel emitted unexpected RSTs during adtp-ftcp-tls sessions"
            );

            // 4. Graceful close (`24B close_notify + FIN|ACK`) and verify zero leftover sockets
            //    and zero RSTs on teardown.
            for conn in conns {
                conn.close(0, "done");
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(pools);
            let _ = check_close_tx.send(());
            closed_ok_rx.await.unwrap();
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel emitted RST during adtp-ftcp-tls close"
            );
        },
    );
}

#[test]
fn ftcp_tls_survives_five_percent_packet_loss_without_rst_or_socket_leak() {
    if !namespaced("ftcp_tls_survives_five_percent_packet_loss_without_rst_or_socket_leak") {
        return;
    }
    let (target_cert, target_key) = make_target_cert();
    let wire = Arc::new(Wire {
        delay: Duration::from_millis(4),
        ..Default::default()
    });
    // Drop 1 in every 20 TCP segments (5% packet loss) across both handshake and data phases.
    wire.loss_mod.store(20, Ordering::Relaxed);
    let (check_close_tx, check_close_rx) = tokio::sync::oneshot::channel::<()>();
    let (closed_ok_tx, closed_ok_rx) = tokio::sync::oneshot::channel::<()>();

    joined(
        &wire.clone(),
        move |ready| async move {
            let target_addr = spawn_tls13_target_in_current_netns(target_cert, target_key);
            let listener = AdtpListener::bind(tls_server_cfg("0.0.0.0:4433", target_addr))
                .await
                .unwrap();
            let _ = ready.send(());
            let accept_loop = tokio::spawn(async move {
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
            });
            check_close_rx.await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let (_, active) = count_netns_tcp_sockets_on_port(PORT);
                if active == 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "server leaked {active} sockets after 5% packet loss transfer"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            accept_loop.abort();
            let _ = accept_loop.await;
            let _ = closed_ok_tx.send(());
        },
        async move {
            let mut conns = Vec::new();
            let mut pools = Vec::new();
            for (mode, seed) in [(AdtpMode::Fec, 41usize), (AdtpMode::Retransmit, 42)] {
                let pool =
                    AdtpClientPool::new(tls_client_cfg(FtcpMode::Raw, "10.77.0.2:4433", mode))
                        .unwrap();
                let conn = pool.get_connection().await.unwrap();
                echo(&pool, 1 << 20, seed).await;
                conns.push(conn);
                pools.push(pool);
            }
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel emitted RST under 5% packet loss"
            );
            for conn in conns {
                conn.close(0, "done");
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(pools);
            let _ = check_close_tx.send(());
            closed_ok_rx.await.unwrap();
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
        },
    );
}

#[test]
fn ftcp_tls_fills_every_hole_with_the_bytes_that_were_lost() {
    if !namespaced("ftcp_tls_fills_every_hole_with_the_bytes_that_were_lost") {
        return;
    }
    let (target_cert, target_key) = make_target_cert();
    let wire = Arc::new(Wire {
        delay: Duration::from_millis(10),
        streams: Some(Default::default()),
        ..Default::default()
    });
    wire.loss_mod.store(20, Ordering::Relaxed);
    joined(
        &wire.clone(),
        move |ready| async move {
            let target = spawn_tls13_target_in_current_netns(target_cert, target_key);
            echo_server(tls_server_cfg("0.0.0.0:4433", target), ready).await;
        },
        async move {
            let mut checked = Vec::new();
            for (mode, seed) in [(AdtpMode::Fec, 51usize), (AdtpMode::Retransmit, 52)] {
                let cfg = ClientConfig {
                    fill_holes: true,
                    ..tls_client_cfg(FtcpMode::Raw, "10.77.0.2:4433", mode)
                };
                let pool = AdtpClientPool::new(cfg).unwrap();
                let _conn = pool.get_connection().await.unwrap();
                echo(&pool, 1 << 20, seed).await;

                let streams = wire.streams.as_ref().unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                // Those of the first connection stay as they were when it closed.
                while (streams.lock().unwrap().iter())
                    .any(|(ports, s)| !checked.contains(ports) && s.whole < s.bytes.len())
                {
                    assert!(Instant::now() < deadline, "holes stay");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let known = checked.len();
                for (ports, stream) in streams.lock().unwrap().iter() {
                    if checked.contains(ports) {
                        continue;
                    }
                    checked.push(*ports);
                    let (len, sent) = (stream.whole, stream.sent);
                    note(&format!(
                        "{mode:?} {ports:?}: {len} bytes, {sent} sent, {} sacks",
                        stream.sacks
                    ));
                    assert!(len > 1 << 20 && stream.sacks > 0);
                    // One in 20 is lost, and so is one in 20 of those that fill the holes. On a
                    // busy machine some are sent again although they only came late.
                    assert!(sent * 10 < len * 12, "{sent} bytes sent for {len}");
                }
                assert_eq!(checked.len(), known + 2);
            }
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
        },
    );
}

#[test]
fn ftcp_tls_http_target_serves_own_cert_and_http_origin_and_releases_cover_port() {
    if !namespaced("ftcp_tls_http_target_serves_own_cert_and_http_origin_and_releases_cover_port") {
        return;
    }
    let certified =
        rcgen::generate_simple_self_signed(vec!["own-cover.example".to_owned()]).unwrap();
    let trust_cert = certified.cert.der().clone();
    let cert_lines: Vec<String> = certified.cert.pem().lines().map(str::to_owned).collect();
    let key_lines: Vec<String> = certified
        .signing_key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect();

    let wire = Arc::new(Wire::default());
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let (released_tx, released_rx) = tokio::sync::oneshot::channel::<()>();

    joined(
        &wire.clone(),
        move |ready| async move {
            // Plain HTTP/1.1 origin server on 127.0.0.1 in the server netns.
            let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let origin_task = tokio::spawn(async move {
                while let Ok((mut s, _)) = origin.accept().await {
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        let mut b = [0u8; 1024];
                        loop {
                            let Ok(n) = s.read(&mut b).await else { return };
                            if n == 0 {
                                return;
                            }
                            req.extend_from_slice(&b[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let head = String::from_utf8_lossy(&req);
                        let host = head
                            .lines()
                            .find_map(|l| l.strip_prefix("host: ").or(l.strip_prefix("Host: ")))
                            .unwrap_or("")
                            .trim();
                        let body = format!("http-target-ok|{host}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let server_cfg = ServerConfig {
                listen_addr: "0.0.0.0:4433".parse().unwrap(),
                carrier: CarrierKind::FtcpTls,
                ftcp_mode: FtcpMode::Raw.into(),
                psks: vec![[0x5a; 32]],
                cipher: CipherSuite::ChaCha20Poly1305,
                http_target: Some(crate::config::HttpTargetConfig {
                    dest: Some(origin_addr.to_string()),
                    host: Some("plain-origin.local".into()),
                    cert: Some(cert_lines),
                    key: Some(key_lines),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let listener = AdtpListener::bind(server_cfg).await.unwrap();
            let cover_addr = listener.cover_local_addr().expect("cover listener bound");
            let _ = ready.send(());

            let accept_loop = tokio::spawn(async move {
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
            });

            done_rx.await.unwrap();
            accept_loop.abort();
            let _ = accept_loop.await;
            origin_task.abort();

            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if std::net::TcpListener::bind(cover_addr).is_ok() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "cover TCP port {cover_addr} was not released"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = released_tx.send(());
        },
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;

            // 1. Stranger TLS 1.3 client verifies `own-cover.example` cert and gets HTTP origin reply.
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(trust_cert).unwrap();
                let tls_cli = Arc::new(
                    rustls::ClientConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
                );
                let sni = rustls::pki_types::ServerName::try_from("own-cover.example")
                    .unwrap()
                    .to_owned();
                let tcp = TcpStream::connect("10.77.0.2:4433").unwrap();
                let conn = rustls::ClientConnection::new(tls_cli, sni).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                stream
                    .write_all(b"GET /hello HTTP/1.1\r\nHost: own-cover.example\r\nConnection: close\r\n\r\n")
                    .unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).unwrap();
                let _ = tx.send(reply);
            });
            let reply = rx.await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
            assert!(
                reply.ends_with("http-target-ok|plain-origin.local"),
                "{reply}"
            );

            // 2. Genuine ADTP client transfers data on the exact same port without RSTs.
            let mut cli = tls_client_cfg(FtcpMode::Raw, "10.77.0.2:4433", AdtpMode::Fec);
            cli.sni = Some("own-cover.example".into());
            let pool = AdtpClientPool::new(cli).unwrap();
            let conn = pool.get_connection().await.unwrap();
            echo(&pool, 256 * 1024, 77).await;
            conn.close(0, "done");
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(pool);
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);

            let _ = done_tx.send(());
            released_rx.await.unwrap();
        },
    );
}
