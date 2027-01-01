//! End-to-end Linux network-namespace tests for the in-kernel Fake-TCP carrier with `ftcp-mode: driver`
//! (`MimicDevice`, eBPF TCX + XDP).
//!
//! Run in CI's `netns` job via `sudo unshare --net` (`CAP_NET_ADMIN` + `CAP_BPF` in an isolated
//! network namespace). Unlike unit tests that mock the `"MM"` socket framing, these tests load
//! and attach the real embedded `bpf/adtp_mimic.o` (`tc/egress`, `tc/ingress`, and `xdp`) onto
//! Ethernet TAP interfaces joining two isolated network namespaces and verify the actual L2/L3/L4
//! packets on the wire.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::future::Future;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use calibox_adtp::carrier::mimic::MimicDevice;
use calibox_adtp::{
    AdtpClientPool, AdtpListener, AdtpMode, CarrierKind, CarrierOptions, CipherSuite, ClientConfig,
    ServerConfig, TunIpCidr,
};
use calibox_transport::ftcp::FtcpMode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PORT: u16 = 4433;
const ALT_PORT: u16 = 4434;

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

fn require_netns_privileges() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "calibox-adtp netns eBPF tests require root (CAP_NET_ADMIN + CAP_BPF) inside `unshare --net`; silent skip is forbidden"
    );
    assert!(
        std::path::Path::new("/dev/net/tun").exists(),
        "/dev/net/tun is required for calibox-adtp netns eBPF tests"
    );
}

fn ip(args: &str) {
    let out = Command::new("ip").args(args.split(' ')).output().unwrap();
    assert!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn ip_out(args: &str) -> String {
    let out = Command::new("ip").args(args.split(' ')).output().unwrap();
    assert!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Create an `ARPHRD_ETHER` (`IFF_TAP | IFF_NO_PI`) Ethernet interface named `eth0` in the
/// calling thread's network namespace.
fn tap(host: u8) -> File {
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
        .expect("open /dev/net/tun");
    let mut req = IfReq {
        name: *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0",
        flags: (libc::IFF_TAP | libc::IFF_NO_PI) as i16,
        pad: [0; 22],
    };
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) };
    assert_eq!(
        rc,
        0,
        "TUNSETIFF(IFF_TAP): {}",
        std::io::Error::last_os_error()
    );
    ip(&format!("addr add 10.88.0.{host}/24 dev eth0"));
    ip(&format!("addr add fd88::{host}/64 dev eth0 nodad"));
    ip("link set eth0 up txqueuelen 2000");
    ip(&format!(
        "route replace default via 10.88.0.{peer} dev eth0",
        peer = if host == 1 { 2 } else { 1 }
    ));
    file
}

fn fold_ones_complement(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes_be(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u64::from(u16::from_be_bytes([rem, 0]));
    }
    sum
}

fn verify_ipv4_hdr_csum(hdr: &[u8]) -> bool {
    fold_ones_complement(sum_bytes_be(hdr)) == 0
}

fn verify_tcp_v4_csum(src: &[u8], dst: &[u8], tcp: &[u8]) -> bool {
    let mut sum = 0u64;
    sum += sum_bytes_be(src);
    sum += sum_bytes_be(dst);
    sum += u64::from(libc::IPPROTO_TCP as u16);
    sum += tcp.len() as u64;
    sum += sum_bytes_be(tcp);
    fold_ones_complement(sum) == 0
}

fn verify_tcp_v6_csum(src: &[u8], dst: &[u8], tcp: &[u8]) -> bool {
    let mut sum = 0u64;
    sum += sum_bytes_be(src);
    sum += sum_bytes_be(dst);
    let len_be = (tcp.len() as u32).to_be_bytes();
    sum += sum_bytes_be(&len_be);
    sum += u64::from(libc::IPPROTO_TCP as u16);
    sum += sum_bytes_be(tcp);
    fold_ones_complement(sum) == 0
}

fn is_watched_port(port: u16) -> bool {
    port == PORT || port == ALT_PORT
}

/// Wire observer and impairment injector sitting between `client_ns` and `server_ns` L2 frames.
#[derive(Default)]
struct Wire {
    tcp_v4: AtomicUsize,
    tcp_v6: AtomicUsize,
    udp_on_port: AtomicUsize,
    syn: AtomicUsize,
    syn_ack: AtomicUsize,
    rst: AtomicUsize,
    bad_ip_csum: AtomicUsize,
    bad_tcp_csum: AtomicUsize,
    drop_syn: AtomicUsize,
    drop_syn_ack: AtomicUsize,
    delay: Duration,
    opened: Mutex<Option<Instant>>,
    syn_data: AtomicUsize,
    drop_syn_data: AtomicBool,
}

enum FrameAction {
    Immediate,
    Delayed,
    Drop,
}

impl Wire {
    fn inspect_tcp(&self, tcp: &[u8]) -> FrameAction {
        if tcp.len() < 20 {
            return FrameAction::Immediate;
        }
        let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        if !is_watched_port(sport) && !is_watched_port(dport) {
            return FrameAction::Immediate;
        }
        let doff = usize::from(tcp[12] >> 4) * 4;
        if doff < 20 || tcp.len() < doff {
            self.bad_tcp_csum.fetch_add(1, Ordering::Relaxed);
            return FrameAction::Drop;
        }
        let flags = tcp[13];
        if flags & TCP_RST != 0 {
            self.rst.fetch_add(1, Ordering::Relaxed);
        }
        let drops = match flags & (TCP_SYN | TCP_ACK) {
            TCP_SYN => {
                self.syn.fetch_add(1, Ordering::Relaxed);
                self.opened.lock().unwrap().get_or_insert_with(Instant::now);
                let data = tcp.len() - doff;
                self.syn_data.fetch_add(data, Ordering::Relaxed);
                if data > 0 && self.drop_syn_data.load(Ordering::Relaxed) {
                    return FrameAction::Drop;
                }
                &self.drop_syn
            }
            f if f == (TCP_SYN | TCP_ACK) => {
                self.syn_ack.fetch_add(1, Ordering::Relaxed);
                &self.drop_syn_ack
            }
            _ => return FrameAction::Delayed,
        };
        if drops
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            FrameAction::Drop
        } else {
            FrameAction::Delayed
        }
    }

    fn inspect(&self, frame: &[u8]) -> FrameAction {
        if frame.len() < 14 {
            return FrameAction::Immediate;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let l3 = &frame[14..];
        match ethertype {
            0x0800 => {
                if l3.len() < 20 || (l3[0] >> 4) != 4 {
                    return FrameAction::Immediate;
                }
                let ihl = usize::from(l3[0] & 0x0f) * 4;
                let tot_len = usize::from(u16::from_be_bytes([l3[2], l3[3]]));
                if ihl < 20 || tot_len < ihl || l3.len() < tot_len {
                    return FrameAction::Immediate;
                }
                if !verify_ipv4_hdr_csum(&l3[..ihl]) {
                    self.bad_ip_csum.fetch_add(1, Ordering::Relaxed);
                }
                let proto = l3[9];
                let l4 = &l3[ihl..tot_len];
                if proto == libc::IPPROTO_UDP as u8 && l4.len() >= 8 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if is_watched_port(sport) || is_watched_port(dport) {
                        self.udp_on_port.fetch_add(1, Ordering::Relaxed);
                    }
                    return FrameAction::Delayed;
                }
                if proto == libc::IPPROTO_TCP as u8 && l4.len() >= 20 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if is_watched_port(sport) || is_watched_port(dport) {
                        self.tcp_v4.fetch_add(1, Ordering::Relaxed);
                        if !verify_tcp_v4_csum(&l3[12..16], &l3[16..20], l4) {
                            self.bad_tcp_csum.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    return self.inspect_tcp(l4);
                }
                FrameAction::Immediate
            }
            0x86DD => {
                if l3.len() < 40 || (l3[0] >> 4) != 6 {
                    return FrameAction::Immediate;
                }
                let payload_len = usize::from(u16::from_be_bytes([l3[4], l3[5]]));
                if l3.len() < 40 + payload_len {
                    return FrameAction::Immediate;
                }
                let nexthdr = l3[6];
                let l4 = &l3[40..40 + payload_len];
                if nexthdr == libc::IPPROTO_UDP as u8 && l4.len() >= 8 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if is_watched_port(sport) || is_watched_port(dport) {
                        self.udp_on_port.fetch_add(1, Ordering::Relaxed);
                    }
                    return FrameAction::Delayed;
                }
                if nexthdr == libc::IPPROTO_TCP as u8 && l4.len() >= 20 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if is_watched_port(sport) || is_watched_port(dport) {
                        self.tcp_v6.fetch_add(1, Ordering::Relaxed);
                        if !verify_tcp_v6_csum(&l3[8..24], &l3[24..40], l4) {
                            self.bad_tcp_csum.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    return self.inspect_tcp(l4);
                }
                // Neighbor Discovery / ICMPv6 passes immediately without artificial RTT delay.
                FrameAction::Immediate
            }
            _ => FrameAction::Immediate,
        }
    }
}

fn pump(from: File, to: File, wire: Arc<Wire>) {
    let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
    let delay = wire.delay;
    std::thread::spawn(move || {
        let mut from = from;
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = from.read(&mut buf) {
            match wire.inspect(&buf[..n]) {
                FrameAction::Immediate => {
                    let _ = tx.send((Instant::now(), buf[..n].to_vec()));
                }
                FrameAction::Delayed => {
                    let _ = tx.send((Instant::now() + delay, buf[..n].to_vec()));
                }
                FrameAction::Drop => {}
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

/// Join `client` (in the current isolated network namespace, `10.88.0.1` / `fd88::1`) with
/// `server` (in a second isolated network namespace, `10.88.0.2` / `fd88::2`) over a pair of
/// `ARPHRD_ETHER` `eth0` interfaces connected by `wire`.
fn joined<S, C>(
    wire: &Arc<Wire>,
    server: impl FnOnce(tokio::sync::oneshot::Sender<()>) -> S + Send + 'static,
    client: C,
) -> C::Output
where
    S: Future<Output = ()>,
    C: Future,
{
    require_netns_privileges();
    ip("link set lo up");
    let near = tap(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let far_wire = Arc::clone(wire);
    let near_twin = near.try_clone().unwrap();
    std::thread::spawn(move || {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        ip("link set lo up");
        let far = tap(2);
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

fn server_cfg(ftcp: FtcpMode, listen: &str) -> ServerConfig {
    ServerConfig {
        listen_addr: listen.parse().unwrap(),
        psks: vec![[7; 32]],
        carrier: CarrierKind::Ftcp,
        ftcp_mode: ftcp.into(),
        ..Default::default()
    }
}

fn client_cfg(ftcp: FtcpMode, server: &str, mode: AdtpMode) -> ClientConfig {
    ClientConfig {
        server_addr: server.parse().unwrap(),
        psk: Some([7; 32]),
        carrier: CarrierKind::Ftcp,
        ftcp_mode: ftcp.into(),
        driver_iface: (ftcp == FtcpMode::Driver).then(|| "eth0".to_owned()),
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
    assert_eq!(back, data, "echo differs: {} of {len} bytes", back.len());
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_tcx_and_xdp_transfers_ipv4_and_ipv6_with_valid_tcp_checksums() {
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| {
            // Leave `driver_iface: None` on the server so `/proc/net/route` default-route
            // auto-detection (`eth0`) is exercised too.
            echo_server(server_cfg(FtcpMode::Driver, "[::]:4433"), ready)
        },
        async {
            // 1. Direct kernel attachment check: verify TCX (egress + ingress) and XDP BPF links
            //    both load and attach to `eth0`, and detach cleanly on Drop.
            {
                let mut opts = CarrierOptions::default();
                opts.driver_iface = Some("eth0".to_owned());
                let probe = MimicDevice::open("0.0.0.0:4439".parse().unwrap(), None, &opts)
                    .expect("bind MimicDevice eBPF on eth0");
                assert_eq!(probe.interface_name(), "eth0");
                assert!(
                    probe.is_tcx_attached(),
                    "expected Linux 6.6+ BPF_TCX_EGRESS + BPF_TCX_INGRESS attachment on eth0"
                );
                assert!(
                    probe.is_xdp_attached(),
                    "expected BPF_XDP attachment on eth0"
                );
                let link_while_bound = ip_out("-details link show dev eth0");
                assert!(
                    link_while_bound.contains("xdp"),
                    "expected kernel XDP program visible on eth0 while bound: {link_while_bound}"
                );
                drop(probe);
                let link_after_drop = ip_out("-details link show dev eth0");
                assert!(
                    !link_after_drop.contains("prog/xdp"),
                    "expected XDP link detached after MimicDevice Drop: {link_after_drop}"
                );
            }

            // 2. Dual-stack IPv4 + IPv6 end-to-end transfers across both FEC and Retransmit modes.
            let mut alive = Vec::new();
            for server in ["10.88.0.2:4433", "[fd88::2]:4433"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let pool =
                        AdtpClientPool::new(client_cfg(FtcpMode::Driver, server, mode)).unwrap();
                    echo(&pool, 2 << 20, 17).await;
                    alive.push(pool);
                }
            }

            // 3. Multi-socket multipath (`sockets = 3`) chaining multiple TCX programs on `eth0`.
            let mut mp_cfg = client_cfg(FtcpMode::Driver, "10.88.0.2:4433", AdtpMode::Fec);
            mp_cfg.sockets = 3;
            let mp_pool = AdtpClientPool::new(mp_cfg).unwrap();
            let conn = mp_pool.connect().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while conn.stats().active_paths < 3 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("multipath FtcpDriver must validate all 3 eBPF Fake-TCP flows");
            echo(&mp_pool, 1 << 20, 99).await;
            assert!(conn.stats().path_switches >= 2);
            alive.push(mp_pool);

            // Verify on-the-wire invariants before tearing down carriers.
            assert_eq!(
                wire.udp_on_port.load(Ordering::Relaxed),
                0,
                "unconverted UDP packets leaked onto the wire"
            );
            assert_eq!(
                wire.rst.load(Ordering::Relaxed),
                0,
                "kernel TCP RST packets reached the wire"
            );
            assert_eq!(
                wire.bad_ip_csum.load(Ordering::Relaxed),
                0,
                "corrupted IPv4 header checksums on the wire"
            );
            assert_eq!(
                wire.bad_tcp_csum.load(Ordering::Relaxed),
                0,
                "corrupted eBPF TCP checksums on the wire"
            );
        },
    );
    assert!(wire.tcp_v4.load(Ordering::Relaxed) > 200);
    assert!(wire.tcp_v6.load(Ordering::Relaxed) > 200);
    assert!(wire.syn.load(Ordering::Relaxed) >= 7);
    assert!(wire.syn_ack.load(Ordering::Relaxed) >= 7);
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_interoperates_with_ftcp_raw_and_ftcp_tun_and_survives_syn_loss() {
    let wire = Arc::new(Wire::default());
    wire.drop_syn.store(1, Ordering::Relaxed);
    wire.drop_syn_ack.store(1, Ordering::Relaxed);
    joined(
        &wire,
        |ready| async {
            let mut drv_srv = server_cfg(FtcpMode::Driver, "0.0.0.0:4433");
            drv_srv.driver_iface = Some("eth0".to_owned());
            let (tx1, rx1) = tokio::sync::oneshot::channel();
            tokio::spawn(echo_server(drv_srv, tx1));
            rx1.await.unwrap();

            echo_server(server_cfg(FtcpMode::Tun, "10.88.0.2:4434"), ready).await;
        },
        async {
            let mut alive = Vec::new();
            for (client_kind, server_addr, seed) in [
                // FtcpRaw client <-> FtcpDriver (eBPF) server (first handshake also loses 1 SYN + 1 SYN-ACK)
                (FtcpMode::Raw, "10.88.0.2:4433", 21usize),
                // FtcpTun client <-> FtcpDriver (eBPF) server
                (FtcpMode::Tun, "10.88.0.2:4433", 22usize),
                // FtcpDriver (eBPF) client <-> FtcpTun server
                (FtcpMode::Driver, "10.88.0.2:4434", 23usize),
            ] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let pool =
                        AdtpClientPool::new(client_cfg(client_kind, server_addr, mode)).unwrap();
                    echo(&pool, 1 << 20, seed).await;
                    alive.push(pool);
                }
            }
            assert_eq!(wire.udp_on_port.load(Ordering::Relaxed), 0);
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_ip_csum.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
        },
    );
    // 6 connections + 2 retransmitted SYNs from initial drop_syn=1 & drop_syn_ack=1.
    assert!(wire.syn.load(Ordering::Relaxed) >= 8);
}

fn assert_clean_ftcp_of_both_families(wire: &Wire) {
    assert!(wire.tcp_v4.load(Ordering::Relaxed) > 200);
    assert!(wire.tcp_v6.load(Ordering::Relaxed) > 200);
    assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
    assert_eq!(wire.bad_ip_csum.load(Ordering::Relaxed), 0);
    assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
}

// Both ends are in one process, which changes a sysctl only once. So only one end has a TUN.
#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
fn ftcp_tun_client_reaches_both_families_and_restores_forwarding() {
    const FORWARDING: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
    const ACCEPT_RA: &str = "/proc/sys/net/ipv6/conf/eth0/accept_ra";
    let read = |path: &str| std::fs::read_to_string(path).unwrap().trim().to_owned();
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| echo_server(server_cfg(FtcpMode::Raw, "[::]:4433"), ready),
        async {
            std::fs::write(FORWARDING, "0").unwrap();
            std::fs::write(ACCEPT_RA, "1").unwrap();
            let mut pools = Vec::new();
            for server in ["10.88.0.2:4433", "[fd88::2]:4433"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let cfg = client_cfg(FtcpMode::Tun, server, mode);
                    let pool = AdtpClientPool::new(cfg).unwrap();
                    echo(&pool, 1 << 20, pools.len()).await;
                    pools.push(pool);
                }
            }
            assert_eq!(
                (read(FORWARDING), read(ACCEPT_RA)),
                ("1".into(), "2".into())
            );
            for pool in &pools {
                let conn = pool.get_connection().await.unwrap();
                conn.close(0, "done");
                conn.closed().await;
            }
            drop(pools);
            let deadline = Instant::now() + Duration::from_secs(10);
            while (read(FORWARDING), read(ACCEPT_RA)) != ("0".into(), "1".into()) {
                assert!(Instant::now() < deadline, "sysctls were not restored");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        },
    );
    assert_clean_ftcp_of_both_families(&wire);
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
fn ftcp_tun_server_takes_both_families() {
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| async {
            // One server takes both families, the other one has its own subnet.
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(echo_server(server_cfg(FtcpMode::Tun, "[::]:4433"), tx));
            rx.await.unwrap();
            let mut fixed = server_cfg(FtcpMode::Tun, "[fd88::2]:4434");
            fixed.tun_ip = Some(TunIpCidr::parse_str("fd12:3456:789a::1/126").unwrap());
            echo_server(fixed, ready).await;
        },
        async {
            let mut pools = Vec::new();
            for server in ["10.88.0.2:4433", "[fd88::2]:4433", "[fd88::2]:4434"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let cfg = client_cfg(FtcpMode::Raw, server, mode);
                    let pool = AdtpClientPool::new(cfg).unwrap();
                    echo(&pool, 1 << 20, pools.len()).await;
                    pools.push(pool);
                }
            }
            // Once a client is gone, its kernel answers late packets with a RST.
            assert_clean_ftcp_of_both_families(&wire);
        },
    );
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_fast_open_packs_syn_payload_and_saves_one_rtt() {
    const DELAY: Duration = Duration::from_millis(80);
    let wire = Arc::new(Wire {
        delay: DELAY,
        ..Default::default()
    });
    let seen = Arc::clone(&wire);
    joined(
        &wire,
        |ready| {
            let mut srv = server_cfg(FtcpMode::Driver, "0.0.0.0:4433");
            srv.driver_iface = Some("eth0".to_owned());
            srv.tfo = true;
            srv.replay_window_ms = 1000;
            echo_server(srv, ready)
        },
        async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let mut cfg = client_cfg(FtcpMode::Driver, "10.88.0.2:4433", AdtpMode::Fec);
            cfg.tfo = true;

            let mut pools = Vec::new();
            for (what, len, lossy, moved, in_syn, round_trips) in [
                ("no cookie yet", 517usize, false, false, 0..1usize, 2.0f64),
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

                let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
                hello.extend((hello.len()..len).map(|i| i as u8));

                let stream = pool.open_stream().await.unwrap();
                let mut stream = stream.early_gate().watch(stream);
                stream.write_all(&hello).await.unwrap();
                stream.flush().await.unwrap();
                let mut back = vec![0; len];
                stream.read_exact(&mut back).await.unwrap();
                assert_eq!(back, hello);

                let took = seen.opened.lock().unwrap().unwrap().elapsed();
                let took = took.as_secs_f64() / (2 * DELAY).as_secs_f64();
                let data = seen.syn_data.load(Ordering::Relaxed);
                assert!(in_syn.contains(&data), "{what}: {data} bytes in the SYN");
                assert!(
                    took > round_trips - 0.1 && took < round_trips + 0.6,
                    "{what}: {took:.2} RTT"
                );
                pools.push(pool);
            }
            echo(&pools[1], 1 << 20, 31).await;
            assert_eq!(seen.udp_on_port.load(Ordering::Relaxed), 0);
            assert_eq!(seen.rst.load(Ordering::Relaxed), 0);
            assert_eq!(seen.bad_ip_csum.load(Ordering::Relaxed), 0);
            assert_eq!(seen.bad_tcp_csum.load(Ordering::Relaxed), 0);
        },
    );
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn fast_open_saves_ftcp_tls_one_rtt() {
    const DELAY: Duration = Duration::from_millis(80);
    let wire = Arc::new(Wire {
        delay: DELAY,
        ..Default::default()
    });
    let seen = Arc::clone(&wire);
    joined(
        &wire,
        |ready| async move {
            std::fs::write("/proc/sys/net/ipv4/tcp_fastopen", "3").unwrap();
            let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut srv = server_cfg(FtcpMode::Raw, "0.0.0.0:4433");
            srv.carrier = CarrierKind::FtcpTls;
            srv.target = Some(target.local_addr().unwrap().to_string());
            srv.cipher = CipherSuite::ChaCha20Poly1305;
            srv.tfo = true;
            srv.replay_window_ms = 1000;
            echo_server(srv, ready).await;
        },
        async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let mut pools = Vec::new();
            for (what, early, lossy, moved, in_syn, round_trips) in [
                ("no cookie yet", false, false, false, 0..1usize, 3.0f64),
                ("hello in the SYN", false, false, false, 650..780, 2.0),
                ("data in the SYN", true, false, false, 1100..1440, 1.0),
                (
                    "SYNs with data get lost",
                    true,
                    true,
                    false,
                    1100..1440,
                    3.3,
                ),
                ("remembered", true, false, false, 0..1, 2.0),
                ("another network", true, false, true, 1100..1440, 1.0),
            ] {
                seen.drop_syn_data.store(lossy, Ordering::Relaxed);
                let mut cfg = client_cfg(FtcpMode::Driver, "10.88.0.2:4433", AdtpMode::Fec);
                cfg.carrier = CarrierKind::FtcpTls;
                cfg.sni = Some("www.example.com".to_owned());
                cfg.cipher = CipherSuite::ChaCha20Poly1305;
                cfg.tfo = true;
                cfg.send_earlydata = early.into();
                let pool = AdtpClientPool::new(cfg).unwrap();
                if moved {
                    pool.on_network_changed();
                }
                *seen.opened.lock().unwrap() = None;
                seen.syn_data.store(0, Ordering::Relaxed);

                let mut hello = vec![22, 3, 1, 6, 251, 1, 0, 6, 247, 3, 3];
                hello.extend((hello.len()..517).map(|i| i as u8));
                let stream = pool.open_stream().await.unwrap();
                let mut stream = stream.early_gate().watch(stream);
                stream.write_all(&hello).await.unwrap();
                stream.flush().await.unwrap();
                let mut back = vec![0; hello.len()];
                stream.read_exact(&mut back).await.unwrap();
                assert_eq!(back, hello);

                let took = seen.opened.lock().unwrap().unwrap().elapsed();
                let took = took.as_secs_f64() / (2 * DELAY).as_secs_f64();
                let data = seen.syn_data.load(Ordering::Relaxed);
                println!("{what}: {took:.2} RTT, {data} bytes in the SYN");
                assert!(in_syn.contains(&data), "{what}: {data} bytes in the SYN");
                assert!(
                    took > round_trips - 0.1 && took < round_trips + 0.6,
                    "{what}: {took:.2} RTT"
                );
                pools.push(pool);
            }
            // The server took these connections over from its kernel.
            for (i, pool) in pools.iter().enumerate() {
                echo(pool, 1 << 20, i).await;
            }
            assert_eq!(seen.rst.load(Ordering::Relaxed), 0);
            assert_eq!(seen.bad_ip_csum.load(Ordering::Relaxed), 0);
            assert_eq!(seen.bad_tcp_csum.load(Ordering::Relaxed), 0);
        },
    );
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_allow_udp_fallback_serves_faketcp_and_plain_udp_on_same_port() {
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| {
            let mut srv = server_cfg(FtcpMode::Driver, "0.0.0.0:4433");
            srv.driver_iface = Some("eth0".to_owned());
            srv.allow_udp_fallback = true;
            echo_server(srv, ready)
        },
        async {
            let ftcp_pool = AdtpClientPool::new(client_cfg(
                FtcpMode::Driver,
                "10.88.0.2:4433",
                AdtpMode::Fec,
            ))
            .unwrap();
            let udp_pool = AdtpClientPool::new(ClientConfig {
                carrier: CarrierKind::Udp,
                ftcp_mode: Default::default(),
                driver_iface: None,
                ..client_cfg(FtcpMode::Driver, "10.88.0.2:4433", AdtpMode::Fec)
            })
            .unwrap();
            tokio::join!(echo(&ftcp_pool, 1 << 20, 41), echo(&udp_pool, 1 << 20, 42));
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_ip_csum.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
        },
    );
    assert!(wire.tcp_v4.load(Ordering::Relaxed) > 100);
    assert!(wire.udp_on_port.load(Ordering::Relaxed) > 100);
}

fn in_ci() -> bool {
    std::env::var_os("CI").is_some_and(|v| {
        let s = v.to_string_lossy();
        let t = s.trim();
        !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
    })
}

fn move_link_to_netns_fd(ifname: &str, netns_fd: libc::c_int) {
    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_ACK: u16 = 0x0004;
    const IFLA_NET_NS_FD: u16 = 28;

    let c_name = std::ffi::CString::new(ifname).unwrap();
    let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    assert!(ifindex != 0, "if_nametoindex({ifname}) failed");

    let sock = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    assert!(sock >= 0, "open NETLINK_ROUTE failed");

    let mut msg = [0u8; 40];
    msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[20..24].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    msg[32..34].copy_from_slice(&8u16.to_ne_bytes());
    msg[34..36].copy_from_slice(&IFLA_NET_NS_FD.to_ne_bytes());
    msg[36..40].copy_from_slice(&(netns_fd as i32).to_ne_bytes());

    let sent = unsafe { libc::send(sock, msg.as_ptr().cast(), msg.len(), 0) };
    assert_eq!(sent, 40, "NETLINK_ROUTE send failed");

    let mut ack = [0u8; 128];
    let n = unsafe { libc::recv(sock, ack.as_mut_ptr().cast(), ack.len(), 0) };
    unsafe { libc::close(sock) };
    assert!(n >= 20, "NETLINK_ROUTE short ack");
    let err = i32::from_ne_bytes(ack[16..20].try_into().unwrap());
    assert_eq!(
        err,
        0,
        "IFLA_NET_NS_FD move failed: {}",
        std::io::Error::from_raw_os_error(-err)
    );
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_tcx_and_xdp_over_real_kernel_veth_pair() {
    require_netns_privileges();
    ip("link set lo up");
    let add = Command::new("ip")
        .args([
            "link", "add", "eth0", "type", "veth", "peer", "name", "eth1",
        ])
        .output()
        .unwrap();
    if !add.status.success() {
        let stderr = String::from_utf8_lossy(&add.stderr);
        assert!(
            !in_ci(),
            "veth creation failed in CI (silent skip is forbidden): {}",
            stderr.trim()
        );
        eprintln!(
            "Fake-TCP driver: skipping veth kernel datapath check outside CI ({})",
            stderr.trim()
        );
        return;
    }

    let (ns_tx, ns_rx) = std::sync::mpsc::channel::<File>();
    let (moved_tx, moved_rx) = std::sync::mpsc::channel::<()>();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    std::thread::spawn(move || {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        ip("link set lo up");
        let ns_file =
            File::open("/proc/thread-self/ns/net").expect("open /proc/thread-self/ns/net");
        ns_tx.send(ns_file).unwrap();
        moved_rx.recv().unwrap();

        ip("link set eth1 name eth0");
        ip("addr add 10.89.0.2/24 dev eth0");
        ip("addr add fd89::2/64 dev eth0 nodad");
        ip("link set eth0 up");
        runtime().block_on(async move {
            let mut srv = server_cfg(FtcpMode::Driver, "[::]:4433");
            srv.driver_iface = Some("eth0".to_owned());
            echo_server(srv, ready_tx).await;
        });
    });

    let peer_ns = ns_rx.recv().unwrap();
    move_link_to_netns_fd("eth1", peer_ns.as_raw_fd());
    drop(peer_ns);
    ip("addr add 10.89.0.1/24 dev eth0");
    ip("addr add fd89::1/64 dev eth0 nodad");
    ip("link set eth0 up");
    moved_tx.send(()).unwrap();

    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            ready_rx.await.expect("veth server failed");
            for server in ["10.89.0.2:4433", "[fd89::2]:4433"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let pool =
                        AdtpClientPool::new(client_cfg(FtcpMode::Driver, server, mode)).unwrap();
                    echo(&pool, 2 << 20, 77).await;
                }
            }
        })
        .await
        .expect("veth transfer timed out");
    });
}

#[test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and CAP_BPF"]
fn mimic_ebpf_client_interoperates_with_raw_ftcp_tls_server() {
    let wire = Arc::new(Wire::default());
    joined(
        &wire,
        |ready| async move {
            let dummy_target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let target_addr = dummy_target.local_addr().unwrap();
            std::thread::spawn(move || {
                while let Ok((s, _)) = dummy_target.accept() {
                    drop(s);
                }
            });
            let srv = ServerConfig {
                listen_addr: "[::]:4433".parse().unwrap(),
                psks: vec![[0x3c; 32]],
                carrier: CarrierKind::FtcpTls,
                target: Some(target_addr.to_string()),
                ftcp_mode: FtcpMode::Raw.into(),
                cipher: CipherSuite::ChaCha20Poly1305,
                ..Default::default()
            };
            echo_server(srv, ready).await;
        },
        async {
            let mut conns = Vec::new();
            let mut pools = Vec::new();
            for server in ["10.88.0.2:4433", "[fd88::2]:4433"] {
                for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
                    let cli = ClientConfig {
                        server_addr: server.parse().unwrap(),
                        psk: Some([0x3c; 32]),
                        carrier: CarrierKind::FtcpTls,
                        sni: Some("www.example.com".to_owned()),
                        ftcp_mode: FtcpMode::Driver.into(),
                        driver_iface: Some("eth0".to_owned()),
                        cipher: CipherSuite::ChaCha20Poly1305,
                        mode,
                        handshake_timeout_ms: 8_000,
                        ..Default::default()
                    };
                    let pool = AdtpClientPool::new(cli).unwrap();
                    let conn = pool.get_connection().await.unwrap();
                    echo(&pool, 1 << 20, 88).await;
                    conns.push(conn);
                    pools.push(pool);
                }
            }
            assert_eq!(wire.udp_on_port.load(Ordering::Relaxed), 0);
            assert_eq!(wire.rst.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_ip_csum.load(Ordering::Relaxed), 0);
            assert_eq!(wire.bad_tcp_csum.load(Ordering::Relaxed), 0);
            for conn in conns {
                conn.close(0, "done");
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(pools);
        },
    );
}
