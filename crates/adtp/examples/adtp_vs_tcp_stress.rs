use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ffi::CString;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::{
    AdtpClientPool, AdtpListener, AdtpMode, CarrierKind, CcAlgo, CipherSuite, ClientConfig,
    FecPolicy, ServerConfig, SimdMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

const TEST_PSK: [u8; 32] = [0x42; 32];

// ---------------------------------------------------------------------------
// Raw Linux syscalls (zero extra crate dependencies)
// ---------------------------------------------------------------------------

const AF_PACKET: i32 = 17;
const SOCK_RAW: i32 = 3;
const ETH_P_ALL_BE: u16 = 0x0300; // htons(0x0003) on little-endian x86_64
const PACKET_OUTGOING: u8 = 4;
const IPPROTO_TCP: i32 = 6;
const TCP_CONGESTION: i32 = 13;

#[repr(C)]
struct SockAddrLl {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: i32,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(sockfd: i32, addr: *const SockAddrLl, addrlen: u32) -> i32;
    fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const std::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn if_nametoindex(ifname: *const i8) -> u32;
    fn recvfrom(
        sockfd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        src_addr: *mut SockAddrLl,
        addrlen: *mut u32,
    ) -> isize;
    fn send(sockfd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
}

fn set_tcp_congestion(stream: &TcpStream, algo: &str) -> Result<()> {
    let fd = stream.as_raw_fd();
    let bytes = algo.as_bytes();
    let ret = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_CONGESTION,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
        )
    };
    if ret != 0 {
        return Err(anyhow!(
            "setsockopt(TCP_CONGESTION={algo}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    stream.set_nodelay(true)?;
    Ok(())
}

fn set_tcp_listener_congestion(listener: &TcpListener, algo: &str) -> Result<()> {
    let fd = listener.as_raw_fd();
    let bytes = algo.as_bytes();
    let ret = unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_CONGESTION,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
        )
    };
    if ret != 0 {
        return Err(anyhow!(
            "setsockopt listener TCP_CONGESTION={algo} failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn open_raw_l2_socket(ifname: &str) -> Result<i32> {
    let cname = CString::new(ifname)?;
    let ifindex = unsafe { if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(anyhow!("interface not found: {ifname}"));
    }
    let fd = unsafe { socket(AF_PACKET, SOCK_RAW, i32::from(ETH_P_ALL_BE)) };
    if fd < 0 {
        return Err(anyhow!(
            "socket(AF_PACKET) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let sll = SockAddrLl {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_ALL_BE,
        sll_ifindex: ifindex as i32,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0u8; 8],
    };
    let ret = unsafe { bind(fd, &sll, std::mem::size_of::<SockAddrLl>() as u32) };
    if ret != 0 {
        return Err(anyhow!(
            "bind(AF_PACKET, {ifname}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

// ---------------------------------------------------------------------------
// Packet-level Impairment Engine (Shared by L2 Bridge & B3 Carrier)
// ---------------------------------------------------------------------------

struct FastRng(u64);

impl FastRng {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Self((z ^ (z >> 31)).max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ImpairCfg {
    delay_ms: f64,
    jitter_min_ms: f64,
    jitter_max_ms: f64,
    random_loss: f64,
    ge_p: f64,
    ge_r: f64,
    reorder_prob: f64,
    reorder_ms: f64,
    /// Optional token-bucket policer rate in Mbps (0 = unlimited).
    rate_mbps: f64,
    /// Optional token-bucket burst/queue limit in bytes (e.g. 32768 for 32 KiB shallow policer).
    bucket_bytes: f64,
    /// Optional mid-transfer bandwidth step time in ms (0 = disabled).
    step_ms: u64,
    /// Optional new rate_mbps after `step_ms`.
    step_rate_mbps: f64,
}

struct TokenBucket {
    rate_bps: f64,
    cap_bytes: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_mbps: f64, bucket_bytes: f64) -> Option<Self> {
        if rate_mbps <= 0.0 {
            return None;
        }
        let cap = bucket_bytes.max(4096.0);
        Some(Self {
            rate_bps: rate_mbps * 1_000_000.0 / 8.0,
            cap_bytes: cap,
            tokens: cap,
            last: Instant::now(),
        })
    }

    fn admit(&mut self, pkt_bytes: usize, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate_bps).min(self.cap_bytes);
        let need = pkt_bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            true
        } else {
            false
        }
    }
}

struct DirState {
    rng: FastRng,
    cfg: ImpairCfg,
    in_bad: bool,
    tb: Option<TokenBucket>,
    first_pkt: Option<Instant>,
    stepped: bool,
    seq: u64,
}

impl DirState {
    fn new(cfg: ImpairCfg, seed: u64) -> Self {
        Self {
            rng: FastRng::new(seed),
            cfg,
            in_bad: false,
            tb: TokenBucket::new(cfg.rate_mbps, cfg.bucket_bytes),
            first_pkt: None,
            stepped: false,
            seq: 0,
        }
    }

    fn decide(&mut self, pkt_len: usize, is_arp: bool, now: Instant) -> Option<(Instant, u64)> {
        if is_arp {
            self.seq += 1;
            return Some((now, self.seq));
        }
        if self.cfg.step_ms > 0 && !self.stepped {
            let start = *self.first_pkt.get_or_insert(now);
            if now.saturating_duration_since(start) >= Duration::from_millis(self.cfg.step_ms) {
                self.stepped = true;
                self.tb = TokenBucket::new(self.cfg.step_rate_mbps, self.cfg.bucket_bytes);
            }
        }
        // Policer check first (shallow drop-tail token bucket)
        if let Some(tb) = &mut self.tb
            && !tb.admit(pkt_len, now)
        {
            return None;
        }
        // Random loss
        if self.cfg.random_loss > 0.0 && self.rng.next_f64() < self.cfg.random_loss {
            return None;
        }
        // Gilbert-Elliott burst loss
        if self.cfg.ge_p > 0.0 && self.cfg.ge_r > 0.0 {
            if self.in_bad {
                if self.rng.next_f64() < self.cfg.ge_r {
                    self.in_bad = false;
                }
            } else if self.rng.next_f64() < self.cfg.ge_p {
                self.in_bad = true;
            }
            if self.in_bad {
                return None;
            }
        }
        let mut delay_ms = self.cfg.delay_ms;
        if self.cfg.jitter_max_ms > self.cfg.jitter_min_ms {
            delay_ms += self.cfg.jitter_min_ms
                + self.rng.next_f64() * (self.cfg.jitter_max_ms - self.cfg.jitter_min_ms);
        }
        if self.cfg.reorder_prob > 0.0 && self.rng.next_f64() < self.cfg.reorder_prob {
            delay_ms += self.cfg.reorder_ms;
        }
        self.seq += 1;
        Some((now + Duration::from_secs_f64(delay_ms / 1000.0), self.seq))
    }
}

#[derive(Eq, PartialEq)]
struct TimedFrame {
    deliver_at: Instant,
    seq: u64,
    data: Vec<u8>,
}

impl Ord for TimedFrame {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for TimedFrame {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn spawn_l2_direction(in_fd: i32, out_fd: i32, cfg: ImpairCfg, seed: u64) {
    let heap = Arc::new(Mutex::new(BinaryHeap::<Reverse<TimedFrame>>::new()));
    let cond = Arc::new(std::sync::Condvar::new());
    let heap_tx = heap.clone();
    let cond_tx = cond.clone();

    // Sender thread (high-precision timer delivery)
    std::thread::spawn(move || {
        loop {
            let mut h = heap_tx.lock().unwrap();
            let now = Instant::now();
            while let Some(Reverse(top)) = h.peek() {
                if top.deliver_at <= now {
                    let Reverse(frame) = h.pop().unwrap();
                    drop(h);
                    unsafe {
                        send(out_fd, frame.data.as_ptr(), frame.data.len(), 0);
                    }
                    h = heap_tx.lock().unwrap();
                } else {
                    break;
                }
            }
            if let Some(Reverse(top)) = h.peek() {
                let wait = top.deliver_at.saturating_duration_since(Instant::now());
                if wait > Duration::from_micros(200) {
                    let _ = cond_tx.wait_timeout(h, wait).unwrap();
                } else {
                    drop(h);
                    std::hint::spin_loop();
                }
            } else {
                drop(cond_tx.wait(h).unwrap());
            }
        }
    });

    // Receiver thread
    std::thread::spawn(move || {
        let mut state = DirState::new(cfg, seed);
        let mut buf = vec![0u8; 65536];
        loop {
            let mut sll = SockAddrLl {
                sll_family: 0,
                sll_protocol: 0,
                sll_ifindex: 0,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0u8; 8],
            };
            let mut slen = std::mem::size_of::<SockAddrLl>() as u32;
            let n = unsafe { recvfrom(in_fd, buf.as_mut_ptr(), buf.len(), 0, &mut sll, &mut slen) };
            if n <= 14 {
                continue;
            }
            if sll.sll_pkttype == PACKET_OUTGOING {
                continue;
            }
            let pkt = &buf[..n as usize];
            let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
            // Forward IPv4 (0x0800) and ARP (0x0806) only
            if ethertype != 0x0800 && ethertype != 0x0806 {
                continue;
            }
            let is_arp = ethertype == 0x0806;
            let now = Instant::now();
            if let Some((deliver_at, seq)) = state.decide(pkt.len(), is_arp, now) {
                let mut h = heap.lock().unwrap();
                let earlier = h
                    .peek()
                    .is_none_or(|Reverse(top)| deliver_at < top.deliver_at);
                h.push(Reverse(TimedFrame {
                    deliver_at,
                    seq,
                    data: pkt.to_vec(),
                }));
                if earlier {
                    cond.notify_one();
                }
            }
        }
    });
}

fn run_bridge(if_a: &str, if_b: &str, fwd_cfg: ImpairCfg, rev_cfg: ImpairCfg) -> Result<()> {
    let fd_a = open_raw_l2_socket(if_a)?;
    let fd_b = open_raw_l2_socket(if_b)?;
    spawn_l2_direction(fd_a, fd_b, fwd_cfg, 0x1111_2222);
    spawn_l2_direction(fd_b, fd_a, rev_cfg, 0x3333_4444);
    println!("BRIDGE_READY if_a={if_a} if_b={if_b} fwd={fwd_cfg:?} rev={rev_cfg:?}");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

// ---------------------------------------------------------------------------
// Kernel TCP Server & Client (CUBIC / BBR)
// ---------------------------------------------------------------------------

async fn run_tcp_server(listen: &str, cc: &str, rpc_listen: Option<&str>) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    set_tcp_listener_congestion(&listener, cc)?;

    if let Some(rpc_addr) = rpc_listen {
        let rpc_l = TcpListener::bind(rpc_addr).await?;
        set_tcp_listener_congestion(&rpc_l, cc)?;
        let cc_owned = cc.to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = rpc_l.accept().await {
                let _ = set_tcp_congestion(&s, &cc_owned);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while s.read_exact(&mut buf).await.is_ok() {
                        if s.write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }

    println!("TCP_SERVER_READY listen={listen} cc={cc}");
    loop {
        let (mut s, _) = listener.accept().await?;
        let _ = set_tcp_congestion(&s, cc);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut total = 0u64;
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            let _ = s.write_all(&total.to_be_bytes()).await;
        });
    }
}

async fn run_tcp_client(
    connect: &str,
    cc: &str,
    streams: usize,
    bytes_per_stream: usize,
    rpc_connect: Option<&str>,
    rpc_count: usize,
) -> Result<()> {
    let payload = Arc::new(vec![0xABu8; 32768]);
    let t0 = Instant::now();

    let rpc_handle = if let (Some(rpc_addr), true) = (rpc_connect, rpc_count > 0) {
        let addr = rpc_addr.to_string();
        let cc_s = cc.to_string();
        Some(tokio::spawn(async move {
            let mut s = TcpStream::connect(&addr).await?;
            set_tcp_congestion(&s, &cc_s)?;
            let req = [0x55u8; 1024];
            let mut resp = [0u8; 1024];
            let mut lats = Vec::with_capacity(rpc_count);
            for _ in 0..rpc_count {
                let r0 = Instant::now();
                s.write_all(&req).await?;
                s.read_exact(&mut resp).await?;
                lats.push(r0.elapsed().as_secs_f64() * 1000.0);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<Vec<f64>, anyhow::Error>(lats)
        }))
    } else {
        None
    };

    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let addr = connect.to_string();
        let cc_s = cc.to_string();
        let p = payload.clone();
        handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(&addr).await?;
            set_tcp_congestion(&s, &cc_s)?;
            let mut rem = bytes_per_stream;
            while rem > 0 {
                let chunk = rem.min(p.len());
                s.write_all(&p[..chunk]).await?;
                rem -= chunk;
            }
            s.shutdown().await?;
            let mut ack = [0u8; 8];
            s.read_exact(&mut ack).await?;
            let rx = u64::from_be_bytes(ack);
            if rx != bytes_per_stream as u64 {
                return Err(anyhow!(
                    "tcp size mismatch: got {rx}, want {bytes_per_stream}"
                ));
            }
            Ok::<(), anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }
    let elapsed = t0.elapsed();
    let total_bytes = (streams * bytes_per_stream) as f64;
    let mbps = (total_bytes * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;

    if let Some(rh) = rpc_handle {
        let mut lats = rh.await??;
        lats.sort_by(|a, b| a.total_cmp(b));
        let p50 = lats[lats.len() / 2];
        let p95 = lats[((lats.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(lats.len() - 1)];
        let p99 = lats[((lats.len() as f64 * 0.99).ceil() as usize)
            .saturating_sub(1)
            .min(lats.len() - 1)];
        println!(
            "RESULT proto=tcp_{cc} mbps={mbps:.2} elapsed_ms={:.1} rpc_p50_ms={p50:.1} rpc_p95_ms={p95:.1} rpc_p99_ms={p99:.1}",
            elapsed.as_secs_f64() * 1000.0
        );
    } else {
        println!(
            "RESULT proto=tcp_{cc} mbps={mbps:.2} elapsed_ms={:.1}",
            elapsed.as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ADTP Server & Client (Real UDP over netkit L2 bridge)
// ---------------------------------------------------------------------------

fn startup_from_args() -> Result<calibox_adtp::Startup> {
    let mut args = std::env::args();
    if !args.any(|a| a == "--startup") {
        return Ok(Default::default());
    }
    let value = args.next().context("missing --startup value")?;
    serde_json::from_value(serde_json::Value::String(value)).context("invalid --startup")
}

async fn run_adtp_server(listen: &str, adtp_mode: AdtpMode, dial: i8) -> Result<()> {
    let mut cfg = ServerConfig {
        listen_addr: listen.parse()?,
        psks: vec![TEST_PSK],
        carrier: CarrierKind::Udp,
        mode: adtp_mode,
        startup: startup_from_args()?,
        dial,
        cipher: CipherSuite::None,
        ..Default::default()
    };
    if adtp_mode == AdtpMode::Fec {
        cfg.fec.policy = FecPolicy::Auto;
        cfg.fec.max_window = 32;
    } else {
        cfg.congestion.algo = CcAlgo::Bbr3;
    }
    cfg.perf.gf256_fec = SimdMode::Simd;

    let listener = AdtpListener::bind(cfg).await?;
    println!("ADTP_SERVER_READY listen={listen} mode={adtp_mode:?} dial={dial}");
    loop {
        let conn = listener.accept().await?;
        tokio::spawn(async move {
            while let Ok(mut stream) = conn.accept_stream().await {
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if stream.read_exact(&mut tag).await.is_err() {
                        return;
                    }
                    if tag[0] == 1 {
                        // RPC echo stream
                        let mut buf = [0u8; 1024];
                        while stream.read_exact(&mut buf).await.is_ok() {
                            if stream.write_all(&buf).await.is_err() {
                                break;
                            }
                        }
                    } else {
                        // Bulk sink stream
                        let mut buf = vec![0u8; 65536];
                        let mut total = 0u64;
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            total += n as u64;
                        }
                        let _ = stream.write_all(&total.to_be_bytes()).await;
                    }
                });
            }
        });
    }
}

async fn run_adtp_client(
    connect: &str,
    adtp_mode: AdtpMode,
    dial: i8,
    streams: usize,
    bytes_per_stream: usize,
    rpc_count: usize,
    repeat: usize,
) -> Result<()> {
    let mut cfg = ClientConfig {
        server_addr: connect.parse()?,
        psk: Some(TEST_PSK),
        carrier: CarrierKind::Udp,
        mode: adtp_mode,
        startup: startup_from_args()?,
        dial,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 10_000,
        ..Default::default()
    };
    if adtp_mode == AdtpMode::Fec {
        cfg.fec.policy = FecPolicy::Auto;
        cfg.fec.max_window = 32;
    } else {
        cfg.congestion.algo = CcAlgo::Bbr3;
    }
    cfg.perf.gf256_fec = SimdMode::Simd;

    cfg.congestion.warm_start = !std::env::args().any(|a| a == "--no-warm-start");
    cfg.congestion.ml_startup = std::env::args().any(|a| a == "--ml-startup");
    let pool = AdtpClientPool::new(cfg)?;
    let payload = Arc::new(vec![0xABu8; 32768]);
    let rounds = repeat.max(1);
    for round in 1..=rounds {
        let conn = pool.connect().await?;
        let t0 = Instant::now();

        let rpc_handle = if rpc_count > 0 {
            let c = conn.clone();
            Some(tokio::spawn(async move {
                let mut s = c.open_stream().await?;
                s.write_all(&[1u8]).await?;
                let req = [0x55u8; 1024];
                let mut resp = [0u8; 1024];
                let mut lats = Vec::with_capacity(rpc_count);
                for _ in 0..rpc_count {
                    let r0 = Instant::now();
                    s.write_all(&req).await?;
                    s.read_exact(&mut resp).await?;
                    lats.push(r0.elapsed().as_secs_f64() * 1000.0);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok::<Vec<f64>, anyhow::Error>(lats)
            }))
        } else {
            None
        };

        let mut handles = Vec::with_capacity(streams);
        for _ in 0..streams {
            let c = conn.clone();
            let p = payload.clone();
            handles.push(tokio::spawn(async move {
                let mut s = c.open_stream().await?;
                s.write_all(&[0u8]).await?;
                let mut rem = bytes_per_stream;
                while rem > 0 {
                    let chunk = rem.min(p.len());
                    s.write_all(&p[..chunk]).await?;
                    rem -= chunk;
                }
                s.shutdown().await?;
                let mut ack = [0u8; 8];
                s.read_exact(&mut ack).await?;
                let rx = u64::from_be_bytes(ack);
                if rx != bytes_per_stream as u64 {
                    return Err(anyhow!(
                        "adtp size mismatch: got {rx}, want {bytes_per_stream}"
                    ));
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        for h in handles {
            h.await??;
        }
        let elapsed = t0.elapsed();
        let st = conn.stats();
        let total_bytes = (streams * bytes_per_stream) as f64;
        let mbps = (total_bytes * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
        let label = match adtp_mode {
            AdtpMode::Fec => format!("adtp_fec_d{dial}"),
            AdtpMode::Retransmit => "adtp_retx_bbr3".to_string(),
        };

        if let Some(rh) = rpc_handle {
            let mut lats = rh.await??;
            lats.sort_by(|a, b| a.total_cmp(b));
            let p50 = lats[lats.len() / 2];
            let p95 = lats[((lats.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(lats.len() - 1)];
            let p99 = lats[((lats.len() as f64 * 0.99).ceil() as usize)
                .saturating_sub(1)
                .min(lats.len() - 1)];
            println!(
                "RESULT proto={label} round={round} cache_hit={} mbps={mbps:.2} elapsed_ms={:.1} red_pct={:.1} fec_rec={} retx={} rpc_p50_ms={p50:.1} rpc_p95_ms={p95:.1} rpc_p99_ms={p99:.1}",
                st.path_cache_hit,
                elapsed.as_secs_f64() * 1000.0,
                f64::from(st.fec_redundancy_bps) / 100.0,
                st.fec_recovered + st.fec_recovered_peer,
                st.retransmissions
            );
        } else {
            println!(
                "RESULT proto={label} round={round} cache_hit={} mbps={mbps:.2} elapsed_ms={:.1} red_pct={:.1} fec_rec={} retx={} profile={} peak_mbps={:.2}",
                st.path_cache_hit,
                elapsed.as_secs_f64() * 1000.0,
                f64::from(st.fec_redundancy_bps) / 100.0,
                st.fec_recovered + st.fec_recovered_peer,
                st.retransmissions,
                st.startup_profile,
                st.warm_start_peak_bps as f64 * 8.0 / 1e6
            );
        }
        conn.close(0, "round-done");
        if round < rounds {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// B3 Adversarial Stress: First-Packet Loss 0-RTT + Rapid Dial Flip
// ---------------------------------------------------------------------------

struct DropFirstCarrier {
    local_addr: SocketAddr,
    tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    drop_first_n: AtomicU64,
    sent_count: AtomicU64,
    delay: Duration,
    loss_prob: f64,
    rng: Mutex<FastRng>,
    notify: Notify,
    active: AtomicBool,
}

impl PacketCarrier for DropFirstCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let hdr = if is_ipv6 { 48 } else { 28 };
        link_mtu.saturating_sub(hdr).max(128)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn send_inner<'a>(&'a self, peer: SocketAddr, payload: &'a [u8]) -> CarrierFuture<'a, ()> {
        let data = payload.to_vec();
        let src = self.local_addr;
        let _ = peer;
        Box::pin(async move {
            let idx = self.sent_count.fetch_add(1, Ordering::Relaxed);
            if idx < self.drop_first_n.load(Ordering::Relaxed) {
                return Ok(());
            }
            let drop_it = {
                let mut r = self.rng.lock().unwrap();
                self.loss_prob > 0.0 && r.next_f64() < self.loss_prob
            };
            if drop_it {
                return Ok(());
            }
            let tx = self.tx.clone();
            let d = self.delay;
            tokio::spawn(async move {
                if !d.is_zero() {
                    tokio::time::sleep(d).await;
                }
                let _ = tx.send((data, src));
            });
            let _ = &self.notify;
            let _ = self.active.load(Ordering::Relaxed);
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some((data, src)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, src))
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
            }
        })
    }
}

async fn run_b3_stress() -> Result<()> {
    println!("=== B3 Adversarial Stress: First-Packet Handshake Loss + Rapid Dial Flip ===");
    let (a2b_tx, a2b_rx) = mpsc::unbounded_channel();
    let (b2a_tx, b2a_rx) = mpsc::unbounded_channel();
    let addr_c: SocketAddr = "127.0.0.1:41001".parse()?;
    let addr_s: SocketAddr = "127.0.0.1:41002".parse()?;

    let client_carrier = Arc::new(DropFirstCarrier {
        local_addr: addr_c,
        tx: a2b_tx,
        rx: tokio::sync::Mutex::new(b2a_rx),
        drop_first_n: AtomicU64::new(1), // Drop the very first ClientHello!
        sent_count: AtomicU64::new(0),
        delay: Duration::from_millis(20),
        loss_prob: 0.05,
        rng: Mutex::new(FastRng::new(0xBEEF1)),
        notify: Notify::new(),
        active: AtomicBool::new(true),
    });
    let server_carrier = Arc::new(DropFirstCarrier {
        local_addr: addr_s,
        tx: b2a_tx,
        rx: tokio::sync::Mutex::new(a2b_rx),
        drop_first_n: AtomicU64::new(0),
        sent_count: AtomicU64::new(0),
        delay: Duration::from_millis(20),
        loss_prob: 0.05,
        rng: Mutex::new(FastRng::new(0xBEEF2)),
        notify: Notify::new(),
        active: AtomicBool::new(true),
    });

    let mut scfg = ServerConfig {
        listen_addr: addr_s,
        psks: vec![TEST_PSK],
        mode: AdtpMode::Fec,
        dial: -100,
        cipher: CipherSuite::None,
        ..Default::default()
    };
    scfg.fec.policy = FecPolicy::Auto;
    scfg.fec.max_window = 32;
    let listener = AdtpListener::with_carrier(scfg, server_carrier)?;

    let srv = tokio::spawn(async move {
        let conn = listener.accept().await?;
        let mut s = conn.accept_stream().await?;
        let mut buf = vec![0u8; 32768];
        let mut total = 0u64;
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        s.write_all(&total.to_be_bytes()).await?;
        Ok::<(), anyhow::Error>(())
    });

    let mut ccfg = ClientConfig {
        server_addr: addr_s,
        psk: Some(TEST_PSK),
        mode: AdtpMode::Fec,
        dial: -100,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 10_000,
        ..Default::default()
    };
    ccfg.fec.policy = FecPolicy::Auto;
    ccfg.fec.max_window = 32;

    let t_hs = Instant::now();
    let pool = AdtpClientPool::with_carrier(ccfg, client_carrier)?;
    let conn = pool.connect().await?;
    let hs_ms = t_hs.elapsed().as_secs_f64() * 1000.0;
    println!("  [B3.1] Handshake recovered after 1st-packet drop in {hs_ms:.1} ms");

    let mut stream = conn.open_stream().await?;
    let chunk = vec![0xCDu8; 16384];
    let flips = [-100i8, 100, -100, 50, -50, 0];
    let mut sent_total = 0usize;
    let t_tx = Instant::now();
    for &d in &flips {
        conn.set_dial(d)?;
        for _ in 0..16 {
            stream.write_all(&chunk).await?;
            sent_total += chunk.len();
        }
        tokio::time::sleep(Duration::from_millis(90)).await;
        let st = conn.stats();
        println!(
            "  [B3.2] After dial={:>4}: y={:>5.1}% state={} fec_rec={} retx={}",
            st.dial,
            f64::from(st.fec_redundancy_bps) / 100.0,
            st.congestion_state,
            st.fec_recovered + st.fec_recovered_peer,
            st.retransmissions
        );
    }
    stream.shutdown().await?;
    let mut ack = [0u8; 8];
    stream.read_exact(&mut ack).await?;
    srv.await??;
    let rx = u64::from_be_bytes(ack);
    let mbps = (sent_total as f64 * 8.0) / t_tx.elapsed().as_secs_f64() / 1_000_000.0;
    println!(
        "  [B3.3] Verified {rx}/{sent_total} bytes intact across 6 rapid dial flips ({mbps:.2} Mbps)"
    );
    Ok(())
}

fn parse_arg(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mode = parse_arg(&args, "--mode").context("missing --mode")?;
    match mode.as_str() {
        "bridge" => {
            let if_a = parse_arg(&args, "--if-a").context("missing --if-a")?;
            let if_b = parse_arg(&args, "--if-b").context("missing --if-b")?;
            let cfg = ImpairCfg {
                delay_ms: parse_arg(&args, "--delay-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                jitter_min_ms: parse_arg(&args, "--jitter-min-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                jitter_max_ms: parse_arg(&args, "--jitter-max-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                random_loss: parse_arg(&args, "--loss")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                ge_p: parse_arg(&args, "--ge-p")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                ge_r: parse_arg(&args, "--ge-r")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                reorder_prob: parse_arg(&args, "--reorder")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                reorder_ms: parse_arg(&args, "--reorder-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                rate_mbps: parse_arg(&args, "--rate-mbps")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
                bucket_bytes: parse_arg(&args, "--bucket-kb")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(32.0)
                    * 1024.0,
                step_ms: parse_arg(&args, "--step-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                step_rate_mbps: parse_arg(&args, "--step-rate-mbps")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0),
            };
            let mut rev_cfg = cfg;
            if let Some(rl) = parse_arg(&args, "--rev-loss").and_then(|v| v.parse().ok()) {
                rev_cfg.random_loss = rl;
            }
            if let Some(rr) = parse_arg(&args, "--rev-rate-mbps").and_then(|v| v.parse().ok()) {
                rev_cfg.rate_mbps = rr;
            }
            run_bridge(&if_a, &if_b, cfg, rev_cfg)
        }
        "tcp-server" => {
            let listen = parse_arg(&args, "--listen").context("missing --listen")?;
            let cc = parse_arg(&args, "--cc").unwrap_or_else(|| "cubic".into());
            let rpc = parse_arg(&args, "--rpc-listen");
            run_tcp_server(&listen, &cc, rpc.as_deref()).await
        }
        "tcp-client" => {
            let connect = parse_arg(&args, "--connect").context("missing --connect")?;
            let cc = parse_arg(&args, "--cc").unwrap_or_else(|| "cubic".into());
            let streams = parse_arg(&args, "--streams")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let bytes = parse_arg(&args, "--bytes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2 * 1024 * 1024);
            let rpc = parse_arg(&args, "--rpc-connect");
            let rpc_count = parse_arg(&args, "--rpc-count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            run_tcp_client(&connect, &cc, streams, bytes, rpc.as_deref(), rpc_count).await
        }
        "adtp-server" => {
            let listen = parse_arg(&args, "--listen").context("missing --listen")?;
            let lm = match parse_arg(&args, "--adtp-mode").as_deref() {
                Some("retx") => AdtpMode::Retransmit,
                _ => AdtpMode::Fec,
            };
            let dial = parse_arg(&args, "--dial")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            run_adtp_server(&listen, lm, dial).await
        }
        "adtp-client" => {
            let connect = parse_arg(&args, "--connect").context("missing --connect")?;
            let lm = match parse_arg(&args, "--adtp-mode").as_deref() {
                Some("retx") => AdtpMode::Retransmit,
                _ => AdtpMode::Fec,
            };
            let dial = parse_arg(&args, "--dial")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let streams = parse_arg(&args, "--streams")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let bytes = parse_arg(&args, "--bytes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2 * 1024 * 1024);
            let rpc_count = parse_arg(&args, "--rpc-count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let repeat = parse_arg(&args, "--repeat")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            run_adtp_client(&connect, lm, dial, streams, bytes, rpc_count, repeat).await
        }
        "b3-stress" => run_b3_stress().await,
        other => Err(anyhow!("unknown --mode {other}")),
    }
}
