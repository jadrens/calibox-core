use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hint::black_box;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use base64::Engine as _;
use calibox_dirtls::{Inbound as VlessInbound, Outbound as VlessOutbound, Proxy as VlessProxy, Server as VlessServer};
use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::gf256::select_mul_add_fn;
use calibox_adtp::{
    CarrierKind, CcAlgo, CipherSuite, ClientConfig, FecCodec, FecPolicy, AdtpClientPool,
    AdtpListener, AdtpMode, AdtpPerf, ServerConfig, SimdMode,
};
use calibox_ss::{
    Inbound as SsInbound, Proxy as SsProxy, outbound_with_perf as ss_outbound_with_perf,
    prepare_with_perf as ss_prepare_with_perf,
};
use calibox_transport::{Flow, Handler, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};

const BENCH_PSK: [u8; 32] = [0x42; 32];

// ---------------------------------------------------------------------------
// 1. GF(2^8) Micro-benchmark (Scalar LUT vs SIMD vpshufb)
// ---------------------------------------------------------------------------

fn run_gf256_microbench() {
    const PKT_LEN: usize = 1400;
    const WARMUP_ITERS: usize = 20_000;
    const BENCH_ITERS: usize = 500_000;

    let src: Vec<u8> = (0..PKT_LEN).map(|i| ((i * 131 + 17) & 0xFF) as u8).collect();
    let mut dst_scalar = vec![0x5Au8; PKT_LEN];
    let mut dst_simd = vec![0x5Au8; PKT_LEN];

    let scalar_fn = select_mul_add_fn(SimdMode::Scalar);
    let simd_fn = select_mul_add_fn(SimdMode::Simd);

    // Warmup
    for i in 0..WARMUP_ITERS {
        let coeff = ((i % 254) + 2) as u8;
        scalar_fn(black_box(&mut dst_scalar), black_box(&src), coeff);
        simd_fn(black_box(&mut dst_simd), black_box(&src), coeff);
    }
    assert_eq!(dst_scalar, dst_simd, "SIMD/Scalar parity mismatch!");

    let t0 = Instant::now();
    for i in 0..BENCH_ITERS {
        let coeff = ((i % 254) + 2) as u8;
        scalar_fn(black_box(&mut dst_scalar), black_box(&src), coeff);
    }
    let scalar_dur = t0.elapsed();

    let t1 = Instant::now();
    for i in 0..BENCH_ITERS {
        let coeff = ((i % 254) + 2) as u8;
        simd_fn(black_box(&mut dst_simd), black_box(&src), coeff);
    }
    let simd_dur = t1.elapsed();
    assert_eq!(dst_scalar, dst_simd, "post-bench SIMD/Scalar parity mismatch!");

    let total_bytes = (PKT_LEN * BENCH_ITERS) as f64;
    let scalar_mb_s = (total_bytes / 1_000_000.0) / scalar_dur.as_secs_f64();
    let simd_mb_s = (total_bytes / 1_000_000.0) / simd_dur.as_secs_f64();
    let speedup = simd_mb_s / scalar_mb_s;

    println!("=== Micro-Benchmark: GF(2^8) mul_add ({PKT_LEN}B packet, {BENCH_ITERS} iters) ===");
    println!(
        "  Scalar LUT : {:9.1} MB/s  ({:.1} ns/pkt, {:.2} ms total)",
        scalar_mb_s,
        scalar_dur.as_nanos() as f64 / BENCH_ITERS as f64,
        scalar_dur.as_secs_f64() * 1000.0
    );
    println!(
        "  x86_64 SIMD: {:9.1} MB/s  ({:.1} ns/pkt, {:.2} ms total)",
        simd_mb_s,
        simd_dur.as_nanos() as f64 / BENCH_ITERS as f64,
        simd_dur.as_secs_f64() * 1000.0
    );
    println!("  Speedup    : {:9.2}x\n", speedup);
}

// ---------------------------------------------------------------------------
// 2. High-precision Impaired Link Simulator
// ---------------------------------------------------------------------------

struct FastRng(u64);

impl FastRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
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

#[derive(Clone, Copy, Debug)]
struct LinkProfile {
    one_way_delay: Duration,
    /// Optional per-packet random one-way jitter `[jitter_min, jitter_max]` (adds to RTT).
    jitter_min: Duration,
    jitter_max: Duration,
    random_loss: f64,
    /// Gilbert-Elliott P(Good -> Bad)
    ge_p: f64,
    /// Gilbert-Elliott P(Bad -> Good); avg burst length = 1 / ge_r
    ge_r: f64,
    reorder_prob: f64,
    reorder_extra_delay: Duration,
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            one_way_delay: Duration::ZERO,
            jitter_min: Duration::ZERO,
            jitter_max: Duration::ZERO,
            random_loss: 0.0,
            ge_p: 0.0,
            ge_r: 0.0,
            reorder_prob: 0.0,
            reorder_extra_delay: Duration::ZERO,
        }
    }
}

#[derive(Eq, PartialEq)]
struct ScheduledPkt {
    deliver_at: Instant,
    seq: u64,
    data: Vec<u8>,
    src: SocketAddr,
}

impl Ord for ScheduledPkt {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for ScheduledPkt {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct DirImpairment {
    rng: FastRng,
    profile: LinkProfile,
    in_bad_state: bool,
    current_burst_len: u64,
    next_seq: u64,
}

#[derive(Default)]
struct LinkCounters {
    sent: AtomicU64,
    dropped: AtomicU64,
    reordered: AtomicU64,
    burst_events: AtomicU64,
    burst_dropped: AtomicU64,
}

struct DelayPipe {
    heap: Mutex<BinaryHeap<Reverse<ScheduledPkt>>>,
    notify: Notify,
}

impl DelayPipe {
    fn spawn(
        out_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let pipe = Arc::new(Self {
            heap: Mutex::new(BinaryHeap::new()),
            notify: Notify::new(),
        });
        let p = pipe.clone();
        let handle = tokio::spawn(async move {
            loop {
                let next_deadline = {
                    let mut h = p.heap.lock().unwrap();
                    let now = Instant::now();
                    while let Some(Reverse(top)) = h.peek() {
                        if top.deliver_at <= now {
                            let Reverse(pkt) = h.pop().unwrap();
                            if out_tx.send((pkt.data, pkt.src)).is_err() {
                                return;
                            }
                        } else {
                            break;
                        }
                    }
                    h.peek().map(|Reverse(top)| top.deliver_at)
                };

                match next_deadline {
                    Some(deadline) => {
                        tokio::select! {
                            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
                            _ = p.notify.notified() => {}
                        }
                    }
                    None => {
                        p.notify.notified().await;
                    }
                }
            }
        });
        (pipe, handle)
    }

    fn push(&self, pkt: ScheduledPkt) {
        let should_notify = {
            let mut h = self.heap.lock().unwrap();
            let earlier = h
                .peek()
                .is_none_or(|Reverse(top)| pkt.deliver_at < top.deliver_at);
            h.push(Reverse(pkt));
            earlier
        };
        if should_notify {
            self.notify.notify_one();
        }
    }
}

struct ImpairedCarrier {
    local_addr: SocketAddr,
    pipe: Arc<DelayPipe>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    impair: Mutex<DirImpairment>,
    counters: Arc<LinkCounters>,
    _pump: tokio::task::JoinHandle<()>,
}

impl ImpairedCarrier {
    fn pair(
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        profile: LinkProfile,
    ) -> (Arc<Self>, Arc<Self>, Arc<LinkCounters>, Arc<LinkCounters>) {
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let (c2s_pipe, c2s_pump) = DelayPipe::spawn(c2s_tx);
        let (s2c_pipe, s2c_pump) = DelayPipe::spawn(s2c_tx);

        let c2s_cnt = Arc::new(LinkCounters::default());
        let s2c_cnt = Arc::new(LinkCounters::default());

        let client = Arc::new(Self {
            local_addr: client_addr,
            pipe: c2s_pipe,
            rx: tokio::sync::Mutex::new(s2c_rx),
            impair: Mutex::new(DirImpairment {
                rng: FastRng::new(0x00C0_FFEE_1234_5678),
                profile,
                in_bad_state: false,
                current_burst_len: 0,
                next_seq: 0,
            }),
            counters: c2s_cnt.clone(),
            _pump: c2s_pump,
        });

        let server = Arc::new(Self {
            local_addr: server_addr,
            pipe: s2c_pipe,
            rx: tokio::sync::Mutex::new(c2s_rx),
            impair: Mutex::new(DirImpairment {
                rng: FastRng::new(0xBEEF_5678_9ABC_DEF1),
                profile,
                in_bad_state: false,
                current_burst_len: 0,
                next_seq: 0,
            }),
            counters: s2c_cnt.clone(),
            _pump: s2c_pump,
        });

        (client, server, c2s_cnt, s2c_cnt)
    }

    fn set_profile(&self, profile: LinkProfile) {
        let mut imp = self.impair.lock().unwrap();
        imp.profile = profile;
        imp.in_bad_state = false;
        imp.current_burst_len = 0;
    }
}

impl Drop for ImpairedCarrier {
    fn drop(&mut self) {
        self._pump.abort();
    }
}

impl PacketCarrier for ImpairedCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let hdr = if is_ipv6 { 48 } else { 28 };
        link_mtu.saturating_sub(hdr).max(128)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn send_inner<'a>(&'a self, _dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        let pkt = packet.to_vec();
        Box::pin(async move {
            let now = Instant::now();
            // 10B unified header: Byte 0 bits 3..1 = pkt_type (0 = Short, 1..4 = Handshake/Control)
            let is_long = pkt.first().is_some_and(|b| ((b >> 1) & 0x07) != 0);
            let mut delay;
            let seq;
            {
                let mut imp = self.impair.lock().unwrap();
                delay = imp.profile.one_way_delay;
                seq = imp.next_seq;
                imp.next_seq += 1;

                if !is_long {
                    self.counters.sent.fetch_add(1, Ordering::Relaxed);

                    // Gilbert-Elliott 2-state Markov chain
                    if imp.profile.ge_p > 0.0 {
                        if imp.in_bad_state {
                            if imp.rng.next_f64() < imp.profile.ge_r {
                                imp.in_bad_state = false;
                                imp.current_burst_len = 0;
                            }
                        } else if imp.rng.next_f64() < imp.profile.ge_p {
                            imp.in_bad_state = true;
                            imp.current_burst_len = 0;
                            self.counters.burst_events.fetch_add(1, Ordering::Relaxed);
                        }

                        if imp.in_bad_state {
                            imp.current_burst_len += 1;
                            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                            self.counters.burst_dropped.fetch_add(1, Ordering::Relaxed);
                            return Ok(());
                        }
                    }

                    // Independent random loss
                    if imp.profile.random_loss > 0.0 && imp.rng.next_f64() < imp.profile.random_loss {
                        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }

                    // Random wireless/Wi-Fi jitter
                    if imp.profile.jitter_max > Duration::ZERO {
                        let lo = imp.profile.jitter_min.as_secs_f64();
                        let hi = imp.profile.jitter_max.as_secs_f64().max(lo);
                        let j = lo + imp.rng.next_f64() * (hi - lo);
                        delay += Duration::from_secs_f64(j);
                    }

                    // Reordering via extra delay
                    if imp.profile.reorder_prob > 0.0 && imp.rng.next_f64() < imp.profile.reorder_prob
                    {
                        let jitter_frac = 0.5 + imp.rng.next_f64(); // 0.5x .. 1.5x
                        let extra = Duration::from_secs_f64(
                            imp.profile.reorder_extra_delay.as_secs_f64() * jitter_frac,
                        );
                        delay += extra;
                        self.counters.reordered.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            self.pipe.push(ScheduledPkt {
                deliver_at: now + delay,
                seq,
                data: pkt,
                src: self.local_addr,
            });
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (pkt, src) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "sim closed"))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }
}

// ---------------------------------------------------------------------------
// 3. E2E Link Scenarios 1, 2, 3
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LinkBenchResult {
    label: String,
    total_bytes: usize,
    elapsed: Duration,
    throughput_mbps: f64,
    stream_latencies_ms: Vec<f64>,
    cli_packets_sent: u64,
    cli_fec_redundancy_bps: u16,
    cli_d_avg_us: u32,
    cli_d_p95_us: u32,
    srv_fec_recovered: u64,
    cli_retransmissions: u64,
    mode: AdtpMode,
    dial: i8,
    fec_allocated: bool,
    final_cc: Option<CcAlgo>,
    realized_loss_pct: f64,
    realized_avg_burst: f64,
}

#[allow(clippy::too_many_arguments)]
async fn run_link_scenario(
    label: &str,
    profile: LinkProfile,
    mode: AdtpMode,
    dial: i8,
    fec_policy: FecPolicy,
    fec_codec: FecCodec,
    cc_algo: CcAlgo,
    brutal_mbps: u64,
    num_streams: usize,
    bytes_per_stream: usize,
) -> Result<LinkBenchResult> {
    let client_addr: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let (cli_carrier, srv_carrier, c2s_cnt, _s2c_cnt) =
        ImpairedCarrier::pair(client_addr, server_addr, profile);

    let brutal_bps = brutal_mbps * 125_000; // Mbps -> B/s (decimal)

    let mut srv_cfg = ServerConfig {
        listen_addr: server_addr,
        psks: vec![BENCH_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode,
        dial,
        ..Default::default()
    };
    if mode == AdtpMode::Fec {
        srv_cfg.fec.policy = fec_policy;
        srv_cfg.fec.codec = fec_codec;
    } else {
        srv_cfg.congestion.algo = cc_algo;
        srv_cfg.congestion.up_bps = brutal_bps;
        srv_cfg.congestion.down_bps = brutal_bps;
    }

    let mut cli_cfg = ClientConfig {
        server_addr,
        psk: Some(BENCH_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode,
        dial,
        handshake_timeout_ms: 10_000,
        ..Default::default()
    };
    if mode == AdtpMode::Fec {
        cli_cfg.fec.policy = fec_policy;
        cli_cfg.fec.codec = fec_codec;
    } else {
        cli_cfg.congestion.algo = cc_algo;
        cli_cfg.congestion.up_bps = brutal_bps;
        cli_cfg.congestion.down_bps = brutal_bps;
    }

    let listener = AdtpListener::with_carrier(srv_cfg, srv_carrier)?;

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept conn");
        let mut handles = Vec::with_capacity(num_streams);
        for _ in 0..num_streams {
            let mut s = conn.accept_stream().await.expect("accept stream");
            handles.push(tokio::spawn(async move {
                let mut total = 0usize;
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    let n = s.read(&mut buf).await.expect("srv read");
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                s.write_all(&(total as u64).to_le_bytes())
                    .await
                    .expect("srv write ack");
                s.shutdown().await.expect("srv shutdown");
                total
            }));
        }
        for h in handles {
            let got = h.await.unwrap();
            assert_eq!(got, bytes_per_stream, "server byte count mismatch");
        }
        let _ = done_rx.await;
        conn.stats()
    });

    let pool = AdtpClientPool::with_carrier(cli_cfg, cli_carrier)?;
    let conn = pool.connect().await?;

    let payload = Arc::new(vec![0xA5u8; bytes_per_stream]);
    let t_start = Instant::now();
    let mut cli_handles = Vec::with_capacity(num_streams);
    for _ in 0..num_streams {
        let mut s = conn.open_stream().await?;
        let data = payload.clone();
        cli_handles.push(tokio::spawn(async move {
            let st = Instant::now();
            s.write_all(&data).await.expect("cli write");
            s.shutdown().await.expect("cli shutdown");
            let mut ack = [0u8; 8];
            s.read_exact(&mut ack).await.expect("cli read ack");
            assert_eq!(u64::from_le_bytes(ack) as usize, data.len());
            st.elapsed().as_secs_f64() * 1000.0
        }));
    }

    let mut stream_latencies_ms = Vec::with_capacity(num_streams);
    for h in cli_handles {
        let ms = tokio::time::timeout(Duration::from_secs(90), h)
            .await
            .map_err(|_| anyhow::anyhow!("scenario '{label}' timed out"))??;
        stream_latencies_ms.push(ms);
    }
    let elapsed = t_start.elapsed();
    let _ = done_tx.send(());

    let srv_stats = tokio::time::timeout(Duration::from_secs(10), srv_task).await??;
    let cli_stats = conn.stats();
    conn.close(0, "bench done");

    let total_bytes = num_streams * bytes_per_stream;
    let throughput_mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);

    let sent = c2s_cnt.sent.load(Ordering::Relaxed);
    let dropped = c2s_cnt.dropped.load(Ordering::Relaxed);
    let burst_events = c2s_cnt.burst_events.load(Ordering::Relaxed);
    let burst_dropped = c2s_cnt.burst_dropped.load(Ordering::Relaxed);
    let realized_loss_pct = if sent > 0 {
        (dropped as f64 / sent as f64) * 100.0
    } else {
        0.0
    };
    let realized_avg_burst = if burst_events > 0 {
        burst_dropped as f64 / burst_events as f64
    } else {
        0.0
    };

    Ok(LinkBenchResult {
        label: label.to_string(),
        total_bytes,
        elapsed,
        throughput_mbps,
        stream_latencies_ms,
        cli_packets_sent: cli_stats.packets_sent,
        cli_fec_redundancy_bps: cli_stats.fec_redundancy_bps,
        cli_d_avg_us: cli_stats.d_avg_us,
        cli_d_p95_us: cli_stats.d_p95_us,
        srv_fec_recovered: srv_stats.fec_recovered,
        cli_retransmissions: cli_stats.retransmissions,
        mode: cli_stats.mode,
        dial: cli_stats.dial,
        fec_allocated: cli_stats.fec_allocated,
        final_cc: cli_stats.cc_algo,
        realized_loss_pct,
        realized_avg_burst,
    })
}

fn print_result(r: &LinkBenchResult) {
    println!(
        "  [{:<26}] {:7.2} Mbps | {:7.1} ms | d_avg={:5.1}ms d_p95={:5.1}ms | pkts={:<5} red={:4.1}% | fec_rec={:<4} retx={:<4} | mode={:?}(dial={:+},cc={:?}) | ch_loss={:.2}%",
        r.label,
        r.throughput_mbps,
        r.elapsed.as_secs_f64() * 1000.0,
        f64::from(r.cli_d_avg_us) / 1000.0,
        f64::from(r.cli_d_p95_us) / 1000.0,
        r.cli_packets_sent,
        f64::from(r.cli_fec_redundancy_bps) / 100.0,
        r.srv_fec_recovered,
        r.cli_retransmissions,
        r.mode,
        r.dial,
        r.final_cc,
        r.realized_loss_pct,
    );
    if r.stream_latencies_ms.len() > 1 {
        let lats: Vec<String> = r
            .stream_latencies_ms
            .iter()
            .enumerate()
            .map(|(i, ms)| format!("S{i}={ms:.1}ms"))
            .collect();
        println!(
            "      per-stream: [{}] | avg_burst={:.2} pkts | bytes={} | fec_alloc={}",
            lats.join(", "),
            r.realized_avg_burst,
            r.total_bytes,
            r.fec_allocated
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Scenario 4: Real calibox-core VLESS-over-ADTP & SS2022-over-ADTP Loopback
// ---------------------------------------------------------------------------

struct DirectLoopback;

#[async_trait]
impl Handler for DirectLoopback {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr: SocketAddr = format!("{}:{}", flow.host, flow.port).parse()?;
        let sock = TcpStream::connect(addr).await?;
        let _ = sock.set_nodelay(true);
        Ok(Box::new(sock))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        Ok(None)
    }
}

async fn spawn_tcp_sink_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => total += n as u64,
                        Err(_) => return,
                    }
                }
                let _ = sock.write_all(&total.to_le_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok((addr, handle))
}

async fn bench_vless_over_adtp(sink_addr: SocketAddr, total_bytes: usize) -> Result<(f64, Duration)> {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let psk_hex = "42".repeat(32);

    let inbound: VlessInbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk_hex],
                "allow-zero-rtt": true
            }
        }
    }))?;
    let server = VlessServer::new_with_perf(inbound, Some(AdtpPerf::default()))?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let listen_addr = bound.local_addr()?;
    let serve_task = tokio::spawn(async move {
        let _ = server
            .serve(bound, "vless-adtp-bench".into(), Arc::new(DirectLoopback))
            .await;
    });

    let proxy: VlessProxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "uuid": uuid,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "enable-zero-rtt": true
            }
        }
    }))?;
    let outbound = VlessOutbound::new_with_perf(proxy, Some(AdtpPerf::default()))?;

    let mut stream = outbound
        .connect(Flow {
            user: Some(0),
            inbound: "bench".into(),
            host: sink_addr.ip().to_string(),
            port: sink_addr.port(),
            source: "127.0.0.1:30000".parse()?,
            ingress: Default::default(),
        })
        .await?;

    let chunk = vec![0x5Au8; 64 * 1024];
    let t0 = Instant::now();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        stream.write_all(&chunk[..n]).await?;
        remaining -= n;
    }
    stream.shutdown().await?;
    let mut ack = [0u8; 8];
    stream.read_exact(&mut ack).await?;
    let elapsed = t0.elapsed();
    assert_eq!(u64::from_le_bytes(ack) as usize, total_bytes);

    serve_task.abort();
    let mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);
    Ok((mbps, elapsed))
}

async fn bench_ss2022_over_adtp(sink_addr: SocketAddr, total_bytes: usize) -> Result<(f64, Duration)> {
    let ss_key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    let psk_hex = "77".repeat(32);

    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let listen_addr = sock.local_addr()?;
    drop(sock);

    let inbound: SsInbound = serde_json::from_value(serde_json::json!({
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk_hex],
                "allow-zero-rtt": true
            }
        }
    }))?;
    let serve_fut = ss_prepare_with_perf(
        listen_addr,
        "ss2022-adtp-bench".into(),
        "ss2022",
        inbound,
        Arc::new(DirectLoopback),
        Some(AdtpPerf::default()),
    )
    .await?;
    let serve_task = tokio::spawn(async move {
        let _ = serve_fut.await;
    });

    let proxy: SsProxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": listen_addr.port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": ss_key,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "enable-zero-rtt": true
            }
        }
    }))?;
    let outbound = ss_outbound_with_perf("ss2022", proxy, None, None, Some(AdtpPerf::default()))?;

    let mut stream = outbound
        .connect(Flow {
            user: Some(0),
            inbound: "bench".into(),
            host: sink_addr.ip().to_string(),
            port: sink_addr.port(),
            source: "127.0.0.1:30001".parse()?,
            ingress: Default::default(),
        })
        .await?;

    let chunk = vec![0x3Cu8; 64 * 1024];
    let t0 = Instant::now();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        stream.write_all(&chunk[..n]).await?;
        remaining -= n;
    }
    stream.shutdown().await?;
    let mut ack = [0u8; 8];
    stream.read_exact(&mut ack).await?;
    let elapsed = t0.elapsed();
    assert_eq!(u64::from_le_bytes(ack) as usize, total_bytes);

    serve_task.abort();
    let mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);
    Ok((mbps, elapsed))
}

// ---------------------------------------------------------------------------
// 5. Scenario 7: Dynamic Link Transition (0% -> 8% GE Burst -> 0% Recovery)
// ---------------------------------------------------------------------------

async fn run_dynamic_transition_scenario(dial: i8) -> Result<()> {
    let client_addr: SocketAddr = "127.0.0.1:42011".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:42012".parse().unwrap();

    let clean_profile = LinkProfile {
        one_way_delay: Duration::from_millis(20), // 40ms RTT
        ..Default::default()
    };
    let burst_profile = LinkProfile {
        one_way_delay: Duration::from_millis(20),
        ge_p: (0.08 / 0.92) * (1.0 / 3.0),
        ge_r: 1.0 / 3.0,
        ..Default::default()
    };

    let (cli_carrier, srv_carrier, _c2s_cnt, _s2c_cnt) =
        ImpairedCarrier::pair(client_addr, server_addr, clean_profile);

    let srv_cfg = ServerConfig {
        listen_addr: server_addr,
        psks: vec![BENCH_PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        dial,
        ..Default::default()
    };
    let cli_cfg = ClientConfig {
        server_addr,
        psk: Some(BENCH_PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        mode: AdtpMode::Fec,
        dial,
        handshake_timeout_ms: 10_000,
        ..Default::default()
    };

    let listener = AdtpListener::with_carrier(srv_cfg, srv_carrier.clone())?;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept conn");
        let mut s = conn.accept_stream().await.expect("accept stream");
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = s.read(&mut buf).await.expect("srv read");
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        let _ = s.write_all(&total.to_le_bytes()).await;
        let _ = s.shutdown().await;
        let _ = done_rx.await;
        conn.stats()
    });

    let pool = AdtpClientPool::with_carrier(cli_cfg, cli_carrier.clone())?;
    let conn = pool.connect().await?;
    let mut stream = conn.open_stream().await?;

    let chunk = vec![0x7Au8; 64 * 1024];
    let mut total_sent = 0usize;

    // Phase 1: Clean 0% loss (~450ms)
    let p1_start = Instant::now();
    let mut p1_red_sum = 0.0f64;
    let mut p1_samples = 0u32;
    while p1_start.elapsed() < Duration::from_millis(450) {
        stream.write_all(&chunk).await?;
        total_sent += chunk.len();
        tokio::time::sleep(Duration::from_millis(25)).await;
        p1_red_sum += f64::from(conn.stats().fec_redundancy_bps) / 100.0;
        p1_samples += 1;
    }
    let p1_avg_red = p1_red_sum / f64::from(p1_samples.max(1));

    // Phase 2: Sudden 8% GE Burst (~900ms)
    cli_carrier.set_profile(burst_profile);
    srv_carrier.set_profile(burst_profile);
    let p2_start = Instant::now();
    let mut ramp_ms: Option<f64> = None;
    let mut p2_peak_red = 0.0f64;
    while p2_start.elapsed() < Duration::from_millis(900) {
        stream.write_all(&chunk).await?;
        total_sent += chunk.len();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let red = f64::from(conn.stats().fec_redundancy_bps) / 100.0;
        if ramp_ms.is_none() && red >= 10.0 {
            ramp_ms = Some(p2_start.elapsed().as_secs_f64() * 1000.0);
        }
        p2_peak_red = p2_peak_red.max(red);
    }

    // Phase 3: Recover to 0% Clean (~1200ms)
    cli_carrier.set_profile(clean_profile);
    srv_carrier.set_profile(clean_profile);
    let p3_start = Instant::now();
    let mut fall_ms: Option<f64> = None;
    while p3_start.elapsed() < Duration::from_millis(1200) {
        stream.write_all(&chunk).await?;
        total_sent += chunk.len();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let red = f64::from(conn.stats().fec_redundancy_bps) / 100.0;
        if fall_ms.is_none() && red <= 0.1 {
            fall_ms = Some(p3_start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let p3_final_red = f64::from(conn.stats().fec_redundancy_bps) / 100.0;

    stream.shutdown().await?;
    let mut ack = [0u8; 8];
    stream.read_exact(&mut ack).await?;
    assert_eq!(u64::from_le_bytes(ack) as usize, total_sent);

    let _ = done_tx.send(());
    let srv_stats = tokio::time::timeout(Duration::from_secs(10), srv_task).await??;
    let cli_stats = conn.stats();
    conn.close(0, "s7 done");

    println!(
        "  [S7 fec(dial={:+4})] P1(0%) avg_red={:.2}% | P2(8% GE) ramp>=10% in {:.0}ms (~{:.1} RTT), peak_red={:.1}% | P3(0%) fall=0% in {:.0}ms, final_red={:.2}% | fec_rec={} retx={}",
        dial,
        p1_avg_red,
        ramp_ms.unwrap_or(-1.0),
        ramp_ms.unwrap_or(-40.0) / 40.0,
        p2_peak_red,
        fall_ms.unwrap_or(-1.0),
        p3_final_red,
        srv_stats.fec_recovered,
        cli_stats.retransmissions,
    );
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    println!("==============================================================================");
    println!("  calibox-adtp 7-Scenario Real-World Benchmark Suite");
    println!("==============================================================================\n");

    // 1. GF(2^8) Micro-benchmark
    run_gf256_microbench();

    // 2. Scenario 1: Clean Leased Line (0% loss, 40ms RTT, 4 MiB & 16 MiB)
    println!("=== Scenario 1: Clean Leased Line (0% loss, 40ms RTT, 4 MiB & 16 MiB) ===");
    let clean_profile = LinkProfile {
        one_way_delay: Duration::from_millis(20),
        ..Default::default()
    };
    for (bytes, tag) in [(4 * 1024 * 1024, "4 MiB"), (16 * 1024 * 1024, "16 MiB")] {
        for (suffix, mode, dial, cc) in [
            ("retx(bbr3)", AdtpMode::Retransmit, 0, CcAlgo::Bbr3),
            ("fec(dial=-100)", AdtpMode::Fec, -100, CcAlgo::Bbr3),
            ("fec(dial=0)", AdtpMode::Fec, 0, CcAlgo::Bbr3),
            ("fec(dial=+100)", AdtpMode::Fec, 100, CcAlgo::Bbr3),
        ] {
            let label = format!("{tag} {suffix}");
            let r = run_link_scenario(
                &label,
                clean_profile,
                mode,
                dial,
                FecPolicy::Auto,
                FecCodec::RlcGf256,
                cc,
                50,
                1,
                bytes,
            )
            .await?;
            print_result(&r);
        }
    }
    println!();

    // 3. Scenario 2: Moderate Loss + Reordering (3% random loss + 5% reorder, 80ms RTT, 2 MiB)
    println!("=== Scenario 2: Random Loss + Reorder (3% loss, 5% reorder, 80ms RTT, 2 MiB) ===");
    let mod_profile = LinkProfile {
        one_way_delay: Duration::from_millis(40),
        random_loss: 0.03,
        reorder_prob: 0.05,
        reorder_extra_delay: Duration::from_millis(6),
        ..Default::default()
    };
    for (label, mode, dial, cc) in [
        ("retx(bbr3)", AdtpMode::Retransmit, 0, CcAlgo::Bbr3),
        ("retx(copa)", AdtpMode::Retransmit, 0, CcAlgo::Copa),
        ("fec(dial=0)", AdtpMode::Fec, 0, CcAlgo::Bbr3),
        ("fec(dial=+100)", AdtpMode::Fec, 100, CcAlgo::Bbr3),
    ] {
        let r = run_link_scenario(
            label,
            mod_profile,
            mode,
            dial,
            FecPolicy::Auto,
            FecCodec::RlcGf256,
            cc,
            50,
            1,
            2 * 1024 * 1024,
        )
        .await?;
        print_result(&r);
    }
    println!();

    // 4. Scenario 3: Cross-Border Evening Peak Burst Loss (GE 8% loss, L_b~3.5, 100ms RTT, 4 streams x 256 KiB)
    println!("=== Scenario 3: Evening Peak Burst Loss (GE 8% loss, L_b~3.5, 100ms RTT, 4x256 KiB) ===");
    let burst_profile = LinkProfile {
        one_way_delay: Duration::from_millis(50),
        ge_p: (0.08 / 0.92) * (1.0 / 3.5),
        ge_r: 1.0 / 3.5,
        ..Default::default()
    };
    for (label, mode, dial, cc) in [
        ("retx(bbr3, 4-stream)", AdtpMode::Retransmit, 0, CcAlgo::Bbr3),
        ("fec(dial=0, 4-stream)", AdtpMode::Fec, 0, CcAlgo::Bbr3),
        ("fec(dial=-100, 4-stream)", AdtpMode::Fec, -100, CcAlgo::Bbr3),
    ] {
        let r = run_link_scenario(
            label,
            burst_profile,
            mode,
            dial,
            FecPolicy::Auto,
            FecCodec::RlcGf256,
            cc,
            50,
            4,
            256 * 1024,
        )
        .await?;
        print_result(&r);
    }
    println!();

    // 5. Scenario 4: Real calibox-core VLESS-over-ADTP & SS2022-over-ADTP Loopback (32 MiB)
    const PROXY_BYTES: usize = 32 * 1024 * 1024;
    println!(
        "=== Scenario 4: Real Proxy Loopback Throughput ({} MiB, default fec mode) ===",
        PROXY_BYTES / (1024 * 1024)
    );
    let (sink_addr, sink_task) = spawn_tcp_sink_server().await?;

    let (vless_mbps, vless_dur) = bench_vless_over_adtp(sink_addr, PROXY_BYTES).await?;
    println!(
        "  [VLESS-over-ADTP ] {:8.2} Mbps | {:7.1} ms",
        vless_mbps,
        vless_dur.as_secs_f64() * 1000.0
    );

    let (ss_mbps, ss_dur) = bench_ss2022_over_adtp(sink_addr, PROXY_BYTES).await?;
    println!(
        "  [SS2022-over-ADTP] {:8.2} Mbps | {:7.1} ms",
        ss_mbps,
        ss_dur.as_secs_f64() * 1000.0
    );

    sink_task.abort();
    println!();

    // 6. Scenario 5: Severe Weak-Network Burst (120ms RTT, 15% GE burst, L_b~4.0, 1 MiB)
    println!("=== Scenario 5: Severe Weak-Net Burst (15% GE loss, L_b~4.0, 120ms RTT, 1 MiB) ===");
    let severe_profile = LinkProfile {
        one_way_delay: Duration::from_millis(60),
        ge_p: (0.15 / 0.85) * (1.0 / 4.0),
        ge_r: 1.0 / 4.0,
        ..Default::default()
    };
    for (label, mode, dial, cc) in [
        ("retx(bbr3)", AdtpMode::Retransmit, 0, CcAlgo::Bbr3),
        ("fec(dial=0)", AdtpMode::Fec, 0, CcAlgo::Bbr3),
        ("fec(dial=-100)", AdtpMode::Fec, -100, CcAlgo::Bbr3),
    ] {
        let r = run_link_scenario(
            label,
            severe_profile,
            mode,
            dial,
            FecPolicy::Auto,
            FecCodec::RlcGf256,
            cc,
            50,
            1,
            1024 * 1024,
        )
        .await?;
        print_result(&r);
    }
    println!();

    // 7. Scenario 6: Wireless / Wi-Fi High Jitter + Low Loss (40ms + 15-25ms RTT jitter, 0.5% loss, 2 MiB)
    println!("=== Scenario 6: Wi-Fi High Jitter + Low Loss (40ms + 15-25ms jitter, 0.5% loss, 2 MiB) ===");
    let wifi_profile = LinkProfile {
        one_way_delay: Duration::from_millis(20),
        // 7.5-12.5ms one-way jitter each direction => ~15-25ms RTT jitter
        jitter_min: Duration::from_micros(7_500),
        jitter_max: Duration::from_micros(12_500),
        random_loss: 0.005,
        ..Default::default()
    };
    for (label, mode, dial, cc) in [
        ("retx(bbr3)", AdtpMode::Retransmit, 0, CcAlgo::Bbr3),
        ("fec(dial=0)", AdtpMode::Fec, 0, CcAlgo::Bbr3),
        ("fec(dial=+100)", AdtpMode::Fec, 100, CcAlgo::Bbr3),
    ] {
        let r = run_link_scenario(
            label,
            wifi_profile,
            mode,
            dial,
            FecPolicy::Auto,
            FecCodec::RlcGf256,
            cc,
            50,
            1,
            2 * 1024 * 1024,
        )
        .await?;
        print_result(&r);
    }
    println!();

    // 8. Scenario 7: Dynamic Link Transition (0% -> 8% GE Burst -> 0% Recovery)
    println!("=== Scenario 7: Dynamic Link Transition (0% -> 8% GE Burst -> 0% Recovery, 40ms RTT) ===");
    run_dynamic_transition_scenario(-100).await?;
    run_dynamic_transition_scenario(0).await?;

    Ok(())
}
