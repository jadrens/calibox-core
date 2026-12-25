//! `adtp_lab` — deterministic evaluation harness for ADTP.
//!
//! Runs the REAL protocol stack (handshake, mux, ARQ, FEC, optimizer, congestion control) over an
//! in-memory impaired link, on a paused tokio clock (virtual time). Every source of randomness in
//! the link model is seeded, the runtime is single-threaded, and CPU time never leaks into the
//! protocol's notion of time, so a given (scenario, variant, seed) triple yields the same numbers
//! on every run and every machine.
//!
//! Usage:
//!   cargo run --release -p calibox-adtp --example adtp_lab -- [--variant default] [--seeds 5]
//!       [--scenario <substring>] [--json out.json] [--list]
//!   With `--multipath`, sockets with a route each: see `adtp_lab/multipath.rs`.
//!
//! Metrics (per scenario, averaged over seeds):
//!   goodput    useful application bytes / (last delivery - first send), dominant workload
//!   p50/p99/p999  per-message delivery delay (send call -> fully readable at the receiver)
//!   overhead   wire bytes sent by the data sender / useful application bytes
//!   stall      longest gap between two consecutive deliveries
//!   recovery   time from the end of an outage until delivery resumes (bulk) or the delay of new
//!              messages is back to normal (interactive)
//!   bound      fluid erasure-channel upper bound on goodput and lower bound on overhead/delay

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::{
    AdtpClientPool, AdtpListener, AdtpMode, AdtpStream, CarrierKind, CcAlgo, CipherSuite,
    ClientConfig, FecPolicy, ServerConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

#[path = "adtp_lab/multipath.rs"]
mod multipath;

const PSK: [u8; 32] = [0x42; 32];
const MSG_HDR: usize = 12;

// ------------------------------------------------------------------------------------------
// Deterministic RNG (SplitMix64)
// ------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

// ------------------------------------------------------------------------------------------
// Link model
// ------------------------------------------------------------------------------------------

/// One direction of the link during one phase.
#[derive(Clone, Copy, Debug)]
struct Link {
    /// Bottleneck rate in bits/s.
    rate_bps: f64,
    /// Drop-tail queue size, in milliseconds of drain time at `rate_bps`.
    queue_ms: f64,
    /// One-way propagation delay in ms.
    delay_ms: f64,
    /// Order-preserving uniform jitter in `[0, jitter_ms]`.
    jitter_ms: f64,
    /// Independent (Bernoulli) loss probability.
    loss: f64,
    /// Gilbert-Elliott P(Good -> Bad) and P(Bad -> Good); every packet in Bad is lost.
    ge_p: f64,
    ge_r: f64,
    /// Probability that a packet is held back by `reorder_ms` (overtaken by later packets).
    reorder: f64,
    reorder_ms: f64,
    /// Non-order-preserving clustered jitter: with probability `burst_jitter_prob`, add
    /// `U[0, burst_jitter_ms]` without clamping to `last_deliver` (naturally reorders).
    burst_jitter_prob: f64,
    burst_jitter_ms: f64,
    /// Token-bucket policer burst size in bytes (`0.0` = disabled). Excess packets drop immediately.
    policer_burst_bytes: f64,
    /// When `true`, long handshake packets experience stochastic wire loss too.
    lossy_handshake: bool,
    /// Total blackout.
    outage: bool,
}

impl Link {
    const fn new(rate_mbps: f64, delay_ms: f64) -> Self {
        Self {
            rate_bps: rate_mbps * 1e6,
            queue_ms: 100.0,
            delay_ms,
            jitter_ms: 0.0,
            loss: 0.0,
            ge_p: 0.0,
            ge_r: 0.0,
            reorder: 0.0,
            reorder_ms: 0.0,
            burst_jitter_prob: 0.0,
            burst_jitter_ms: 0.0,
            policer_burst_bytes: 0.0,
            lossy_handshake: false,
            outage: false,
        }
    }
    const fn loss(mut self, p: f64) -> Self {
        self.loss = p;
        self
    }
    const fn ge(mut self, p: f64, r: f64) -> Self {
        self.ge_p = p;
        self.ge_r = r;
        self
    }
    const fn jitter(mut self, ms: f64) -> Self {
        self.jitter_ms = ms;
        self
    }
    const fn reorder(mut self, prob: f64, ms: f64) -> Self {
        self.reorder = prob;
        self.reorder_ms = ms;
        self
    }
    const fn burst_jitter(mut self, prob: f64, ms: f64) -> Self {
        self.burst_jitter_prob = prob;
        self.burst_jitter_ms = ms;
        self
    }
    const fn policer(mut self, burst_bytes: f64) -> Self {
        self.policer_burst_bytes = burst_bytes;
        self
    }
    const fn lossy_hs(mut self) -> Self {
        self.lossy_handshake = true;
        self
    }
    const fn queue(mut self, ms: f64) -> Self {
        self.queue_ms = ms;
        self
    }
    const fn down(mut self) -> Self {
        self.outage = true;
        self
    }
    /// Stationary packet-loss probability of this phase.
    fn loss_stationary(&self) -> f64 {
        if self.outage {
            return 1.0;
        }
        let pi_bad = if self.ge_p > 0.0 {
            self.ge_p / (self.ge_p + self.ge_r)
        } else {
            0.0
        };
        1.0 - (1.0 - self.loss) * (1.0 - pi_bad)
    }
}

/// Piecewise-constant link schedule: `(start_s, link)` sorted by start time.
type Schedule = Vec<(f64, Link)>;

fn phase_at(s: &Schedule, t: f64) -> &Link {
    let mut cur = &s[0].1;
    for (start, l) in s {
        if *start <= t {
            cur = l;
        }
    }
    cur
}

#[derive(PartialEq, Eq)]
struct Scheduled {
    at: Instant,
    seq: u64,
    data: Vec<u8>,
    src: SocketAddr,
}
impl Ord for Scheduled {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.at.cmp(&o.at).then(self.seq.cmp(&o.seq))
    }
}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

struct Pipe {
    heap: Mutex<BinaryHeap<Reverse<Scheduled>>>,
    notify: Notify,
}

impl Pipe {
    fn spawn(tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>) -> Arc<Self> {
        let pipe = Arc::new(Self {
            heap: Mutex::new(BinaryHeap::new()),
            notify: Notify::new(),
        });
        let p = pipe.clone();
        tokio::spawn(async move {
            loop {
                let next = {
                    let mut h = p.heap.lock().unwrap();
                    let now = Instant::now();
                    while h.peek().is_some_and(|Reverse(t)| t.at <= now) {
                        let Reverse(pkt) = h.pop().unwrap();
                        if tx.send((pkt.data, pkt.src)).is_err() {
                            return;
                        }
                    }
                    h.peek().map(|Reverse(t)| t.at)
                };
                match next {
                    Some(at) => {
                        tokio::select! {
                            _ = tokio::time::sleep_until(at) => {}
                            _ = p.notify.notified() => {}
                        }
                    }
                    None => p.notify.notified().await,
                }
            }
        });
        pipe
    }
}

#[derive(Default)]
struct Counters {
    wire_pkts: AtomicU64,
    wire_bytes: AtomicU64,
    lost: AtomicU64,
    queue_drops: AtomicU64,
}

struct SharedQueue {
    busy_until: Instant,
    tokens: f64,
    last_token_at: Instant,
    tokens_init: bool,
    bg_drops: u64,
}

impl SharedQueue {
    fn new(epoch: Instant) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            busy_until: epoch,
            tokens: 0.0,
            last_token_at: epoch,
            tokens_init: false,
            bg_drops: 0,
        }))
    }
}

type SharedQ = Arc<Mutex<SharedQueue>>;

struct DirState {
    rng: Rng,
    bad: bool,
    last_deliver: Instant,
    seq: u64,
}

struct LabCarrier {
    local: SocketAddr,
    epoch: Instant,
    sched: Schedule,
    pipe: Arc<Pipe>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    st: Mutex<DirState>,
    q: SharedQ,
    cnt: Arc<Counters>,
}

impl LabCarrier {
    /// Returns `(client, server, uplink counters, downlink counters)`.
    #[allow(clippy::too_many_arguments)]
    fn pair(
        ca: SocketAddr,
        sa: SocketAddr,
        up: Schedule,
        down: Schedule,
        seed: u64,
        epoch: Instant,
        up_q: SharedQ,
        down_q: SharedQ,
    ) -> (Arc<Self>, Arc<Self>, Arc<Counters>, Arc<Counters>) {
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let mk = |local, sched, tx, rx, seed: u64, q: SharedQ| {
            let cnt = Arc::new(Counters::default());
            let c = Arc::new(Self {
                local,
                epoch,
                sched,
                pipe: Pipe::spawn(tx),
                rx: tokio::sync::Mutex::new(rx),
                st: Mutex::new(DirState {
                    rng: Rng::new(seed),
                    bad: false,
                    last_deliver: epoch,
                    seq: 0,
                }),
                q,
                cnt: cnt.clone(),
            });
            (c, cnt)
        };
        let (c, up_cnt) = mk(
            ca,
            up,
            c2s_tx,
            s2c_rx,
            seed.wrapping_mul(0x1000_0001).wrapping_add(1),
            up_q,
        );
        let (s, down_cnt) = mk(
            sa,
            down,
            s2c_tx,
            c2s_rx,
            seed.wrapping_mul(0x1000_0001).wrapping_add(2),
            down_q,
        );
        (c, s, up_cnt, down_cnt)
    }
}

impl PacketCarrier for LabCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        link_mtu
            .saturating_sub(if is_ipv6 { 48 } else { 28 })
            .max(128)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn send_inner<'a>(&'a self, _dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        let now = Instant::now();
        let t = now.duration_since(self.epoch).as_secs_f64();
        let l = *phase_at(&self.sched, t);
        // Handshake packets are exempt from stochastic loss (not from outages or the queue) so
        // that every seed measures the data path rather than handshake-retry luck.
        let is_long = packet.first().is_some_and(|b| ((b >> 1) & 0x07) != 0);
        let len = packet.len();
        self.cnt.wire_pkts.fetch_add(1, Ordering::Relaxed);
        self.cnt.wire_bytes.fetch_add(len as u64, Ordering::Relaxed);
        let mut st = self.st.lock().unwrap();
        let seq = st.seq;
        st.seq += 1;
        if l.outage {
            self.cnt.lost.fetch_add(1, Ordering::Relaxed);
            return Box::pin(async { Ok(()) });
        }
        // Bottleneck: optional token-bucket policer + FIFO drop-tail queue drained at `rate_bps`.
        let byte_rate = l.rate_bps / 8.0;
        let mut q = self.q.lock().unwrap();
        if l.policer_burst_bytes > 0.0 {
            if !q.tokens_init {
                q.tokens = l.policer_burst_bytes;
                q.last_token_at = now;
                q.tokens_init = true;
            } else {
                let dt = now.saturating_duration_since(q.last_token_at).as_secs_f64();
                q.tokens = (q.tokens + dt * byte_rate).min(l.policer_burst_bytes);
                q.last_token_at = now;
            }
            if q.tokens < len as f64 {
                drop(q);
                self.cnt.queue_drops.fetch_add(1, Ordering::Relaxed);
                return Box::pin(async { Ok(()) });
            }
            q.tokens -= len as f64;
        }
        let backlog_s = q.busy_until.saturating_duration_since(now).as_secs_f64();
        if backlog_s * 1e3 > l.queue_ms {
            drop(q);
            self.cnt.queue_drops.fetch_add(1, Ordering::Relaxed);
            return Box::pin(async { Ok(()) });
        }
        let depart = now.max(q.busy_until) + Duration::from_secs_f64(len as f64 / byte_rate);
        q.busy_until = depart;
        drop(q);
        // Wire loss happens after the bottleneck (a lost packet still consumed link time).
        let apply_loss = !is_long || l.lossy_handshake;
        if apply_loss {
            let mut lost = false;
            if l.ge_p > 0.0 {
                let u = st.rng.next_f64();
                if st.bad {
                    if u < l.ge_r {
                        st.bad = false;
                    }
                } else if u < l.ge_p {
                    st.bad = true;
                }
                lost |= st.bad;
            } else {
                st.bad = false;
            }
            if l.loss > 0.0 && st.rng.next_f64() < l.loss {
                lost = true;
            }
            if lost {
                self.cnt.lost.fetch_add(1, Ordering::Relaxed);
                return Box::pin(async { Ok(()) });
            }
        }
        let mut at = depart + Duration::from_secs_f64(l.delay_ms / 1e3);
        if l.jitter_ms > 0.0 {
            at += Duration::from_secs_f64(st.rng.next_f64() * l.jitter_ms / 1e3);
            at = at.max(st.last_deliver); // jitter alone never reorders
        }
        st.last_deliver = st.last_deliver.max(at);
        if !is_long && l.burst_jitter_prob > 0.0 && st.rng.next_f64() < l.burst_jitter_prob {
            // Non-order-preserving clustered jitter (naturally causes reordering).
            at += Duration::from_secs_f64(st.rng.next_f64() * l.burst_jitter_ms / 1e3);
        }
        if !is_long && l.reorder > 0.0 && st.rng.next_f64() < l.reorder {
            at += Duration::from_secs_f64(l.reorder_ms / 1e3);
        }
        drop(st);
        let notify = {
            let mut h = self.pipe.heap.lock().unwrap();
            let earlier = h.peek().is_none_or(|Reverse(top)| at < top.at);
            h.push(Reverse(Scheduled {
                at,
                seq,
                data: packet.to_vec(),
                src: self.local,
            }));
            earlier
        };
        if notify {
            self.pipe.notify.notify_one();
        }
        Box::pin(async { Ok(()) })
    }
    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (pkt, src) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "lab closed"))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }
}

// ------------------------------------------------------------------------------------------
// Workloads
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// One stream, `bytes` total, written back-to-back in `msg` byte messages.
    Bulk { bytes: usize, msg: usize },
    /// One stream, a `msg` byte message every `interval_ms` for `secs` seconds.
    Interactive {
        msg: usize,
        interval_ms: f64,
        secs: f64,
    },
    /// `count` streams with exponential inter-arrivals (mean `gap_ms`), one `bytes` message each.
    Flows {
        count: usize,
        bytes: usize,
        gap_ms: f64,
    },
}

#[derive(Clone, Copy, Debug)]
struct Workload {
    kind: Kind,
    /// `true`: server -> client (downlink); `false`: client -> server (uplink).
    down: bool,
}

impl Workload {
    fn total_bytes(&self) -> usize {
        match self.kind {
            Kind::Bulk { bytes, msg } => bytes / msg * msg,
            Kind::Interactive {
                msg,
                interval_ms,
                secs,
            } => (secs * 1e3 / interval_ms) as usize * msg,
            Kind::Flows { count, bytes, .. } => count * bytes,
        }
    }
}

/// Stream start times (s) of workload `i` for a given seed.
fn arrivals(w: &Workload, i: usize, seed: u64) -> Vec<f64> {
    match w.kind {
        Kind::Flows { count, gap_ms, .. } => {
            let mut rng = Rng::new(seed ^ 0xF10F_F10F ^ ((i as u64) << 32));
            let mut t = 0.0;
            (0..count)
                .map(|_| {
                    let at = t;
                    t += -gap_ms / 1e3 * (1.0 - rng.next_f64()).ln();
                    at
                })
                .collect()
        }
        _ => vec![0.0],
    }
}

/// (send time s, delivery time s, bytes)
type Samples = Arc<Mutex<Vec<(f64, f64, usize)>>>;

async fn send_msg(
    s: &mut AdtpStream,
    epoch: Instant,
    len: usize,
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    scratch.clear();
    scratch.resize(len.max(MSG_HDR), 0xA5);
    let n = scratch.len() as u32;
    scratch[..4].copy_from_slice(&n.to_le_bytes());
    let ts = Instant::now().duration_since(epoch).as_micros() as u64;
    scratch[4..12].copy_from_slice(&ts.to_le_bytes());
    s.write_all(scratch).await
}

async fn recv_all(mut s: AdtpStream, epoch: Instant, out: Samples) {
    let mut hdr = [0u8; MSG_HDR];
    let mut body = vec![0u8; 64 * 1024];
    loop {
        if s.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let len = u32::from_le_bytes(hdr[..4].try_into().unwrap()) as usize;
        let ts = u64::from_le_bytes(hdr[4..12].try_into().unwrap()) as f64 / 1e6;
        let mut left = len - MSG_HDR;
        while left > 0 {
            let n = left.min(body.len());
            if s.read_exact(&mut body[..n]).await.is_err() {
                return;
            }
            left -= n;
        }
        let now = Instant::now().duration_since(epoch).as_secs_f64();
        out.lock().unwrap().push((ts, now, len));
    }
}

async fn send_stream(mut s: AdtpStream, epoch: Instant, kind: Kind) {
    let mut scratch = Vec::new();
    match kind {
        Kind::Bulk { bytes, msg } => {
            for _ in 0..bytes / msg {
                if send_msg(&mut s, epoch, msg, &mut scratch).await.is_err() {
                    return;
                }
            }
        }
        Kind::Interactive {
            msg,
            interval_ms,
            secs,
        } => {
            let n = (secs * 1e3 / interval_ms) as usize;
            let start = Instant::now();
            for i in 0..n {
                tokio::time::sleep_until(
                    start + Duration::from_secs_f64(i as f64 * interval_ms / 1e3),
                )
                .await;
                if send_msg(&mut s, epoch, msg, &mut scratch).await.is_err() {
                    return;
                }
            }
        }
        Kind::Flows { bytes, .. } => {
            if send_msg(&mut s, epoch, bytes, &mut scratch).await.is_err() {
                return;
            }
        }
    }
    let _ = s.shutdown().await;
}

// ------------------------------------------------------------------------------------------
// Scenarios
// ------------------------------------------------------------------------------------------

struct Scenario {
    name: &'static str,
    group: &'static str,
    up: Schedule,
    down: Schedule,
    /// The first workload is the "primary" one whose delay percentiles are tabulated.
    workloads: Vec<Workload>,
    /// End of an outage (s): recovery time is measured from here.
    recover_from: Option<f64>,
    limit_s: f64,
    /// Number of concurrent ADTP connections sharing the bottleneck queue.
    conns: usize,
    /// Start offset between consecutive connections (s).
    stagger_s: f64,
    /// Unresponsive uplink CBR cross-traffic rate (Mbit/s, `0.0` = disabled).
    bg_up_mbps: f64,
}

const MB: usize = 1_000_000;

fn envf(k: &str, d: f64) -> f64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn bulk(bytes: usize) -> Workload {
    let bytes = (bytes as f64 * envf("ADTP_LAB_BULK_SCALE", 1.0)) as usize;
    Workload {
        kind: Kind::Bulk { bytes, msg: 1200 },
        down: false,
    }
}
fn bulk_down(bytes: usize) -> Workload {
    let bytes = (bytes as f64 * envf("ADTP_LAB_BULK_SCALE", 1.0)) as usize;
    Workload {
        kind: Kind::Bulk { bytes, msg: 1200 },
        down: true,
    }
}
fn interactive(secs: f64) -> Workload {
    Workload {
        kind: Kind::Interactive {
            msg: 200,
            interval_ms: 20.0,
            secs,
        },
        down: false,
    }
}
fn flows(count: usize, bytes: usize) -> Workload {
    Workload {
        kind: Kind::Flows {
            count,
            bytes,
            gap_ms: 100.0,
        },
        down: false,
    }
}

fn scenarios() -> Vec<Scenario> {
    let lim = 180.0 * envf("ADTP_LAB_BULK_SCALE", 1.0).max(1.0);
    let sym = |name, group, l: Link, w: Vec<Workload>| Scenario {
        name,
        group,
        up: vec![(0.0, l)],
        down: vec![(0.0, l)],
        workloads: w,
        recover_from: None,
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    };
    let base = Link::new(20.0, 20.0);
    let path = Link::new(100.0, 60.0).queue(120.0);
    let mut v = vec![
        // --- the paths of tools/adtp_pathbench: 100 Mbit/s, 120 ms; short runs show the startup ---
        sym(
            "path-loss0-start",
            "path-start",
            path,
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-loss5-start",
            "path-start",
            path.loss(0.05),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-loss10-start",
            "path-start",
            path.loss(0.10),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-loss20-start",
            "path-start",
            path.loss(0.20),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-loss30-start",
            "path-start",
            path.loss(0.30),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-burst5-start",
            "path-start",
            path.ge(0.05 / 0.95 / 5.0, 1.0 / 5.0),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-burst10-start",
            "path-start",
            path.ge(0.10 / 0.90 / 8.0, 1.0 / 8.0),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-shallow-start",
            "path-start",
            path.queue(15.0),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-policer-start",
            "path-start",
            path.queue(2.0).policer(75_000.0),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-jitter5-start",
            "path-start",
            path.loss(0.05).jitter(12.0),
            vec![bulk_down(10 * MB)],
        ),
        sym(
            "path-loss0-long",
            "path-long",
            path,
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-loss5-long",
            "path-long",
            path.loss(0.05),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-loss10-long",
            "path-long",
            path.loss(0.10),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-loss20-long",
            "path-long",
            path.loss(0.20),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-loss30-long",
            "path-long",
            path.loss(0.30),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-burst5-long",
            "path-long",
            path.ge(0.05 / 0.95 / 5.0, 1.0 / 5.0),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-burst10-long",
            "path-long",
            path.ge(0.10 / 0.90 / 8.0, 1.0 / 8.0),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-shallow-long",
            "path-long",
            path.queue(15.0),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-policer-long",
            "path-long",
            path.queue(2.0).policer(75_000.0),
            vec![bulk_down(100 * MB)],
        ),
        sym(
            "path-jitter5-long",
            "path-long",
            path.loss(0.05).jitter(12.0),
            vec![bulk_down(100 * MB)],
        ),
        // --- clean reference ---
        sym("clean-bulk", "clean", base, vec![bulk(8 * MB)]),
        sym("clean-interactive", "clean", base, vec![interactive(20.0)]),
        // --- random loss ---
        sym(
            "rand1-bulk",
            "random-loss",
            base.loss(0.01),
            vec![bulk(8 * MB)],
        ),
        sym(
            "rand5-bulk",
            "random-loss",
            base.loss(0.05),
            vec![bulk(8 * MB)],
        ),
        sym(
            "rand15-bulk",
            "random-loss",
            base.loss(0.15),
            vec![bulk(6 * MB)],
        ),
        sym(
            "rand30-bulk",
            "random-loss",
            base.loss(0.30),
            vec![bulk(4 * MB)],
        ),
        sym(
            "rand2-interactive",
            "random-loss",
            base.loss(0.02),
            vec![interactive(30.0)],
        ),
        sym(
            "rand10-interactive",
            "random-loss",
            base.loss(0.10),
            vec![interactive(30.0)],
        ),
        // --- Gilbert-Elliott burst loss (stationary loss = p/(p+r), mean burst = 1/r) ---
        sym(
            "ge-short-bulk",
            "burst-loss",
            base.ge(0.01, 0.5),
            vec![bulk(8 * MB)],
        ),
        sym(
            "ge-long-bulk",
            "burst-loss",
            base.ge(0.005, 0.1),
            vec![bulk(8 * MB)],
        ),
        sym(
            "ge-heavy-bulk",
            "burst-loss",
            base.ge(0.03, 0.2),
            vec![bulk(6 * MB)],
        ),
        sym(
            "ge-short-interactive",
            "burst-loss",
            base.ge(0.01, 0.5),
            vec![interactive(30.0)],
        ),
        sym(
            "ge-long-interactive",
            "burst-loss",
            base.ge(0.005, 0.1),
            vec![interactive(30.0)],
        ),
        // --- high RTT ---
        sym(
            "rtt300-clean-bulk",
            "high-rtt",
            Link::new(20.0, 150.0),
            vec![bulk(8 * MB)],
        ),
        sym(
            "rtt300-rand3-bulk",
            "high-rtt",
            Link::new(20.0, 150.0).loss(0.03),
            vec![bulk(8 * MB)],
        ),
        sym(
            "rtt600-rand2-bulk",
            "high-rtt",
            Link::new(10.0, 300.0).loss(0.02),
            vec![bulk(4 * MB)],
        ),
        sym(
            "rtt600-rand2-interactive",
            "high-rtt",
            Link::new(10.0, 300.0).loss(0.02),
            vec![interactive(30.0)],
        ),
        // --- jitter and reordering ---
        sym(
            "jitter30-bulk",
            "jitter-reorder",
            base.jitter(30.0),
            vec![bulk(8 * MB)],
        ),
        sym(
            "reorder5-bulk",
            "jitter-reorder",
            base.reorder(0.05, 15.0),
            vec![bulk(8 * MB)],
        ),
        sym(
            "jitter-reorder-rand2-bulk",
            "jitter-reorder",
            base.jitter(20.0).reorder(0.03, 15.0).loss(0.02),
            vec![bulk(8 * MB)],
        ),
        sym(
            "jitter-reorder-interactive",
            "jitter-reorder",
            base.jitter(20.0).reorder(0.03, 15.0),
            vec![interactive(30.0)],
        ),
        // --- bandwidth limited ---
        sym(
            "bw2-bulk",
            "bandwidth",
            Link::new(2.0, 20.0),
            vec![bulk(2 * MB)],
        ),
        sym(
            "bw2-shallow-queue-bulk",
            "bandwidth",
            Link::new(2.0, 20.0).queue(20.0),
            vec![bulk(2 * MB)],
        ),
        sym(
            "bw100-bulk",
            "bandwidth",
            Link::new(100.0, 10.0),
            vec![bulk(32 * MB)],
        ),
        sym(
            "bw5-rand3-bulk",
            "bandwidth",
            Link::new(5.0, 20.0).loss(0.03),
            vec![bulk(4 * MB)],
        ),
        // --- small / large flows ---
        sym(
            "flows-20k-clean",
            "flow-size",
            base,
            vec![flows(60, 20_000)],
        ),
        sym(
            "flows-20k-rand5",
            "flow-size",
            base.loss(0.05),
            vec![flows(60, 20_000)],
        ),
        sym(
            "flows-2k-ge",
            "flow-size",
            base.ge(0.01, 0.3),
            vec![flows(100, 2_000)],
        ),
        sym(
            "large-32m-rand2",
            "flow-size",
            Link::new(50.0, 20.0).loss(0.02),
            vec![bulk(32 * MB)],
        ),
        // --- combinations ---
        sym(
            "mix-interactive+bulk-rand3",
            "combo",
            base.loss(0.03),
            vec![interactive(20.0), bulk(8 * MB)],
        ),
        sym(
            "mix-interactive+bulk-ge",
            "combo",
            base.ge(0.01, 0.3),
            vec![interactive(20.0), bulk(8 * MB)],
        ),
        sym(
            "combo-rtt200-ge-jitter-bw5",
            "combo",
            Link::new(5.0, 100.0).ge(0.01, 0.3).jitter(20.0),
            vec![bulk(4 * MB)],
        ),
        sym(
            "combo-lossy-wifi-interactive",
            "combo",
            Link::new(10.0, 15.0)
                .ge(0.02, 0.25)
                .jitter(25.0)
                .reorder(0.02, 10.0)
                .loss(0.01),
            vec![interactive(30.0)],
        ),
    ];
    // --- bandwidth step changes ---
    let step = |name, a: Link, b: Link, c: Link, w| Scenario {
        name,
        group: "bandwidth-change",
        up: vec![(0.0, a), (4.0, b), (10.0, c)],
        down: vec![(0.0, a), (4.0, b), (10.0, c)],
        workloads: w,
        recover_from: None,
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    };
    v.push(step(
        "bw-drop-20-2-20-bulk",
        base,
        Link::new(2.0, 20.0),
        base,
        vec![bulk(12 * MB)],
    ));
    v.push(step(
        "bw-rise-2-20-bulk",
        Link::new(2.0, 20.0),
        base,
        base,
        vec![bulk(12 * MB)],
    ));
    v.push(step(
        "bw-drop-20-2-20-rand2-mix",
        base.loss(0.02),
        Link::new(2.0, 20.0).loss(0.02),
        base.loss(0.02),
        vec![interactive(16.0), bulk(10 * MB)],
    ));
    // --- loss-regime change (clean -> lossy -> clean) ---
    v.push(Scenario {
        name: "loss-onset-clean-ge-clean-bulk",
        group: "loss-change",
        up: vec![(0.0, base), (3.0, base.ge(0.02, 0.25)), (8.0, base)],
        down: vec![(0.0, base), (3.0, base.ge(0.02, 0.25)), (8.0, base)],
        workloads: vec![bulk(16 * MB)],
        recover_from: None,
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    });
    v.push(Scenario {
        name: "loss-onset-clean-rand10-interactive",
        group: "loss-change",
        up: vec![(0.0, base), (5.0, base.loss(0.10)), (20.0, base)],
        down: vec![(0.0, base), (5.0, base.loss(0.10)), (20.0, base)],
        workloads: vec![interactive(30.0)],
        recover_from: None,
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    });
    // --- outage and recovery ---
    let outage = |name, l: Link, dur: f64, w| Scenario {
        name,
        group: "outage",
        up: vec![(0.0, l), (3.0, l.down()), (3.0 + dur, l)],
        down: vec![(0.0, l), (3.0, l.down()), (3.0 + dur, l)],
        workloads: w,
        recover_from: Some(3.0 + dur),
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    };
    v.push(outage("outage-0.5s-bulk", base, 0.5, vec![bulk(12 * MB)]));
    v.push(outage("outage-3s-bulk", base, 3.0, vec![bulk(12 * MB)]));
    v.push(outage(
        "outage-1s-interactive",
        base,
        1.0,
        vec![interactive(15.0)],
    ));
    v.push(outage(
        "outage-3s-rand2-interactive",
        base.loss(0.02),
        3.0,
        vec![interactive(15.0)],
    ));
    // --- asymmetric up/down ---
    let asym = |name, up: Link, down: Link, w| Scenario {
        name,
        group: "asymmetric",
        up: vec![(0.0, up)],
        down: vec![(0.0, down)],
        workloads: w,
        recover_from: None,
        limit_s: lim,
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    };
    v.push(asym(
        "asym-down50-up1-download",
        Link::new(1.0, 20.0),
        Link::new(50.0, 20.0),
        vec![bulk_down(16 * MB)],
    ));
    v.push(asym(
        "asym-down50-up1-lossy-ack-download",
        Link::new(1.0, 20.0).loss(0.10),
        Link::new(50.0, 20.0).loss(0.01),
        vec![bulk_down(16 * MB)],
    ));
    v.push(asym(
        "asym-up1-rand3-upload",
        Link::new(1.0, 20.0).loss(0.03),
        Link::new(50.0, 20.0),
        vec![bulk(MB)],
    ));
    v.push(asym(
        "asym-duplex-up2-down20-ge",
        Link::new(2.0, 30.0).ge(0.01, 0.3),
        Link::new(20.0, 30.0).ge(0.01, 0.3),
        vec![interactive(20.0), bulk_down(8 * MB)],
    ));

    // ======================= Extended scenarios (name prefix "x-") =======================
    let xs = |name, group, up: Schedule, down: Schedule, w: Vec<Workload>| Scenario {
        name,
        group,
        up,
        down,
        workloads: w,
        recover_from: None,
        limit_s: 400.0 * envf("ADTP_LAB_BULK_SCALE", 1.0).max(1.0),
        conns: 1,
        stagger_s: 0.0,
        bg_up_mbps: 0.0,
    };
    let video = |mbps: f64, secs: f64| Workload {
        kind: Kind::Interactive {
            msg: (mbps * 1e6 / 8.0 * 0.01) as usize,
            interval_ms: 10.0,
            secs,
        },
        down: false,
    };
    let thin = |msg: usize, interval_ms: f64, secs: f64| Workload {
        kind: Kind::Interactive {
            msg,
            interval_ms,
            secs,
        },
        down: false,
    };
    let fl = |count: usize, bytes: usize, gap_ms: f64| Workload {
        kind: Kind::Flows {
            count,
            bytes,
            gap_ms,
        },
        down: false,
    };
    let h300 = Link::new(20.0, 150.0);
    let h600 = Link::new(10.0, 300.0);
    let mut x: Vec<Scenario> = Vec::new();
    let mut add = |name, group, l: Link, w: Vec<Workload>| {
        x.push(xs(name, group, vec![(0.0, l)], vec![(0.0, l)], w))
    };
    add("x-clean-long", "x-long", base, vec![bulk(60 * MB)]);
    add(
        "x-rand5-long",
        "x-long",
        base.loss(0.05),
        vec![bulk(60 * MB)],
    );
    add(
        "x-rand30-long",
        "x-long",
        base.loss(0.30),
        vec![bulk(40 * MB)],
    );
    add(
        "x-ge-heavy-long",
        "x-long",
        base.ge(0.03, 0.2),
        vec![bulk(50 * MB)],
    );
    add("x-rtt300-clean-long", "x-long", h300, vec![bulk(60 * MB)]);
    add(
        "x-rtt300-rand3-long",
        "x-long",
        h300.loss(0.03),
        vec![bulk(60 * MB)],
    );
    add(
        "x-rtt600-rand2-long",
        "x-long",
        h600.loss(0.02),
        vec![bulk(40 * MB)],
    );
    add("x-rtt600-clean-long", "x-long", h600, vec![bulk(40 * MB)]);
    add(
        "x-rtt300-ge-long",
        "x-long",
        h300.ge(0.01, 0.3),
        vec![bulk(60 * MB)],
    );
    add(
        "x-jitter30-long",
        "x-long",
        base.jitter(30.0),
        vec![bulk(60 * MB)],
    );
    add(
        "x-jitter30-rand2-long",
        "x-long",
        base.jitter(30.0).loss(0.02),
        vec![bulk(60 * MB)],
    );
    add(
        "x-shallowq-rand2-long",
        "x-long",
        base.queue(10.0).loss(0.02),
        vec![bulk(60 * MB)],
    );
    add(
        "x-bw100-rtt100-rand1-long",
        "x-long",
        Link::new(100.0, 50.0).loss(0.01),
        vec![bulk(200 * MB)],
    );
    // A download behind a request, as a proxy sees it. The ACK of the initial flight's tail is
    // delayed by the receiver here, which an uplink bulk transfer does not always show.
    let w100 = Link::new(100.0, 61.5);
    add(
        "x-bw100-rtt120-clean-download",
        "x-fast",
        w100,
        vec![bulk_down(60 * MB)],
    );
    add(
        "x-bw100-rtt120-rand5-download",
        "x-fast",
        w100.loss(0.05),
        vec![bulk_down(60 * MB)],
    );
    add(
        "x-bw100-rtt120-shallowq-download",
        "x-fast",
        w100.queue(10.0),
        vec![bulk_down(60 * MB)],
    );
    add(
        "x-bw100-rtt120-clean-upload",
        "x-fast",
        w100,
        vec![bulk(60 * MB)],
    );
    add(
        "x-bw300-rtt60-clean-download",
        "x-fast",
        Link::new(300.0, 30.0),
        vec![bulk_down(120 * MB)],
    );
    add(
        "x-rand5-interactive",
        "x-inter",
        base.loss(0.05),
        vec![interactive(60.0)],
    );
    add(
        "x-rtt300-rand3-interactive",
        "x-inter",
        h300.loss(0.03),
        vec![interactive(60.0)],
    );
    add(
        "x-rtt300-ge-interactive",
        "x-inter",
        h300.ge(0.01, 0.3),
        vec![interactive(60.0)],
    );
    add(
        "x-ge-heavy-interactive",
        "x-inter",
        base.ge(0.03, 0.2),
        vec![interactive(60.0)],
    );
    add(
        "x-sparse-200ms-rand5",
        "x-inter",
        base.loss(0.05),
        vec![thin(200, 200.0, 120.0)],
    );
    add(
        "x-keystroke-1s-rand10",
        "x-inter",
        base.loss(0.10),
        vec![thin(100, 1000.0, 300.0)],
    );
    add(
        "x-video2m-rand3",
        "x-applim",
        base.loss(0.03),
        vec![video(2.0, 30.0)],
    );
    add(
        "x-video8m-rand3",
        "x-applim",
        base.loss(0.03),
        vec![video(8.0, 30.0)],
    );
    add(
        "x-video16m-rand3",
        "x-applim",
        base.loss(0.03),
        vec![video(16.0, 30.0)],
    );
    add(
        "x-video18m-rand5",
        "x-applim",
        base.loss(0.05),
        vec![video(18.0, 30.0)],
    );
    add(
        "x-video8m-ge",
        "x-applim",
        base.ge(0.01, 0.3),
        vec![video(8.0, 30.0)],
    );
    add(
        "x-video4m-rtt300-rand3",
        "x-applim",
        h300.loss(0.03),
        vec![video(4.0, 30.0)],
    );
    add(
        "x-video1.8m-bw2-rand3",
        "x-applim",
        Link::new(2.0, 20.0).loss(0.03),
        vec![video(1.8, 30.0)],
    );
    add(
        "x-flows-200k-rand5",
        "x-flows",
        base.loss(0.05),
        vec![fl(40, 200_000, 300.0)],
    );
    add(
        "x-flows-1m-rand5",
        "x-flows",
        base.loss(0.05),
        vec![fl(20, 1_000_000, 1500.0)],
    );
    add(
        "x-flows-100k-rtt300-rand3",
        "x-flows",
        h300.loss(0.03),
        vec![fl(40, 100_000, 1500.0)],
    );
    add(
        "x-flows-20k-rtt300-rand3",
        "x-flows",
        h300.loss(0.03),
        vec![fl(60, 20_000, 500.0)],
    );
    add(
        "x-flows-1m-rtt300-clean",
        "x-flows",
        h300,
        vec![fl(15, 1_000_000, 3000.0)],
    );
    add(
        "x-mix-inter+bulk-rtt300-rand3",
        "x-mix",
        h300.loss(0.03),
        vec![interactive(40.0), bulk(40 * MB)],
    );
    add(
        "x-mix-inter+bulk-rand3-long",
        "x-mix",
        base.loss(0.03),
        vec![interactive(40.0), bulk(60 * MB)],
    );
    add(
        "x-mix-video4m+bulk-rand3",
        "x-mix",
        base.loss(0.03),
        vec![video(4.0, 30.0), bulk(40 * MB)],
    );
    let b5 = Link::new(5.0, 20.0);
    let s1 = vec![(0.0, base), (10.0, b5), (20.0, base)];
    x.push(xs(
        "x-bw-drop-20-5-20-long",
        "x-bw",
        s1.clone(),
        s1,
        vec![bulk(60 * MB)],
    ));
    let s2 = vec![
        (0.0, base.loss(0.02)),
        (10.0, b5.loss(0.02)),
        (20.0, base.loss(0.02)),
    ];
    x.push(xs(
        "x-bw-drop-20-5-20-rand2-long",
        "x-bw",
        s2.clone(),
        s2.clone(),
        vec![bulk(60 * MB)],
    ));
    x.push(xs(
        "x-bw-drop-20-5-20-rand2-mix-long",
        "x-bw",
        s2.clone(),
        s2,
        vec![interactive(40.0), bulk(60 * MB)],
    ));
    let s3 = vec![(0.0, b5), (10.0, base)];
    x.push(xs(
        "x-bw-rise-5-20-long",
        "x-bw",
        s3.clone(),
        s3,
        vec![bulk(60 * MB)],
    ));
    let s3l = vec![(0.0, b5.loss(0.02)), (10.0, base.loss(0.02))];
    x.push(xs(
        "x-bw-rise-5-20-rand2-long",
        "x-bw",
        s3l.clone(),
        s3l,
        vec![bulk(60 * MB)],
    ));
    let s3h = vec![(0.0, Link::new(5.0, 150.0)), (10.0, h300)];
    x.push(xs(
        "x-bw-rise-5-20-rtt300-long",
        "x-bw",
        s3h.clone(),
        s3h,
        vec![bulk(60 * MB)],
    ));
    let osc: Schedule = (0..40)
        .map(|i| {
            (
                f64::from(i) * 3.0,
                if i % 2 == 0 {
                    base
                } else {
                    Link::new(8.0, 20.0)
                },
            )
        })
        .collect();
    x.push(xs(
        "x-bw-osc-20-8-3s-long",
        "x-bw",
        osc.clone(),
        osc.clone(),
        vec![bulk(60 * MB)],
    ));
    let oscl: Schedule = osc.iter().map(|(t, l)| (*t, l.loss(0.02))).collect();
    x.push(xs(
        "x-bw-osc-20-8-3s-rand2-long",
        "x-bw",
        oscl.clone(),
        oscl,
        vec![bulk(60 * MB)],
    ));
    let s4 = vec![
        (0.0, base),
        (5.0, base.loss(0.10)),
        (15.0, base),
        (20.0, base.ge(0.03, 0.2)),
        (30.0, base),
    ];
    x.push(xs(
        "x-loss-phases-long",
        "x-loss",
        s4.clone(),
        s4.clone(),
        vec![bulk(80 * MB)],
    ));
    x.push(xs(
        "x-loss-phases-interactive",
        "x-loss",
        s4.clone(),
        s4,
        vec![interactive(40.0)],
    ));
    let s5 = vec![
        (0.0, base.ge(0.01, 0.3)),
        (6.0, base.down()),
        (7.0, base.ge(0.01, 0.3)),
    ];
    x.push(xs(
        "x-outage-1s-ge-long",
        "x-loss",
        s5.clone(),
        s5,
        vec![bulk(40 * MB)],
    ));
    x.push(xs(
        "x-asym-ackloss20-rtt300-download",
        "x-asym",
        vec![(0.0, Link::new(1.0, 150.0).loss(0.20))],
        vec![(0.0, Link::new(20.0, 150.0).loss(0.01))],
        vec![bulk_down(60 * MB)],
    ));
    x.push(xs(
        "x-duplex-bulk-both-rand3",
        "x-asym",
        vec![(0.0, base.loss(0.03))],
        vec![(0.0, base.loss(0.03))],
        vec![bulk(40 * MB), bulk_down(40 * MB)],
    ));
    v.extend(x);

    // ======================= v2 scenarios: shared bottleneck + missing link effects =======================
    let shared =
        |name, l: Link, conns: usize, stagger_s: f64, bg_up_mbps: f64, w: Vec<Workload>| Scenario {
            name,
            group: "v2-shared",
            up: vec![(0.0, l)],
            down: vec![(0.0, l)],
            workloads: w,
            recover_from: None,
            limit_s: 400.0 * envf("ADTP_LAB_BULK_SCALE", 1.0).max(1.0),
            conns,
            stagger_s,
            bg_up_mbps,
        };
    v.push(shared(
        "v2-shared2-bw2-bulk",
        Link::new(2.0, 20.0),
        2,
        0.0,
        0.0,
        vec![bulk(6 * MB)],
    ));
    v.push(shared(
        "v2-shared4-bw5-bulk",
        Link::new(5.0, 20.0),
        4,
        0.0,
        0.0,
        vec![bulk(6 * MB)],
    ));
    v.push(shared(
        "v2-shared2-rtt300-clean-bulk",
        Link::new(20.0, 150.0),
        2,
        0.0,
        0.0,
        vec![bulk(12 * MB)],
    ));
    v.push(shared(
        "v2-shared2-rand5-bulk",
        base.loss(0.05),
        2,
        0.0,
        0.0,
        vec![bulk(12 * MB)],
    ));
    v.push(shared(
        "v2-shared2-stagger-bw5-bulk",
        Link::new(5.0, 20.0),
        2,
        3.0,
        0.0,
        vec![bulk(6 * MB)],
    ));
    v.push(shared(
        "v2-shared-cbr-bg-bw5-bulk",
        Link::new(5.0, 20.0),
        1,
        0.0,
        2.0,
        vec![bulk(6 * MB)],
    ));

    let sdrop = vec![
        (0.0, base.loss(0.02)),
        (4.0, Link::new(2.0, 20.0).loss(0.02)),
        (10.0, base.loss(0.02)),
    ];
    v.push(xs(
        "v2-bw-drop-20-2-20-rand2-mix-30m",
        "v2-link",
        sdrop.clone(),
        sdrop,
        vec![interactive(20.0), bulk(30 * MB)],
    ));
    v.push(sym(
        "v2-policer-20m-64k-bulk",
        "v2-link",
        base.policer(65_536.0),
        vec![bulk(16 * MB)],
    ));
    v.push(sym(
        "v2-policer-10m-32k-rand2-bulk",
        "v2-link",
        Link::new(10.0, 20.0).policer(32_768.0).loss(0.02),
        vec![bulk(10 * MB)],
    ));
    v.push(sym(
        "v2-burst-jitter-reorder-bulk",
        "v2-link",
        base.burst_jitter(0.25, 35.0).loss(0.02),
        vec![bulk(12 * MB)],
    ));
    v.push(sym(
        "v2-burst-jitter-reorder-interactive",
        "v2-link",
        base.burst_jitter(0.25, 35.0).loss(0.02),
        vec![interactive(30.0)],
    ));
    v.push(sym(
        "v2-handshake-loss15-short",
        "v2-link",
        base.loss(0.15).lossy_hs(),
        vec![bulk(200_000)],
    ));
    v.push(sym(
        "v2-short-bulk-200k-rand3",
        "v2-link",
        base.loss(0.03),
        vec![bulk(200_000)],
    ));
    v.push(sym(
        "v2-short-bulk-1m-rand3",
        "v2-link",
        base.loss(0.03),
        vec![bulk(MB)],
    ));
    v.push(sym(
        "v2-short-bulk-500k-rtt300-rand3",
        "v2-link",
        h300.loss(0.03),
        vec![bulk(500_000)],
    ));
    v
}

// ------------------------------------------------------------------------------------------
// Variants (protocol configurations under test)
// ------------------------------------------------------------------------------------------

fn apply_variant(name: &str, c: &mut ClientConfig, s: &mut ServerConfig) -> Result<()> {
    let mut set = |mode: AdtpMode, dial: i8| {
        c.mode = mode;
        s.mode = mode;
        c.dial = dial;
        s.dial = dial;
    };
    match name {
        // Shipping defaults: nothing overridden.
        "default" => {}
        "fec-dial-50" => set(AdtpMode::Fec, -50),
        "fec-dial+50" => set(AdtpMode::Fec, 50),
        "fec-fixed20" => {
            c.fec.policy = FecPolicy::Fixed;
            s.fec.policy = FecPolicy::Fixed;
            c.fec.fixed_redundancy_bps = 2000;
            s.fec.fixed_redundancy_bps = 2000;
        }
        "legacy" | "legacy+exo" | "analytic" | "analytic-noexo" | "delay-model" | "online"
        | "neural" => {
            use calibox_adtp::config::RecoveryPolicy as R;
            let (r, exo) = match name {
                "legacy" => (R::Legacy, false),
                "legacy+exo" => (R::Legacy, true),
                "analytic" => (R::Analytic, true),
                "analytic-noexo" => (R::Analytic, false),
                "delay-model" => (R::DelayModel, true),
                "online" => (R::Online, true),
                _ => (R::Neural, true),
            };
            for f in [&mut c.fec, &mut s.fec] {
                f.recovery = r;
                f.exogenous_delay_filter = exo;
                if let Some(k) = std::env::var("ADTP_LAB_PRICE_MILLI")
                    .ok()
                    .and_then(|v| v.parse().ok())
                {
                    f.overhead_price_milli = k;
                }
            }
        }
        v if v.starts_with("oracle:") || v.starts_with("oracle-ss:") => {
            // oracle[-ss]:<pacing gain>:<fixed redundancy bps, 0 = FEC off>[:<block k>]
            let parts: Vec<&str> = v.split(':').collect();
            let y: u16 = parts[2].parse()?;
            for f in [&mut c.fec, &mut s.fec] {
                if y == 0 {
                    f.policy = FecPolicy::Off;
                } else {
                    f.policy = FecPolicy::Fixed;
                    f.fixed_redundancy_bps = y;
                }
                if let Some(k) = parts.get(3) {
                    f.max_window = k.parse()?;
                }
            }
        }
        "fec-off" => {
            c.fec.policy = FecPolicy::Off;
            s.fec.policy = FecPolicy::Off;
        }
        "retx-bbr3" => {
            set(AdtpMode::Retransmit, 0);
            c.congestion.algo = CcAlgo::Bbr3;
            s.congestion.algo = CcAlgo::Bbr3;
        }
        "retx-auto" => set(AdtpMode::Retransmit, 0),
        other => anyhow::bail!("unknown variant '{other}'"),
    }
    Ok(())
}

const VARIANTS: &[&str] = &[
    "default",
    "fec-dial-50",
    "fec-dial+50",
    "fec-fixed20",
    "fec-off",
    "legacy",
    "legacy+exo",
    "analytic",
    "analytic-noexo",
    "delay-model",
    "online",
    "neural",
    "retx-bbr3",
    "retx-auto",
];

// ------------------------------------------------------------------------------------------
// Theoretical bounds (fluid erasure channel)
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default, Debug)]
struct Bound {
    /// Upper bound on goodput (Mbit/s): no scheme can deliver the offered bytes faster than a
    /// capacity-achieving erasure code on a fluid link with zero header overhead.
    goodput_mbps: f64,
    /// Lower bound on wire/useful bytes: 1 / (1 - loss), weighted by where the bytes can flow.
    overhead: f64,
    /// Lower bound on any delivery delay percentile: one-way propagation delay.
    delay_ms: f64,
}

/// Fluid bound for one direction: offered bytes arrive per the workloads' arrival curves and are
/// served at the erasure-channel capacity `rate * (1 - loss)` of the phase in force.
fn fluid_bound(sched: &Schedule, wl: &[(usize, Workload)], seed: u64) -> Bound {
    let total: f64 = wl.iter().map(|(_, w)| w.total_bytes() as f64).sum();
    if total == 0.0 {
        return Bound::default();
    }
    let starts: Vec<Vec<f64>> = wl.iter().map(|(i, w)| arrivals(w, *i, seed)).collect();
    let t0 = starts
        .iter()
        .flatten()
        .copied()
        .fold(f64::INFINITY, f64::min)
        .min(0.0);
    let dt = 1e-3;
    let arrive = |t: f64| -> f64 {
        wl.iter()
            .zip(&starts)
            .map(|((_, w), st)| match w.kind {
                Kind::Bulk { .. } => w.total_bytes() as f64,
                Kind::Interactive {
                    msg,
                    interval_ms,
                    secs,
                } => {
                    let n = (secs * 1e3 / interval_ms) as usize;
                    ((t * 1e3 / interval_ms).floor() as usize + 1).min(n) as f64 * msg as f64
                }
                Kind::Flows { bytes, .. } => {
                    st.iter().filter(|a| **a <= t).count() as f64 * bytes as f64
                }
            })
            .sum()
    };
    let (mut served, mut wire, mut t) = (0.0f64, 0.0f64, t0);
    while served < total - 0.5 && t < 3600.0 {
        let l = phase_at(sched, t);
        let p = l.loss_stationary();
        let cap = l.rate_bps / 8.0 * (1.0 - p) * dt;
        let s = cap.min(arrive(t) - served).max(0.0);
        served += s;
        if p < 1.0 {
            wire += s / (1.0 - p);
        }
        t += dt;
    }
    let d = sched
        .iter()
        .map(|(_, l)| l.delay_ms)
        .fold(f64::INFINITY, f64::min);
    let span = (t - t0).max(dt) + d / 1e3;
    Bound {
        goodput_mbps: total * 8.0 / span / 1e6,
        overhead: wire / total,
        delay_ms: d,
    }
}

/// Index of the workload with the most offered bytes.
fn dominant(wl: &[Workload]) -> usize {
    (0..wl.len())
        .max_by_key(|i| (wl[*i].total_bytes(), usize::MAX - *i))
        .unwrap()
}

/// Per-seed bound for the dominant workload (matches `run_once` window).
fn seed_bound_goodput(sc: &Scenario, seed: u64) -> f64 {
    let dom = dominant(&sc.workloads);
    let dw = sc.workloads[dom];
    let sched = if dw.down { &sc.down } else { &sc.up };
    fluid_bound(sched, &[(dom, dw)], seed).goodput_mbps
}

/// Scenario bound, averaged over seeds (only flow arrival times depend on the seed).
fn scenario_bound(sc: &Scenario, seeds: u64) -> Bound {
    // Goodput bound: the dominant workload alone on its direction (other traffic can only make
    // it slower). Overhead bound: all workloads, weighted by bytes.
    let dom = dominant(&sc.workloads);
    let dw = sc.workloads[dom];
    let split = |down: bool| -> Vec<(usize, Workload)> {
        sc.workloads
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, w)| w.down == down)
            .collect()
    };
    let (up_wl, down_wl) = (split(false), split(true));
    let bytes =
        |w: &[(usize, Workload)]| w.iter().map(|(_, w)| w.total_bytes() as f64).sum::<f64>();
    let total = bytes(&up_wl) + bytes(&down_wl);
    let mut acc = Bound::default();
    for seed in 1..=seeds {
        let (bu, bd) = (
            fluid_bound(&sc.up, &up_wl, seed),
            fluid_bound(&sc.down, &down_wl, seed),
        );
        let b = fluid_bound(if dw.down { &sc.down } else { &sc.up }, &[(dom, dw)], seed);
        acc.goodput_mbps += b.goodput_mbps / seeds as f64;
        acc.overhead +=
            (bu.overhead * bytes(&up_wl) + bd.overhead * bytes(&down_wl)) / total / seeds as f64;
        acc.delay_ms = if sc.workloads[0].down {
            bd.delay_ms
        } else {
            bu.delay_ms
        };
    }
    acc
}

// ------------------------------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------------------------------

#[derive(Clone, Default, Debug)]
struct WlResult {
    delivered_bytes: usize,
    offered_bytes: usize,
    p50_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    mean_ms: f64,
    max_ms: f64,
}

#[derive(Clone, Default, Debug)]
struct RunResult {
    complete: bool,
    goodput_mbps: f64,
    overhead: f64,
    stall_ms: f64,
    recovery_ms: Option<f64>,
    wl: Vec<WlResult>,
    wire_pkts: u64,
    wire_lost: u64,
    queue_drops: u64,
    retransmissions: u64,
    fec_recovered: u64,
    final_redundancy_bps: u16,
    q_mean_ms: f64,
    q_p95_ms: f64,
    bound_goodput_mbps: f64,
    jain: Option<f64>,
    min_max_ratio: Option<f64>,
    per_conn_goodput_mbps: Vec<f64>,
}

fn pct(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    // Nearest-rank percentile.
    let idx = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[idx]
}

async fn run_once(sc: &Scenario, variant: &str, seed: u64) -> Result<RunResult> {
    let epoch = Instant::now();
    let n_conns = envf("ADTP_LAB_SHARED", sc.conns as f64).max(1.0) as usize;
    let stagger_s = envf("ADTP_LAB_STAGGER", sc.stagger_s);
    let up_q = SharedQueue::new(epoch);
    let down_q = SharedQueue::new(epoch);

    // Optional CBR cross-traffic injecting unresponsive 1200 B packets into the uplink queue.
    let bg_task = if sc.bg_up_mbps > 0.0 {
        let up_sched = sc.up.clone();
        let q = up_q.clone();
        let bg_bps = sc.bg_up_mbps * 1e6;
        let gap = Duration::from_secs_f64(1200.0 * 8.0 / bg_bps);
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(gap).await;
                let now = Instant::now();
                let t = now.duration_since(epoch).as_secs_f64();
                let l = *phase_at(&up_sched, t);
                if l.outage {
                    continue;
                }
                let mut q = q.lock().unwrap();
                let backlog_s = q.busy_until.saturating_duration_since(now).as_secs_f64();
                if backlog_s * 1e3 > l.queue_ms {
                    q.bg_drops += 1;
                    continue;
                }
                let depart =
                    now.max(q.busy_until) + Duration::from_secs_f64(1200.0 / (l.rate_bps / 8.0));
                q.busy_until = depart;
            }
        }))
    } else {
        None
    };

    // Sample uplink queue occupancy every 5 ms.
    let qs: Arc<Mutex<Vec<f64>>> = Arc::default();
    let (up_q_s, qs_s) = (up_q.clone(), qs.clone());
    let sampler = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let b = up_q_s
                .lock()
                .unwrap()
                .busy_until
                .saturating_duration_since(Instant::now())
                .as_secs_f64()
                * 1e3;
            qs_s.lock().unwrap().push(b);
        }
    });

    // Run `n_conns` connections concurrently on the same single-threaded virtual clock.
    let mut futs: Vec<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<RunResult>> + '_>>,
    > = Vec::new();
    for idx in 0..n_conns {
        futs.push(Box::pin(run_conn(
            sc,
            variant,
            seed,
            idx,
            idx as f64 * stagger_s,
            epoch,
            up_q.clone(),
            down_q.clone(),
        )));
    }
    let mut outs: Vec<Option<Result<RunResult>>> = (0..n_conns).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, o) in futs.iter_mut().zip(outs.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(r) => *o = Some(r),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;

    sampler.abort();
    if let Some(bg) = bg_task {
        bg.abort();
    }
    let mut q_samples = qs.lock().unwrap().clone();
    q_samples.sort_by(f64::total_cmp);
    let q_mean_ms = if q_samples.is_empty() {
        0.0
    } else {
        q_samples.iter().sum::<f64>() / q_samples.len() as f64
    };
    let q_p95_ms = if q_samples.is_empty() {
        0.0
    } else {
        pct(&q_samples, 0.95)
    };
    let bg_drops = up_q.lock().unwrap().bg_drops + down_q.lock().unwrap().bg_drops;

    let mut per: Vec<RunResult> = Vec::with_capacity(n_conns);
    for o in outs {
        per.push(o.unwrap()?);
    }
    let b_good = seed_bound_goodput(sc, seed);
    let mut res = per[0].clone();
    res.q_mean_ms = q_mean_ms;
    res.q_p95_ms = q_p95_ms;
    res.bound_goodput_mbps = b_good;
    res.per_conn_goodput_mbps = per.iter().map(|r| r.goodput_mbps).collect();
    if n_conns > 1 {
        res.complete = per.iter().all(|r| r.complete);
        let gs: Vec<f64> = per.iter().map(|r| r.goodput_mbps).collect();
        let sum: f64 = gs.iter().sum();
        let sum2: f64 = gs.iter().map(|g| g * g).sum();
        res.goodput_mbps = sum;
        res.jain = Some(if sum2 > 0.0 {
            sum * sum / (n_conns as f64 * sum2)
        } else {
            0.0
        });
        let mn = gs.iter().copied().fold(f64::INFINITY, f64::min);
        let mx = gs.iter().copied().fold(0.0_f64, f64::max);
        res.min_max_ratio = Some(if mx > 0.0 { mn / mx } else { 0.0 });
        res.queue_drops = per.iter().map(|r| r.queue_drops).sum::<u64>() + bg_drops;
        res.wire_pkts = per.iter().map(|r| r.wire_pkts).sum();
        res.wire_lost = per.iter().map(|r| r.wire_lost).sum();
        res.retransmissions = per.iter().map(|r| r.retransmissions).sum();
        res.fec_recovered = per.iter().map(|r| r.fec_recovered).sum();
        res.stall_ms = per.iter().map(|r| r.stall_ms).fold(0.0_f64, f64::max);
        res.overhead = per.iter().map(|r| r.overhead).sum::<f64>() / n_conns as f64;
    } else {
        res.queue_drops += bg_drops;
    }
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
async fn run_conn(
    sc: &Scenario,
    variant: &str,
    seed: u64,
    idx: usize,
    start_s: f64,
    epoch: Instant,
    up_q: SharedQ,
    down_q: SharedQ,
) -> Result<RunResult> {
    let ca: SocketAddr = format!("127.0.0.1:{}", 42001 + 2 * idx).parse().unwrap();
    let sa: SocketAddr = format!("127.0.0.1:{}", 42002 + 2 * idx).parse().unwrap();
    let conn_seed = seed.wrapping_add(7919 * idx as u64);
    let (cc, scar, up_cnt, down_cnt) = LabCarrier::pair(
        ca,
        sa,
        sc.up.clone(),
        sc.down.clone(),
        conn_seed,
        epoch,
        up_q,
        down_q,
    );
    if start_s > 0.0 {
        tokio::time::sleep(Duration::from_secs_f64(start_s)).await;
    }

    let mut srv_cfg = ServerConfig {
        listen_addr: sa,
        psks: vec![PSK],
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        ..Default::default()
    };
    let mut cli_cfg = ClientConfig {
        server_addr: sa,
        psk: Some(PSK),
        carrier: CarrierKind::Udp,
        cipher: CipherSuite::None,
        handshake_timeout_ms: 10_000,
        ..Default::default()
    };
    apply_variant(variant, &mut cli_cfg, &mut srv_cfg)?;
    {
        use calibox_adtp::optimizer::lab_oracle as lo;
        let conv = |s: &Schedule, rev: &Schedule| -> Vec<(f64, f64, f64)> {
            s.iter()
                .map(|(t, l)| {
                    (
                        *t,
                        l.rate_bps / 8.0,
                        (l.delay_ms + phase_at(rev, *t).delay_ms) / 1e3,
                    )
                })
                .collect()
        };
        let o = if let Some(v) = variant.strip_prefix("oracle-ss:") {
            Some(lo::Oracle {
                epoch,
                up: conv(&sc.up, &sc.down),
                down: conv(&sc.down, &sc.up),
                gain: v.split(':').next().unwrap().parse().expect("oracle gain"),
                slow_start: true,
            })
        } else {
            variant.strip_prefix("oracle:").map(|v| lo::Oracle {
                epoch,
                up: conv(&sc.up, &sc.down),
                down: conv(&sc.down, &sc.up),
                gain: v.split(':').next().unwrap().parse().expect("oracle gain"),
                slow_start: false,
            })
        };
        lo::ORACLE.with(|c| *c.borrow_mut() = o);
    }

    let samples: Vec<Samples> = sc.workloads.iter().map(|_| Samples::default()).collect();
    let listener = AdtpListener::with_carrier(srv_cfg, scar)?;
    let pool = AdtpClientPool::with_carrier(cli_cfg, cc)?;

    // Server: every stream starts with a 1-byte workload index; uplink workloads are drained,
    // downlink workloads are generated here.
    let wls = sc.workloads.clone();
    let srv_samples = samples.clone();
    let srv = tokio::spawn(async move {
        let mut last_conn = None;
        while let Ok(conn) = listener.accept().await {
            last_conn = Some(conn.clone());
            let wls = wls.clone();
            let srv_samples = srv_samples.clone();
            tokio::spawn(async move {
                while let Ok(mut s) = conn.accept_stream().await {
                    let wls = wls.clone();
                    let srv_samples = srv_samples.clone();
                    tokio::spawn(async move {
                        let mut idx = [0u8; 1];
                        if s.read_exact(&mut idx).await.is_err() {
                            return;
                        }
                        let i = idx[0] as usize;
                        if wls[i].down {
                            send_stream(s, epoch, wls[i].kind).await;
                        } else {
                            recv_all(s, epoch, srv_samples[i].clone()).await;
                        }
                    });
                }
            });
        }
        last_conn
            .map(|c| c.stats())
            .ok_or_else(|| anyhow::anyhow!("no connection accepted"))
    });

    let conn = pool.connect().await?;
    let mut tasks = Vec::new();
    for (i, w) in sc.workloads.iter().enumerate() {
        for at in arrivals(w, i, seed) {
            let conn = conn.clone();
            let w = *w;
            let out = samples[i].clone();
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs_f64(at)).await;
                let Ok(mut s) = conn.open_stream().await else {
                    return;
                };
                if s.write_all(&[i as u8]).await.is_err() {
                    return;
                }
                if w.down {
                    recv_all(s, epoch, out).await;
                } else {
                    send_stream(s, epoch, w.kind).await;
                }
            }));
        }
    }

    // Wait (in virtual time) until every offered byte was delivered or the limit expires.
    let offered: Vec<usize> = sc.workloads.iter().map(Workload::total_bytes).collect();
    let deadline = epoch + Duration::from_secs_f64(sc.limit_s);
    let trace = std::env::var_os("ADTP_LAB_TRACE").is_some();
    let mut ticks = 0u64;
    let complete = loop {
        let done = samples
            .iter()
            .zip(&offered)
            .all(|(s, o)| s.lock().unwrap().iter().map(|x| x.2).sum::<usize>() >= *o);
        if done {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        if trace {
            ticks += 1;
            if ticks.is_multiple_of(25) {
                let st = conn.stats();
                let got: usize = samples
                    .iter()
                    .map(|s| s.lock().unwrap().iter().map(|x| x.2).sum::<usize>())
                    .sum();
                eprintln!(
                    "t={:6.2}s x={:.2} y={:.3} pacing={:7.2}Mbps cwnd={:7}B srtt={:5.1}ms minrtt={:5.1}ms d_avg={:5.1} d_p95={:5.1} retx={} sent={} delivered={:.2}MB up_lost={} up_qdrop={}",
                    Instant::now().duration_since(epoch).as_secs_f64(),
                    st.optimizer_x,
                    st.optimizer_y,
                    st.pacing_rate_bps as f64 * 8.0 / 1e6,
                    st.cwnd_bytes,
                    st.srtt_us as f64 / 1e3,
                    st.min_rtt_us as f64 / 1e3,
                    st.d_avg_us as f64 / 1e3,
                    st.d_p95_us as f64 / 1e3,
                    st.retransmissions,
                    st.packets_sent,
                    got as f64 / 1e6,
                    up_cnt.lost.load(Ordering::Relaxed),
                    up_cnt.queue_drops.load(Ordering::Relaxed),
                );
            }
        }
    };
    let cli_stats = conn.stats();
    for t in &tasks {
        t.abort();
    }
    conn.close(0, "lab done");
    let srv_stats = tokio::time::timeout(Duration::from_secs(5), srv)
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|r| r.ok());

    // ---- metrics ----
    let mut all: Vec<(f64, f64, usize)> = Vec::new();
    let mut wl = Vec::new();
    for (s, o) in samples.iter().zip(&offered) {
        let s = s.lock().unwrap();
        let mut d: Vec<f64> = s.iter().map(|x| (x.1 - x.0) * 1e3).collect();
        d.sort_by(f64::total_cmp);
        wl.push(WlResult {
            delivered_bytes: s.iter().map(|x| x.2).sum(),
            offered_bytes: *o,
            p50_ms: pct(&d, 0.50),
            p99_ms: pct(&d, 0.99),
            p999_ms: pct(&d, 0.999),
            mean_ms: d.iter().sum::<f64>() / d.len().max(1) as f64,
            max_ms: d.last().copied().unwrap_or(f64::NAN),
        });
        all.extend(s.iter().copied());
    }
    all.sort_by(|a, b| a.1.total_cmp(&b.1));
    let useful: usize = all.iter().map(|x| x.2).sum();
    let t_first = all.iter().map(|x| x.0).fold(f64::INFINITY, f64::min);
    let t_last = all.last().map_or(0.0, |x| x.1);
    let _ = (useful, t_first, t_last);
    // Goodput of the dominant (largest) workload: bytes / (its last delivery - its first send).
    let dom = dominant(&sc.workloads);
    let goodput_mbps = {
        let s = samples[dom].lock().unwrap();
        let bytes: usize = s.iter().map(|x| x.2).sum();
        let first = s.iter().map(|x| x.0).fold(f64::INFINITY, f64::min);
        let last = if complete {
            s.iter().map(|x| x.1).fold(0.0, f64::max)
        } else {
            sc.limit_s
        };
        if bytes > 0 {
            bytes as f64 * 8.0 / (last - first) / 1e6
        } else {
            0.0
        }
    };
    let stall_ms = all.windows(2).map(|w| w[1].1 - w[0].1).fold(0.0, f64::max) * 1e3;

    // Data-direction wire bytes: uplink counters carry client->server traffic.
    let (mut data_wire, mut data_useful) = (0u64, 0usize);
    let any_up = sc.workloads.iter().any(|w| !w.down);
    let any_down = sc.workloads.iter().any(|w| w.down);
    for (w, r) in sc.workloads.iter().zip(&wl) {
        let _ = w;
        data_useful += r.delivered_bytes;
    }
    if any_up {
        data_wire += up_cnt.wire_bytes.load(Ordering::Relaxed);
    }
    if any_down {
        data_wire += down_cnt.wire_bytes.load(Ordering::Relaxed);
    }
    let overhead = if data_useful > 0 {
        data_wire as f64 / data_useful as f64
    } else {
        f64::NAN
    };

    // Recovery time after an outage ends at t_e, on the primary workload:
    //  - interactive: until a message sent after t_e is delivered with a delay back within
    //    max(2 x pre-outage median, median + 20 ms) ("delay back to normal");
    //  - bulk / flows: until the receiver delivers the next message ("delivery resumes").
    let recovery_ms = sc.recover_from.map(|t_e| {
        let s = samples[0].lock().unwrap();
        let t_out = sc
            .up
            .iter()
            .find(|(_, l)| l.outage)
            .map_or(t_e, |(t, _)| *t);
        let mut pre: Vec<f64> = s
            .iter()
            .filter(|x| x.1 < t_out)
            .map(|x| x.1 - x.0)
            .collect();
        pre.sort_by(f64::total_cmp);
        let med = pct(&pre, 0.5);
        let thr = (2.0 * med).max(med + 0.020);
        let interactive = matches!(sc.workloads[0].kind, Kind::Interactive { .. });
        s.iter()
            .filter(|x| x.1 >= t_e && (!interactive || (x.0 >= t_e && x.1 - x.0 <= thr)))
            .map(|x| x.1)
            .fold(f64::INFINITY, f64::min)
            .min(sc.limit_s)
            * 1e3
            - t_e * 1e3
    });

    // Sender-side protocol stats come from whichever endpoint sends the primary workload.
    let snd = if sc.workloads[0].down {
        srv_stats.clone().unwrap_or_default()
    } else {
        cli_stats.clone()
    };
    let rcv = if sc.workloads[0].down {
        cli_stats
    } else {
        srv_stats.unwrap_or_default()
    };
    Ok(RunResult {
        complete,
        goodput_mbps,
        overhead,
        stall_ms,
        recovery_ms,
        wl,
        wire_pkts: up_cnt.wire_pkts.load(Ordering::Relaxed)
            + down_cnt.wire_pkts.load(Ordering::Relaxed),
        wire_lost: up_cnt.lost.load(Ordering::Relaxed) + down_cnt.lost.load(Ordering::Relaxed),
        queue_drops: up_cnt.queue_drops.load(Ordering::Relaxed)
            + down_cnt.queue_drops.load(Ordering::Relaxed),
        retransmissions: snd.retransmissions,
        fec_recovered: rcv.fec_recovered,
        final_redundancy_bps: snd.fec_redundancy_bps,
        q_mean_ms: 0.0,
        q_p95_ms: 0.0,
        bound_goodput_mbps: 0.0,
        jain: None,
        min_max_ratio: None,
        per_conn_goodput_mbps: Vec::new(),
    })
}

fn run_blocking(sc: &Scenario, variant: &str, seed: u64) -> Result<RunResult> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    rt.block_on(run_once(sc, variant, seed))
}

fn mean(xs: impl Iterator<Item = f64>) -> f64 {
    let v: Vec<f64> = xs.filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        f64::NAN
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

fn json_f(x: f64) -> String {
    if x.is_finite() {
        format!("{x:.4}")
    } else {
        "null".into()
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if args.iter().any(|a| a == "--multipath") {
        return multipath::main(arg, args.iter().any(|a| a == "--down"));
    }
    let variant = arg("--variant").unwrap_or_else(|| "default".into());
    let seeds: u64 = arg("--seeds").map_or(5, |s| s.parse().expect("--seeds"));
    let filter = arg("--scenario");
    let all = scenarios();
    if args.iter().any(|a| a == "--list") {
        for s in &all {
            println!("{:14} {}", s.group, s.name);
        }
        println!("variants: {}", VARIANTS.join(", "));
        return Ok(());
    }
    let selected: Vec<&Scenario> = all
        .iter()
        .filter(|s| {
            filter
                .as_ref()
                .is_none_or(|f| s.name.contains(f.as_str()) || s.group == f)
        })
        .collect();

    // Scenarios are independent single-threaded virtual-time runs: fan out over OS threads.
    let jobs: Vec<(usize, u64)> = (0..selected.len())
        .flat_map(|i| (1..=seeds).map(move |s| (i, s)))
        .collect();
    let next = AtomicU64::new(0);
    let results: Mutex<Vec<Option<RunResult>>> = Mutex::new(vec![None; jobs.len()]);
    let seed_base = envf("ADTP_LAB_SEED_BASE", 0.0) as u64;
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let j = next.fetch_add(1, Ordering::Relaxed) as usize;
                    let Some(&(i, seed)) = jobs.get(j) else { break };
                    let r =
                        run_blocking(selected[i], &variant, seed + seed_base).unwrap_or_else(|e| {
                            eprintln!("{} seed {seed}: {e:#}", selected[i].name);
                            RunResult::default()
                        });
                    results.lock().unwrap()[j] = Some(r);
                }
            });
        }
    });
    let results: Vec<RunResult> = results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(Option::unwrap)
        .collect();

    println!("# adtp_lab variant={variant} seeds=1..={seeds} (real protocol stack, virtual time)");
    println!(
        "| scenario | done | goodput Mbps | bound Mbps | % of bound | p50 ms | p99 ms | p999 ms | delay floor ms | overhead | overhead floor | stall ms | recovery ms | retx | fec rec | y bps |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let mut json = String::from("[\n");
    for (i, sc) in selected.iter().enumerate() {
        let rs: Vec<&RunResult> = jobs
            .iter()
            .zip(&results)
            .filter(|(j, _)| j.0 == i)
            .map(|(_, r)| r)
            .collect();
        let b = scenario_bound(sc, seeds);
        let (b_good, b_over, b_delay) = (b.goodput_mbps, b.overhead, b.delay_ms);
        let dom = dominant(&sc.workloads);
        let is_bulk_dom = matches!(sc.workloads[dom].kind, Kind::Bulk { .. });
        let done = rs.iter().filter(|r| r.complete).count();
        let good = mean(rs.iter().map(|r| r.goodput_mbps));
        let p50 = mean(rs.iter().map(|r| r.wl[0].p50_ms));
        let p99 = mean(rs.iter().map(|r| r.wl[0].p99_ms));
        let p999 = mean(rs.iter().map(|r| r.wl[0].p999_ms));
        let over = mean(rs.iter().map(|r| r.overhead));
        let stall = mean(rs.iter().map(|r| r.stall_ms));
        let rec = mean(rs.iter().filter_map(|r| r.recovery_ms));
        let retx = mean(rs.iter().map(|r| r.retransmissions as f64));
        let frec = mean(rs.iter().map(|r| r.fec_recovered as f64));
        let ybps = mean(rs.iter().map(|r| r.final_redundancy_bps as f64));
        println!(
            "| {} | {done}/{} | {good:.3} | {b_good:.3} | {:.1} | {p50:.1} | {p99:.1} | {p999:.1} | {b_delay:.0} | {over:.3} | {b_over:.3} | {stall:.0} | {} | {retx:.0} | {frec:.0} | {ybps:.0} |",
            sc.name,
            rs.len(),
            100.0 * good / b_good,
            if rec.is_finite() {
                format!("{rec:.0}")
            } else {
                "-".into()
            },
        );
        let per_seed: Vec<String> = rs
            .iter()
            .map(|r| {
                let wl: Vec<String> = r
                    .wl
                    .iter()
                    .map(|w| {
                        format!(
                            "{{\"delivered\":{},\"offered\":{},\"p50_ms\":{},\"p99_ms\":{},\"p999_ms\":{},\"mean_ms\":{},\"max_ms\":{}}}",
                            w.delivered_bytes, w.offered_bytes, json_f(w.p50_ms), json_f(w.p99_ms), json_f(w.p999_ms), json_f(w.mean_ms), json_f(w.max_ms)
                        )
                    })
                    .collect();
                let pcg: Vec<String> = r.per_conn_goodput_mbps.iter().map(|g| json_f(*g)).collect();
                format!(
                    "{{\"complete\":{},\"goodput_mbps\":{},\"bound_goodput_mbps\":{},\"overhead\":{},\"stall_ms\":{},\"recovery_ms\":{},\"wire_pkts\":{},\"wire_lost\":{},\"queue_drops\":{},\"q_mean_ms\":{},\"q_p95_ms\":{},\"jain\":{},\"min_max_ratio\":{},\"per_conn_goodput_mbps\":[{}],\"retx\":{},\"fec_recovered\":{},\"y_bps\":{},\"workloads\":[{}]}}",
                    r.complete, json_f(r.goodput_mbps), json_f(r.bound_goodput_mbps), json_f(r.overhead), json_f(r.stall_ms),
                    r.recovery_ms.map_or("null".into(), json_f), r.wire_pkts, r.wire_lost, r.queue_drops,
                    json_f(r.q_mean_ms), json_f(r.q_p95_ms),
                    r.jain.map_or("null".into(), json_f), r.min_max_ratio.map_or("null".into(), json_f),
                    pcg.join(","),
                    r.retransmissions, r.fec_recovered, r.final_redundancy_bps, wl.join(",")
                )
            })
            .collect();
        json.push_str(&format!(
            "  {{\"scenario\":\"{}\",\"group\":\"{}\",\"variant\":\"{variant}\",\"conns\":{},\"is_bulk_dominant\":{},\"bound_goodput_mbps\":{},\"bound_overhead\":{},\"bound_delay_ms\":{},\"seeds\":[{}]}}{}\n",
            sc.name, sc.group, sc.conns, is_bulk_dom, json_f(b_good), json_f(b_over), json_f(b_delay), per_seed.join(","),
            if i + 1 < selected.len() { "," } else { "" }
        ));
    }
    json.push_str("]\n");
    if let Some(path) = arg("--json") {
        std::fs::write(&path, json)?;
        eprintln!("wrote {path}");
    }
    Ok(())
}
