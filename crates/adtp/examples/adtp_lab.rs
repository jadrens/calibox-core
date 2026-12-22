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
        let pi_bad = if self.ge_p > 0.0 { self.ge_p / (self.ge_p + self.ge_r) } else { 0.0 };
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
        let pipe = Arc::new(Self { heap: Mutex::new(BinaryHeap::new()), notify: Notify::new() });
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

struct DirState {
    rng: Rng,
    bad: bool,
    busy_until: Instant,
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
    cnt: Arc<Counters>,
}

impl LabCarrier {
    /// Returns `(client, server, uplink counters, downlink counters)`.
    fn pair(
        ca: SocketAddr,
        sa: SocketAddr,
        up: Schedule,
        down: Schedule,
        seed: u64,
        epoch: Instant,
    ) -> (Arc<Self>, Arc<Self>, Arc<Counters>, Arc<Counters>) {
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let mk = |local, sched, tx, rx, seed: u64| {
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
                    busy_until: epoch,
                    last_deliver: epoch,
                    seq: 0,
                }),
                cnt: cnt.clone(),
            });
            (c, cnt)
        };
        let (c, up_cnt) = mk(ca, up, c2s_tx, s2c_rx, seed.wrapping_mul(0x1000_0001).wrapping_add(1));
        let (s, down_cnt) = mk(sa, down, s2c_tx, c2s_rx, seed.wrapping_mul(0x1000_0001).wrapping_add(2));
        (c, s, up_cnt, down_cnt)
    }
}

impl PacketCarrier for LabCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        link_mtu.saturating_sub(if is_ipv6 { 48 } else { 28 }).max(128)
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
        // Bottleneck: FIFO drop-tail queue drained at `rate_bps`.
        let byte_rate = l.rate_bps / 8.0;
        let backlog_s = st.busy_until.saturating_duration_since(now).as_secs_f64();
        if backlog_s * 1e3 > l.queue_ms {
            self.cnt.queue_drops.fetch_add(1, Ordering::Relaxed);
            return Box::pin(async { Ok(()) });
        }
        let depart = now.max(st.busy_until) + Duration::from_secs_f64(len as f64 / byte_rate);
        st.busy_until = depart;
        // Wire loss happens after the bottleneck (a lost packet still consumed link time).
        if !is_long {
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
        if !is_long && l.reorder > 0.0 && st.rng.next_f64() < l.reorder {
            at += Duration::from_secs_f64(l.reorder_ms / 1e3);
        }
        drop(st);
        let notify = {
            let mut h = self.pipe.heap.lock().unwrap();
            let earlier = h.peek().is_none_or(|Reverse(top)| at < top.at);
            h.push(Reverse(Scheduled { at, seq, data: packet.to_vec(), src: self.local }));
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
    Interactive { msg: usize, interval_ms: f64, secs: f64 },
    /// `count` streams with exponential inter-arrivals (mean `gap_ms`), one `bytes` message each.
    Flows { count: usize, bytes: usize, gap_ms: f64 },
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
            Kind::Interactive { msg, interval_ms, secs } => (secs * 1e3 / interval_ms) as usize * msg,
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

async fn send_msg(s: &mut AdtpStream, epoch: Instant, len: usize, scratch: &mut Vec<u8>) -> io::Result<()> {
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
        Kind::Interactive { msg, interval_ms, secs } => {
            let n = (secs * 1e3 / interval_ms) as usize;
            let start = Instant::now();
            for i in 0..n {
                tokio::time::sleep_until(start + Duration::from_secs_f64(i as f64 * interval_ms / 1e3)).await;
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
}

const MB: usize = 1_000_000;

fn bulk(bytes: usize) -> Workload {
    Workload { kind: Kind::Bulk { bytes, msg: 1200 }, down: false }
}
fn bulk_down(bytes: usize) -> Workload {
    Workload { kind: Kind::Bulk { bytes, msg: 1200 }, down: true }
}
fn interactive(secs: f64) -> Workload {
    Workload { kind: Kind::Interactive { msg: 200, interval_ms: 20.0, secs }, down: false }
}
fn flows(count: usize, bytes: usize) -> Workload {
    Workload { kind: Kind::Flows { count, bytes, gap_ms: 100.0 }, down: false }
}

fn scenarios() -> Vec<Scenario> {
    let sym = |name, group, l: Link, w: Vec<Workload>| Scenario {
        name,
        group,
        up: vec![(0.0, l)],
        down: vec![(0.0, l)],
        workloads: w,
        recover_from: None,
        limit_s: 180.0,
    };
    let base = Link::new(20.0, 20.0);
    let mut v = vec![
        // --- clean reference ---
        sym("clean-bulk", "clean", base, vec![bulk(8 * MB)]),
        sym("clean-interactive", "clean", base, vec![interactive(20.0)]),
        // --- random loss ---
        sym("rand1-bulk", "random-loss", base.loss(0.01), vec![bulk(8 * MB)]),
        sym("rand5-bulk", "random-loss", base.loss(0.05), vec![bulk(8 * MB)]),
        sym("rand15-bulk", "random-loss", base.loss(0.15), vec![bulk(6 * MB)]),
        sym("rand30-bulk", "random-loss", base.loss(0.30), vec![bulk(4 * MB)]),
        sym("rand2-interactive", "random-loss", base.loss(0.02), vec![interactive(30.0)]),
        sym("rand10-interactive", "random-loss", base.loss(0.10), vec![interactive(30.0)]),
        // --- Gilbert-Elliott burst loss (stationary loss = p/(p+r), mean burst = 1/r) ---
        sym("ge-short-bulk", "burst-loss", base.ge(0.01, 0.5), vec![bulk(8 * MB)]),
        sym("ge-long-bulk", "burst-loss", base.ge(0.005, 0.1), vec![bulk(8 * MB)]),
        sym("ge-heavy-bulk", "burst-loss", base.ge(0.03, 0.2), vec![bulk(6 * MB)]),
        sym("ge-short-interactive", "burst-loss", base.ge(0.01, 0.5), vec![interactive(30.0)]),
        sym("ge-long-interactive", "burst-loss", base.ge(0.005, 0.1), vec![interactive(30.0)]),
        // --- high RTT ---
        sym("rtt300-clean-bulk", "high-rtt", Link::new(20.0, 150.0), vec![bulk(8 * MB)]),
        sym("rtt300-rand3-bulk", "high-rtt", Link::new(20.0, 150.0).loss(0.03), vec![bulk(8 * MB)]),
        sym("rtt600-rand2-bulk", "high-rtt", Link::new(10.0, 300.0).loss(0.02), vec![bulk(4 * MB)]),
        sym("rtt600-rand2-interactive", "high-rtt", Link::new(10.0, 300.0).loss(0.02), vec![interactive(30.0)]),
        // --- jitter and reordering ---
        sym("jitter30-bulk", "jitter-reorder", base.jitter(30.0), vec![bulk(8 * MB)]),
        sym("reorder5-bulk", "jitter-reorder", base.reorder(0.05, 15.0), vec![bulk(8 * MB)]),
        sym("jitter-reorder-rand2-bulk", "jitter-reorder", base.jitter(20.0).reorder(0.03, 15.0).loss(0.02), vec![bulk(8 * MB)]),
        sym("jitter-reorder-interactive", "jitter-reorder", base.jitter(20.0).reorder(0.03, 15.0), vec![interactive(30.0)]),
        // --- bandwidth limited ---
        sym("bw2-bulk", "bandwidth", Link::new(2.0, 20.0), vec![bulk(2 * MB)]),
        sym("bw2-shallow-queue-bulk", "bandwidth", Link::new(2.0, 20.0).queue(20.0), vec![bulk(2 * MB)]),
        sym("bw100-bulk", "bandwidth", Link::new(100.0, 10.0), vec![bulk(32 * MB)]),
        sym("bw5-rand3-bulk", "bandwidth", Link::new(5.0, 20.0).loss(0.03), vec![bulk(4 * MB)]),
        // --- small / large flows ---
        sym("flows-20k-clean", "flow-size", base, vec![flows(60, 20_000)]),
        sym("flows-20k-rand5", "flow-size", base.loss(0.05), vec![flows(60, 20_000)]),
        sym("flows-2k-ge", "flow-size", base.ge(0.01, 0.3), vec![flows(100, 2_000)]),
        sym("large-32m-rand2", "flow-size", Link::new(50.0, 20.0).loss(0.02), vec![bulk(32 * MB)]),
        // --- combinations ---
        sym("mix-interactive+bulk-rand3", "combo", base.loss(0.03), vec![interactive(20.0), bulk(8 * MB)]),
        sym("mix-interactive+bulk-ge", "combo", base.ge(0.01, 0.3), vec![interactive(20.0), bulk(8 * MB)]),
        sym("combo-rtt200-ge-jitter-bw5", "combo", Link::new(5.0, 100.0).ge(0.01, 0.3).jitter(20.0), vec![bulk(4 * MB)]),
        sym("combo-lossy-wifi-interactive", "combo", Link::new(10.0, 15.0).ge(0.02, 0.25).jitter(25.0).reorder(0.02, 10.0).loss(0.01), vec![interactive(30.0)]),
    ];
    // --- bandwidth step changes ---
    let step = |name, a: Link, b: Link, c: Link, w| Scenario {
        name,
        group: "bandwidth-change",
        up: vec![(0.0, a), (4.0, b), (10.0, c)],
        down: vec![(0.0, a), (4.0, b), (10.0, c)],
        workloads: w,
        recover_from: None,
        limit_s: 180.0,
    };
    v.push(step("bw-drop-20-2-20-bulk", base, Link::new(2.0, 20.0), base, vec![bulk(12 * MB)]));
    v.push(step("bw-rise-2-20-bulk", Link::new(2.0, 20.0), base, base, vec![bulk(12 * MB)]));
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
        limit_s: 180.0,
    });
    v.push(Scenario {
        name: "loss-onset-clean-rand10-interactive",
        group: "loss-change",
        up: vec![(0.0, base), (5.0, base.loss(0.10)), (20.0, base)],
        down: vec![(0.0, base), (5.0, base.loss(0.10)), (20.0, base)],
        workloads: vec![interactive(30.0)],
        recover_from: None,
        limit_s: 180.0,
    });
    // --- outage and recovery ---
    let outage = |name, l: Link, dur: f64, w| Scenario {
        name,
        group: "outage",
        up: vec![(0.0, l), (3.0, l.down()), (3.0 + dur, l)],
        down: vec![(0.0, l), (3.0, l.down()), (3.0 + dur, l)],
        workloads: w,
        recover_from: Some(3.0 + dur),
        limit_s: 180.0,
    };
    v.push(outage("outage-0.5s-bulk", base, 0.5, vec![bulk(12 * MB)]));
    v.push(outage("outage-3s-bulk", base, 3.0, vec![bulk(12 * MB)]));
    v.push(outage("outage-1s-interactive", base, 1.0, vec![interactive(15.0)]));
    v.push(outage("outage-3s-rand2-interactive", base.loss(0.02), 3.0, vec![interactive(15.0)]));
    // --- asymmetric up/down ---
    let asym = |name, up: Link, down: Link, w| Scenario {
        name,
        group: "asymmetric",
        up: vec![(0.0, up)],
        down: vec![(0.0, down)],
        workloads: w,
        recover_from: None,
        limit_s: 180.0,
    };
    v.push(asym("asym-down50-up1-download", Link::new(1.0, 20.0), Link::new(50.0, 20.0), vec![bulk_down(16 * MB)]));
    v.push(asym(
        "asym-down50-up1-lossy-ack-download",
        Link::new(1.0, 20.0).loss(0.10),
        Link::new(50.0, 20.0).loss(0.01),
        vec![bulk_down(16 * MB)],
    ));
    v.push(asym("asym-up1-rand3-upload", Link::new(1.0, 20.0).loss(0.03), Link::new(50.0, 20.0), vec![bulk(MB)]));
    v.push(asym(
        "asym-duplex-up2-down20-ge",
        Link::new(2.0, 30.0).ge(0.01, 0.3),
        Link::new(20.0, 30.0).ge(0.01, 0.3),
        vec![interactive(20.0), bulk_down(8 * MB)],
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

const VARIANTS: &[&str] = &["default", "fec-dial-50", "fec-dial+50", "fec-fixed20", "retx-bbr3", "retx-auto"];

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
    let dt = 1e-3;
    let arrive = |t: f64| -> f64 {
        wl.iter()
            .zip(&starts)
            .map(|((_, w), st)| match w.kind {
                Kind::Bulk { .. } => w.total_bytes() as f64,
                Kind::Interactive { msg, interval_ms, secs } => {
                    let n = (secs * 1e3 / interval_ms) as usize;
                    ((t * 1e3 / interval_ms).floor() as usize + 1).min(n) as f64 * msg as f64
                }
                Kind::Flows { bytes, .. } => st.iter().filter(|a| **a <= t).count() as f64 * bytes as f64,
            })
            .sum()
    };
    let (mut served, mut wire, mut t) = (0.0f64, 0.0f64, 0.0f64);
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
    let d = sched.iter().map(|(_, l)| l.delay_ms).fold(f64::INFINITY, f64::min);
    Bound { goodput_mbps: total * 8.0 / (t + d / 1e3) / 1e6, overhead: wire / total, delay_ms: d }
}

/// Index of the workload with the most offered bytes.
fn dominant(wl: &[Workload]) -> usize {
    (0..wl.len()).max_by_key(|i| (wl[*i].total_bytes(), usize::MAX - *i)).unwrap()
}

/// Scenario bound, averaged over seeds (only flow arrival times depend on the seed).
fn scenario_bound(sc: &Scenario, seeds: u64) -> Bound {
    // Goodput bound: the dominant workload alone on its direction (other traffic can only make
    // it slower). Overhead bound: all workloads, weighted by bytes.
    let dom = dominant(&sc.workloads);
    let dw = sc.workloads[dom];
    let split = |down: bool| -> Vec<(usize, Workload)> {
        sc.workloads.iter().copied().enumerate().filter(|(_, w)| w.down == down).collect()
    };
    let (up_wl, down_wl) = (split(false), split(true));
    let bytes = |w: &[(usize, Workload)]| w.iter().map(|(_, w)| w.total_bytes() as f64).sum::<f64>();
    let total = bytes(&up_wl) + bytes(&down_wl);
    let mut acc = Bound::default();
    for seed in 1..=seeds {
        let (bu, bd) = (fluid_bound(&sc.up, &up_wl, seed), fluid_bound(&sc.down, &down_wl, seed));
        let b = fluid_bound(if dw.down { &sc.down } else { &sc.up }, &[(dom, dw)], seed);
        acc.goodput_mbps += b.goodput_mbps / seeds as f64;
        acc.overhead += (bu.overhead * bytes(&up_wl) + bd.overhead * bytes(&down_wl)) / total / seeds as f64;
        acc.delay_ms = if sc.workloads[0].down { bd.delay_ms } else { bu.delay_ms };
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
    let ca: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let sa: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let (cc, scar, up_cnt, down_cnt) = LabCarrier::pair(ca, sa, sc.up.clone(), sc.down.clone(), seed, epoch);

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

    let samples: Vec<Samples> = sc.workloads.iter().map(|_| Samples::default()).collect();
    let listener = AdtpListener::with_carrier(srv_cfg, scar)?;
    let pool = AdtpClientPool::with_carrier(cli_cfg, cc)?;

    // Server: every stream starts with a 1-byte workload index; uplink workloads are drained,
    // downlink workloads are generated here.
    let wls = sc.workloads.clone();
    let srv_samples = samples.clone();
    let srv = tokio::spawn(async move {
        let conn = listener.accept().await?;
        let mut tasks = Vec::new();
        while let Ok(mut s) = conn.accept_stream().await {
            let wls = wls.clone();
            let srv_samples = srv_samples.clone();
            tasks.push(tokio::spawn(async move {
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
            }));
        }
        anyhow::Ok(conn.stats())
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
                let Ok(mut s) = conn.open_stream().await else { return };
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
    };
    let cli_stats = conn.stats();
    for t in &tasks {
        t.abort();
    }
    conn.close(0, "lab done");
    let srv_stats = tokio::time::timeout(Duration::from_secs(5), srv).await.ok().and_then(|r| r.ok()).and_then(|r| r.ok());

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
        let last = if complete { s.iter().map(|x| x.1).fold(0.0, f64::max) } else { sc.limit_s };
        if bytes > 0 { bytes as f64 * 8.0 / (last - first) / 1e6 } else { 0.0 }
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
    let overhead = if data_useful > 0 { data_wire as f64 / data_useful as f64 } else { f64::NAN };

    // Recovery time after an outage ends at t_e, on the primary workload:
    //  - interactive: until a message sent after t_e is delivered with a delay back within
    //    max(2 x pre-outage median, median + 20 ms) ("delay back to normal");
    //  - bulk / flows: until the receiver delivers the next message ("delivery resumes").
    let recovery_ms = sc.recover_from.map(|t_e| {
        let s = samples[0].lock().unwrap();
        let t_out = sc.up.iter().find(|(_, l)| l.outage).map_or(t_e, |(t, _)| *t);
        let mut pre: Vec<f64> = s.iter().filter(|x| x.1 < t_out).map(|x| x.1 - x.0).collect();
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
    let snd = if sc.workloads[0].down { srv_stats.clone().unwrap_or_default() } else { cli_stats.clone() };
    let rcv = if sc.workloads[0].down { cli_stats } else { srv_stats.unwrap_or_default() };
    Ok(RunResult {
        complete,
        goodput_mbps,
        overhead,
        stall_ms,
        recovery_ms,
        wl,
        wire_pkts: up_cnt.wire_pkts.load(Ordering::Relaxed) + down_cnt.wire_pkts.load(Ordering::Relaxed),
        wire_lost: up_cnt.lost.load(Ordering::Relaxed) + down_cnt.lost.load(Ordering::Relaxed),
        queue_drops: up_cnt.queue_drops.load(Ordering::Relaxed) + down_cnt.queue_drops.load(Ordering::Relaxed),
        retransmissions: snd.retransmissions,
        fec_recovered: rcv.fec_recovered,
        final_redundancy_bps: snd.fec_redundancy_bps,
    })
}

fn run_blocking(sc: &Scenario, variant: &str, seed: u64) -> Result<RunResult> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build()?;
    rt.block_on(run_once(sc, variant, seed))
}

fn mean(xs: impl Iterator<Item = f64>) -> f64 {
    let v: Vec<f64> = xs.filter(|x| x.is_finite()).collect();
    if v.is_empty() { f64::NAN } else { v.iter().sum::<f64>() / v.len() as f64 }
}

fn json_f(x: f64) -> String {
    if x.is_finite() { format!("{x:.4}") } else { "null".into() }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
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
    let selected: Vec<&Scenario> =
        all.iter().filter(|s| filter.as_ref().is_none_or(|f| s.name.contains(f.as_str()) || s.group == f)).collect();

    // Scenarios are independent single-threaded virtual-time runs: fan out over OS threads.
    let jobs: Vec<(usize, u64)> = (0..selected.len()).flat_map(|i| (1..=seeds).map(move |s| (i, s))).collect();
    let next = AtomicU64::new(0);
    let results: Mutex<Vec<Option<RunResult>>> = Mutex::new(vec![None; jobs.len()]);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let j = next.fetch_add(1, Ordering::Relaxed) as usize;
                let Some(&(i, seed)) = jobs.get(j) else { break };
                let r = run_blocking(selected[i], &variant, seed).unwrap_or_else(|e| {
                    eprintln!("{} seed {seed}: {e:#}", selected[i].name);
                    RunResult::default()
                });
                results.lock().unwrap()[j] = Some(r);
            });
        }
    });
    let results: Vec<RunResult> = results.into_inner().unwrap().into_iter().map(Option::unwrap).collect();

    println!("# adtp_lab variant={variant} seeds=1..={seeds} (real protocol stack, virtual time)");
    println!(
        "| scenario | done | goodput Mbps | bound Mbps | % of bound | p50 ms | p99 ms | p999 ms | delay floor ms | overhead | overhead floor | stall ms | recovery ms | retx | fec rec | y bps |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let mut json = String::from("[\n");
    for (i, sc) in selected.iter().enumerate() {
        let rs: Vec<&RunResult> = jobs.iter().zip(&results).filter(|(j, _)| j.0 == i).map(|(_, r)| r).collect();
        let b = scenario_bound(sc, seeds);
        let (b_good, b_over, b_delay) = (b.goodput_mbps, b.overhead, b.delay_ms);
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
            if rec.is_finite() { format!("{rec:.0}") } else { "-".into() },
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
                format!(
                    "{{\"complete\":{},\"goodput_mbps\":{},\"overhead\":{},\"stall_ms\":{},\"recovery_ms\":{},\"wire_pkts\":{},\"wire_lost\":{},\"queue_drops\":{},\"retx\":{},\"fec_recovered\":{},\"y_bps\":{},\"workloads\":[{}]}}",
                    r.complete, json_f(r.goodput_mbps), json_f(r.overhead), json_f(r.stall_ms),
                    r.recovery_ms.map_or("null".into(), json_f), r.wire_pkts, r.wire_lost, r.queue_drops,
                    r.retransmissions, r.fec_recovered, r.final_redundancy_bps, wl.join(",")
                )
            })
            .collect();
        json.push_str(&format!(
            "  {{\"scenario\":\"{}\",\"group\":\"{}\",\"variant\":\"{variant}\",\"bound_goodput_mbps\":{},\"bound_overhead\":{},\"bound_delay_ms\":{},\"seeds\":[{}]}}{}\n",
            sc.name, sc.group, json_f(b_good), json_f(b_over), json_f(b_delay), per_seed.join(","),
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
