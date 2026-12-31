// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Connection driver loop, flow control, stripe scheduling, and statistics.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

use crate::cc;
use crate::fec::{self, Repair};

use super::datagram::{DATAGRAM_MAX_AGE, DATAGRAM_OVERHEAD, MAX_DATAGRAMS_OUT, OutDatagram};
use super::stream::{
    DEFAULT_CONN_WINDOW, DEFAULT_STREAM_WINDOW, StreamError, StreamInner, TsubasaStream,
    WINDOW_STEP,
};
use crate::crypto::{CAP_312, CAP_ALL_STRIPES, CAP_DATAGRAM_STRIPES, Session};

use super::stripe::{
    BULK, LossShare, MARK_DELAY, MAX_RECV_SETS, MAX_STRIPE_SPAN, Odds, REPAIR_HEADER, REPORT_MOST,
    REPORT_REPEAT, Rebuild, RecvSet, RecvStore, STRIPE_MAX, STRIPE_MIN, STRIPE_QUIET, SURE,
    SentFrame, Stripe, StripeMember,
};
use super::tally::{
    Arrivals, FarState, HeldStripe, MAX_STRIPES_NAMED, SHORT_ROOM, STRIPES_NAMED, TALLY_ROOM,
    Tally, WHOLE_ROOM, append_tally,
};
use super::wire::{
    F_ACK_FREQ, F_DATAGRAM, F_GONE, F_MAX_DATA, F_MEMBER, F_OPEN, F_PING, F_REPAIR, F_RESET,
    F_STREAM, F_TALLY, F_WINDOWS, Frame, MEMBER_ROOM, STREAM_FRAME_OVERHEAD, append_ack_freq,
    append_datagram, append_max_data, append_member, append_open, append_repair,
    append_report_part, append_reset, append_stream_header, append_windows, is_report,
    parse_packet, put_uv, uv_len,
};

pub type SendFn = Arc<dyn Fn(&[u8], bool) -> Result<()> + Send + Sync>;
pub type MaxPacketFn = Arc<dyn Fn() -> usize + Send + Sync>;
pub type PathFn = Arc<dyn Fn() -> Arc<cc::Estimator> + Send + Sync>;
pub type ReportingFn = Arc<dyn Fn(bool) + Send + Sync>;
pub type ReserveFn = Arc<dyn Fn(usize) -> Instant + Send + Sync>;

const ACK_EVERY: usize = 8;
const IN_TURN: usize = 64;
/// Buffers that wait in the inbox for packets to come.
const INBOX_SPARE: usize = 2 * IN_TURN;
const MAX_PTO_PROBES: usize = 2;
const RESET_STOPPED: u8 = 4;
const MAX_SHORT_BURST: usize = 256 << 10;
const PACING_QUANTUM: Duration = Duration::from_millis(1);
const MIN_PACKET_BYTES: usize = 256;
const NO_PACKET_POLL: Duration = Duration::from_millis(20);
const DEFAULT_SEND_BUFFER: usize = 8 << 20;
/// The least of the send buffer that a stream with something to send may use.
const LEAST_SEND_SHARE: usize = 32 << 10;
const KEPT_GONE: usize = 1024;
/// A stripe that takes more bytes of field arithmetic than this to rebuild (a millisecond of a small
/// processor) is rebuilt beside the driver.
const REBUILD_ASIDE: usize = 1 << 20;
const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(5);
const DEFAULT_MAX_STREAMS: usize = 1024;
const ACCEPT_QUEUE_CAP: usize = 64;

/// What the peer reads of a report beyond the first release's. It may change with the session.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerReads {
    /// One that names more than `STRIPES_NAMED` stripes.
    pub all_stripes: bool,
    /// How likely a packet is lost after one that was.
    pub lost_again: bool,
}

impl PeerReads {
    pub fn of(session: &Session) -> Self {
        let caps = session.peer_caps();
        let has = |cap| caps & cap == cap;
        Self {
            all_stripes: has(CAP_312) || has(CAP_ALL_STRIPES),
            lost_again: has(CAP_312) || has(CAP_ALL_STRIPES | CAP_DATAGRAM_STRIPES),
        }
    }
}

pub type PeerReadsFn = Arc<dyn Fn() -> PeerReads + Send + Sync>;

/// Configuration for one end of a [`StreamConn`].
pub struct Config {
    pub client: bool,
    pub send: SendFn,
    pub overhead: usize,
    pub path: PathFn,
    pub reporting: Option<ReportingFn>,
    pub max_packet: MaxPacketFn,
    pub peer_reads: PeerReadsFn,
    /// The receive window that a stream begins with. If zero, a quarter of `conn_window`, and it
    /// grows to a half for a reader that keeps up.
    pub stream_window: u64,
    pub conn_window: u64,
    pub send_buffer: usize,
    pub max_ack_delay: Duration,
    pub max_streams: usize,
    pub reserve: Option<ReserveFn>,
    pub tail_repair: bool,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub resume: Option<cc::Resume>,
}

impl Config {
    fn apply_defaults(&mut self) {
        if self.conn_window == 0 {
            self.conn_window = DEFAULT_CONN_WINDOW;
        }
        if self.stream_window == 0 {
            self.stream_window = self.conn_window / 4;
        }
        if self.send_buffer == 0 {
            self.send_buffer = DEFAULT_SEND_BUFFER;
        }
        if self.max_ack_delay.is_zero() {
            self.max_ack_delay = DEFAULT_MAX_ACK_DELAY;
        }
        if self.max_streams == 0 {
            self.max_streams = DEFAULT_MAX_STREAMS;
        }
    }
}

/// Snapshot of connection metrics and congestion-control state.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub srtt: Duration,
    pub min_rtt: Duration,
    pub bw: f64,
    pub window: usize,
    pub in_flight: usize,
    pub open_streams: usize,
    pub repairs_sent: u64,
    pub repaired: u64,
    pub rebuilt_packets: u64,
    pub bytes_rebuilt: u64,
    pub stripes_closed: u64,
    pub stripe_packets: u64,
    pub repairs_in: u64,
    pub repairs_late: u64,
    pub repairs_over: u64,
    pub lost: u64,
    pub ptos: u64,
    pub lateness: Duration,
    pub datagrams_sent: u64,
    pub datagrams_dropped: u64,
    pub datagrams_recv: u64,
    pub datagrams_overrun: u64,
    pub filled: bool,
    pub loss: f64,
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub packets_recv: u64,
    pub delivered_bytes: u64,
    pub mode: &'static str,
    pub pacing_rate: f64,
    pub loss_factor: f64,
    pub loss_below: f64,
    pub loss_at: f64,
    pub overdriven: bool,
    pub knee: f64,
    pub packet_loss: f64,
    pub resume: &'static str,
    pub keep: Duration,
    pub turns: [u64; 3],
}

struct GoneStream {
    at: Instant,
    high: u64,
    max: u64,
}

struct SharedState {
    streams: HashMap<u64, Arc<StreamInner>>,
    next_id: u64,
    closed: bool,
    dg_out: VecDeque<OutDatagram>,
    dg_sent: u64,
    dg_dropped: u64,
    snap: Stats,
    conn_consumed_base: u64,
    forgotten: HashMap<u64, GoneStream>,
    /// The numbers in `forgotten`, the oldest first.
    gone_order: VecDeque<u64>,
}

struct Inbox {
    q: VecDeque<Vec<u8>>,
    bytes: u64,
    /// Buffers for the next to come.
    spare: Vec<Vec<u8>>,
}

impl Inbox {
    fn new() -> Self {
        Self {
            q: VecDeque::new(),
            bytes: 0,
            spare: Vec::new(),
        }
    }

    fn put(&mut self, p: &[u8], limit: u64) -> bool {
        if self.bytes.saturating_add(p.len() as u64) > limit {
            return false;
        }
        self.bytes += p.len() as u64;
        let mut b = self.spare.pop().unwrap_or_default();
        b.clear();
        b.extend_from_slice(p);
        self.q.push_back(b);
        self.q.len() == 1
    }

    /// Fills up the buffers for what comes next.
    fn supply(&mut self, from: &mut Vec<Vec<u8>>) {
        while self.spare.len() < INBOX_SPARE
            && let Some(b) = from.pop()
        {
            self.spare.push(b);
        }
    }

    fn take_up_to(&mut self, out: &mut Vec<Vec<u8>>, max_n: usize) -> bool {
        let mut taken = 0usize;
        while taken < max_n {
            let Some(buf) = self.q.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(buf.len() as u64);
            out.push(buf);
            taken += 1;
        }
        !self.q.is_empty()
    }
}

struct CtrlFrame {
    typ: u8,
    id: u64,
    max: u64,
    off: u64,
    code: u8,
}

struct SentPacket {
    pn: u64,
    size: usize,
    mark: u64,
}

/// Multiplexed stripe-based reliable stream connection backed by a Tokio driver task.
pub struct StreamConn {
    cfg: Config,
    stream_top: u64,
    shared: Mutex<SharedState>,
    inbox: Mutex<Inbox>,
    inbox_notify: Notify,
    /// Stripes rebuilt beside the driver, for it to take.
    rebuilt: Mutex<Vec<Rebuild>>,
    wake_notify: Notify,
    ping_flag: AtomicBool,
    /// What is on its way will not arrive (`astray`).
    astray_flag: AtomicBool,
    closed_flag: AtomicBool,
    closed_notify: Notify,
    dg_wait: AtomicBool,
    loss_permille: AtomicU32,
    accept_rx: AsyncMutex<mpsc::Receiver<TsubasaStream>>,
    accept_tx: mpsc::Sender<TsubasaStream>,
}

impl StreamConn {
    /// Creates a new [`StreamConn`] and spawns its background Tokio driver task.
    pub fn new(mut cfg: Config) -> Arc<Self> {
        let grows = cfg.stream_window == 0;
        cfg.apply_defaults();
        let stream_top = if grows {
            cfg.conn_window / 2
        } else {
            cfg.stream_window
        };
        let next_id = if cfg.client { 1 } else { 2 };
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE_CAP);

        let conn = Arc::new(Self {
            cfg,
            stream_top,
            shared: Mutex::new(SharedState {
                streams: HashMap::new(),
                next_id,
                closed: false,
                dg_out: VecDeque::new(),
                dg_sent: 0,
                dg_dropped: 0,
                snap: Stats::default(),
                conn_consumed_base: 0,
                forgotten: HashMap::new(),
                gone_order: VecDeque::new(),
            }),
            inbox: Mutex::new(Inbox::new()),
            inbox_notify: Notify::new(),
            rebuilt: Mutex::new(Vec::new()),
            wake_notify: Notify::new(),
            ping_flag: AtomicBool::new(false),
            astray_flag: AtomicBool::new(false),
            closed_flag: AtomicBool::new(false),
            closed_notify: Notify::new(),
            dg_wait: AtomicBool::new(false),
            loss_permille: AtomicU32::new(0),
            accept_rx: AsyncMutex::new(accept_rx),
            accept_tx,
        });

        let driver_conn = Arc::clone(&conn);
        tokio::spawn(async move {
            run_driver(driver_conn).await;
        });
        conn
    }

    /// Enqueues an incoming packet for the driver task without blocking.
    pub fn receive(&self, pkt: &[u8]) {
        if self.closed_flag.load(Ordering::Acquire) {
            return;
        }
        let notify = self.inbox.lock().put(pkt, self.cfg.conn_window);
        if notify {
            self.inbox_notify.notify_one();
        }
    }

    /// Opens a new stream destined for `addr` (max 255 bytes).
    pub async fn open(self: &Arc<Self>, addr: String) -> Result<TsubasaStream> {
        if addr.len() > 255 {
            return Err(anyhow!("stream: address too long"));
        }
        let inner = {
            let mut sh = self.shared.lock();
            if sh.closed {
                return Err(anyhow!("stream: connection closed"));
            }
            let id = sh.next_id;
            sh.next_id += 2;
            let inner = Arc::new(StreamInner::new(
                id,
                true,
                addr.clone(),
                DEFAULT_STREAM_WINDOW,
                self.cfg.stream_window,
                self.stream_top,
                self.cfg.conn_window,
                self.cfg.send_buffer,
            ));
            sh.streams.insert(id, Arc::clone(&inner));
            inner
        };
        self.wake();
        Ok(TsubasaStream::new(Arc::clone(self), inner, addr))
    }

    /// Waits for the next stream opened by the peer.
    pub async fn accept(&self) -> Result<TsubasaStream> {
        let mut rx = self.accept_rx.lock().await;
        tokio::select! {
            maybe = rx.recv() => maybe.ok_or_else(|| anyhow!("stream: connection closed")),
            () = self.wait_closed() => Err(anyhow!("stream: connection closed")),
        }
    }

    /// Returns a snapshot of connection statistics.
    pub fn stats(&self) -> Stats {
        self.shared.lock().snap.clone()
    }

    /// Returns the latest published packet loss share `[0.0, 1.0]`.
    pub fn packet_loss(&self) -> f64 {
        self.loss_permille.load(Ordering::Relaxed) as f64 / 1000.0
    }

    /// Returns true if the connection has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    /// Waits until the connection is closed.
    pub async fn wait_closed(&self) {
        loop {
            let notified = self.closed_notify.notified();
            if self.closed_flag.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// Closes the connection and fails all open streams.
    pub fn close(&self) {
        if self.closed_flag.swap(true, Ordering::AcqRel) {
            return;
        }
        let streams: Vec<Arc<StreamInner>> = {
            let mut sh = self.shared.lock();
            sh.closed = true;
            sh.streams.values().cloned().collect()
        };
        self.closed_notify.notify_waiters();
        self.wake_notify.notify_one();
        for s in streams {
            s.fail(StreamError::Closed);
        }
    }

    /// Wakes the driver loop to re-check path state or pending work.
    pub fn wake(&self) {
        self.wake_notify.notify_one();
    }

    /// Requests a `PING` frame on the next turn.
    pub fn ping(&self) {
        self.ping_flag.store(true, Ordering::Release);
        self.wake_notify.notify_one();
    }

    /// Is `ping` where what this end has on its way will not arrive, as the path that it
    /// went by is gone: it is sent again at once.
    pub fn astray(&self) {
        self.astray_flag.store(true, Ordering::Release);
        self.ping();
    }

    /// Returns the maximum payload size allowed for a single datagram.
    pub fn max_datagram(&self) -> usize {
        (self.cfg.max_packet)().saturating_sub(DATAGRAM_OVERHEAD)
    }

    pub(crate) fn max_packet(&self) -> usize {
        (self.cfg.max_packet)()
    }

    pub(crate) fn enqueue_datagram(&self, stream_id: u64, data: Vec<u8>) -> io::Result<()> {
        {
            let mut sh = self.shared.lock();
            if sh.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream: connection closed",
                ));
            }
            if sh.dg_out.len() >= MAX_DATAGRAMS_OUT {
                sh.dg_out.pop_front();
                sh.dg_dropped += 1;
            }
            sh.dg_out.push_back(OutDatagram {
                stream_id,
                data,
                at: Instant::now(),
            });
            self.dg_wait.store(true, Ordering::Release);
        }
        self.wake();
        Ok(())
    }
}

struct Driver {
    conn: Arc<StreamConn>,

    pn: u64,
    unacked: VecDeque<SentPacket>,
    listed: usize,
    /// Nothing numbered below this is on its way any more (`flight_gone`).
    gone_below: u64,

    path: Arc<cc::Estimator>,
    pv: cc::View,
    fated: u64,
    lost_seen: u64,
    limited: bool,
    held_at: Option<Instant>,
    pto_count: u32,
    last_eliciting: Option<Instant>,
    probes_due: usize,
    next_send: Option<Instant>,

    elicited_no_ack: usize,
    ack_thresh: usize,
    ack_delay: Duration,
    peer_af_seq: u64,
    af_seq: u64,
    af_thresh: usize,
    af_delay: Duration,
    ack_due: Option<Instant>,
    ack_now: bool,

    conn_peer_max: u64,
    /// What each stream may hold unsent now.
    send_share: usize,
    peer_window: u64,
    conn_told: bool,
    windows_due: bool,
    conn_sent: u64,
    conn_recv_max: u64,
    conn_recvd: u64,
    conn_consumed: u64,
    ctrl: VecDeque<CtrlFrame>,

    last_recv: Instant,
    last_send_at: Option<Instant>,
    ping_due: bool,

    sent_bytes: u64,
    sent_packets: u64,
    packets_recv: u64,
    turns: [u64; 3],
    fed: Vec<Arc<StreamInner>>,
    freed: Vec<Vec<u8>>,
    spare: Vec<Vec<u8>>,
    spare_limit: usize,
    head_len: usize,

    odds: Odds,
    loss: LossShare,
    back: LossShare,
    dg_recv: u64,
    dg_overrun: u64,
    backlog: u64,
    burst_left: isize,
    burst_rate: f64,
    lost_count: u64,
    pto_total: u64,

    // Sender stripes (keyed by `first` for open/touched/supply)
    stripes: VecDeque<Stripe>,
    live: usize,
    open: Option<u64>,
    touched: VecDeque<u64>,
    supply: Vec<u64>,
    quiet_due: Option<Instant>,
    quiet_held: bool,
    quiet_done: bool,
    last_member: u64,
    peer_mark: u64,
    mark_due: Option<Instant>,
    repairs_sent: u64,
    repaired: u64,
    stripes_closed: u64,
    stripe_packets: u64,

    // Receiver stripes & account
    store: RecvStore,
    sets: Vec<RecvSet>,
    /// How many are being rebuilt beside the driver, and the stripes that wait for their turn.
    rebuilding: usize,
    rebuilds_at_once: usize,
    to_rebuild: VecDeque<u64>,
    arr: Arrivals,
    far: FarState,
    tell_whole: usize,
    /// The report just made names all the stripes it has room for, and when the last such went.
    telling_all: bool,
    told_all: Option<Instant>,
    news: bool,
    retell: usize,
    repeating: bool,
    rebuilt_packets: u64,
    bytes_rebuilt: u64,
    repairs_in: u64,
    repairs_late: u64,
    repairs_over: u64,
}

async fn run_driver(conn: Arc<StreamConn>) {
    let mut driver = Driver::new(Arc::clone(&conn));
    let mut inbox_batch = Vec::with_capacity(IN_TURN);
    let mut delay = driver.next_deadline(Instant::now());

    loop {
        if conn.closed_flag.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            () = conn.inbox_notify.notified() => {
                driver.turns[0] += 1;
                let now = Instant::now();
                inbox_batch.clear();
                let more = {
                    let mut inbox = conn.inbox.lock();
                    inbox.supply(&mut driver.spare);
                    inbox.take_up_to(&mut inbox_batch, IN_TURN)
                };
                if more {
                    conn.inbox_notify.notify_one();
                }
                for pkt in inbox_batch.drain(..) {
                    if let Some(returned) = driver.on_packet(pkt, now) {
                        driver.put_spare(returned);
                    }
                }
            }
            () = conn.wake_notify.notified() => {
                driver.turns[2] += 1;
                if conn.closed_flag.load(Ordering::Acquire) {
                    break;
                }
                if conn.ping_flag.swap(false, Ordering::AcqRel) {
                    driver.ping_due = true;
                }
            }
            () = tokio::time::sleep(delay) => {
                driver.turns[1] += 1;
            }
        }
        if conn.closed_flag.load(Ordering::Acquire) {
            break;
        }
        if conn.ping_flag.swap(false, Ordering::AcqRel) {
            driver.ping_due = true;
        }
        let now = Instant::now();
        driver.take_rebuilt(now);
        driver.look();
        if conn.astray_flag.swap(false, Ordering::AcqRel) {
            driver.flight_gone(now);
        }
        driver.on_timers(now);
        if conn.closed_flag.load(Ordering::Acquire) {
            break;
        }
        driver.send_all(now);
        driver.reap();
        driver.publish();
        if driver.live == 0 && driver.store.slots.is_empty() {
            driver.spare.clear();
        }
        delay = driver.next_deadline(Instant::now());
    }
}

impl Driver {
    fn new(conn: Arc<StreamConn>) -> Self {
        let path = (conn.cfg.path)();
        let pv = path.view();
        let fated = pv.fated;
        let lost_seen = pv.lost;
        let mut loss = LossShare::new();
        if let Some(r) = &conn.cfg.resume {
            path.resume(cc::Resume {
                bandwidth: r.bandwidth,
                min_rtt: r.min_rtt,
                loss: r.loss,
                seen: r.seen,
            });
            loss.remember(r.seen.max(r.loss));
        }
        let windows_due = conn.cfg.stream_window != DEFAULT_STREAM_WINDOW
            || conn.cfg.conn_window != DEFAULT_CONN_WINDOW;
        let spare_limit = ((conn.cfg.conn_window / (8 * 1400)) as usize).max(64);
        let ack_delay = conn.cfg.max_ack_delay;
        let conn_recv_max = conn.cfg.conn_window;
        let send_share = conn.cfg.send_buffer;
        Self {
            conn,
            pn: 0,
            unacked: VecDeque::new(),
            listed: 0,
            gone_below: 0,
            path,
            pv,
            fated,
            lost_seen,
            limited: false,
            held_at: None,
            pto_count: 0,
            last_eliciting: None,
            probes_due: 0,
            next_send: None,
            elicited_no_ack: 0,
            ack_thresh: ACK_EVERY,
            ack_delay,
            peer_af_seq: 0,
            af_seq: 0,
            af_thresh: 0,
            af_delay: Duration::ZERO,
            ack_due: None,
            ack_now: false,
            conn_peer_max: DEFAULT_CONN_WINDOW,
            send_share,
            peer_window: DEFAULT_STREAM_WINDOW,
            conn_told: false,
            windows_due,
            conn_sent: 0,
            conn_recv_max,
            conn_recvd: 0,
            conn_consumed: 0,
            ctrl: VecDeque::new(),
            last_recv: Instant::now(),
            last_send_at: None,
            ping_due: false,
            sent_bytes: 0,
            sent_packets: 0,
            packets_recv: 0,
            turns: [0; 3],
            fed: Vec::new(),
            freed: Vec::new(),
            spare: Vec::new(),
            spare_limit,
            head_len: 0,
            odds: Odds::new(),
            loss,
            back: LossShare::new(),
            dg_recv: 0,
            dg_overrun: 0,
            backlog: 0,
            burst_left: 0,
            burst_rate: 0.0,
            lost_count: 0,
            pto_total: 0,
            stripes: VecDeque::new(),
            live: 0,
            open: None,
            touched: VecDeque::new(),
            supply: Vec::new(),
            quiet_due: None,
            quiet_held: false,
            quiet_done: false,
            last_member: 0,
            peer_mark: 0,
            mark_due: None,
            repairs_sent: 0,
            repaired: 0,
            stripes_closed: 0,
            stripe_packets: 0,
            store: RecvStore::new(),
            sets: Vec::new(),
            rebuilding: 0,
            rebuilds_at_once: std::thread::available_parallelism()
                .map_or(1, |n| (n.get() / 2).clamp(1, 3)),
            to_rebuild: VecDeque::new(),
            arr: Arrivals::new(),
            far: FarState::default(),
            tell_whole: 0,
            telling_all: false,
            told_all: None,
            news: false,
            retell: 0,
            repeating: false,
            rebuilt_packets: 0,
            bytes_rebuilt: 0,
            repairs_in: 0,
            repairs_late: 0,
            repairs_over: 0,
        }
    }

    fn get_spare(&mut self, cap: usize) -> Vec<u8> {
        while let Some(mut buf) = self.spare.pop() {
            if buf.capacity() >= cap {
                buf.clear();
                return buf;
            }
        }
        Vec::with_capacity(cap)
    }

    fn put_spare(&mut self, mut buf: Vec<u8>) {
        if self.spare.len() < self.spare_limit {
            buf.clear();
            self.spare.push(buf);
        }
    }

    fn reclaim(&mut self) {
        let freed = std::mem::take(&mut self.freed);
        for buf in freed {
            self.put_spare(buf);
        }
    }

    fn sizing_loss(&mut self) -> &LossShare {
        if self.loss.seen == 0 && self.arr.passed > 0 {
            self.back = LossShare::from_estimate(
                self.arr.gone as f64 / self.arr.passed as f64,
                self.arr.passed.min(super::stripe::LOSS_SPAN as u64) as usize,
            );
            &self.back
        } else {
            &self.loss
        }
    }

    fn rtt(&self) -> Duration {
        if self.pv.srtt > Duration::ZERO {
            self.pv.srtt
        } else {
            cc::INITIAL_RTT
        }
    }

    fn look(&mut self) {
        let p = (self.conn.cfg.path)();
        let v = p.view();
        if !Arc::ptr_eq(&p, &self.path) {
            self.path = p;
            self.fated = v.fated;
            self.lost_seen = v.lost;
            if v.loss_known && self.loss.seen == 0 {
                self.loss.remember(v.loss_below);
            }
        }
        if v.fated > self.fated {
            let delta_fated = v.fated - self.fated;
            let delta_lost = v.lost.saturating_sub(self.lost_seen).min(delta_fated);
            let (n, lost) = if delta_fated > usize::MAX as u64 {
                let s = 2 * crate::stream::stripe::LOSS_SPAN;
                let sl = ((delta_lost as u128 * s as u128) + (delta_fated as u128 / 2))
                    / (delta_fated as u128);
                (s, (sl as usize).min(s))
            } else {
                (delta_fated as usize, delta_lost as usize)
            };
            self.loss.fates(n, lost);
            self.lost_count = self.lost_count.saturating_add(delta_lost);
            self.fated = v.fated;
            self.lost_seen = v.lost;
        }
        if v.delivered > self.pv.delivered {
            self.pto_count = 0;
        }
        self.limited = v.limited_until > 0;
        self.pv = v;
    }

    fn publish(&self) {
        let v = &self.pv;
        let loss_val = if v.loss_known { v.loss_below } else { -1.0 };
        let mut st = Stats {
            srtt: v.srtt,
            min_rtt: v.min_rtt,
            bw: v.bandwidth,
            window: v.window,
            in_flight: v.in_flight,
            repairs_sent: self.repairs_sent,
            repaired: self.repaired,
            rebuilt_packets: self.rebuilt_packets,
            bytes_rebuilt: self.bytes_rebuilt,
            stripes_closed: self.stripes_closed,
            stripe_packets: self.stripe_packets,
            repairs_in: self.repairs_in,
            repairs_late: self.repairs_late,
            repairs_over: self.repairs_over,
            lost: self.lost_count,
            ptos: self.pto_total,
            lateness: self.arr.lateness(),
            filled: v.filled,
            loss: loss_val,
            datagrams_recv: self.dg_recv,
            datagrams_overrun: self.dg_overrun,
            packets_sent: self.sent_packets,
            bytes_sent: self.sent_bytes,
            packets_recv: self.packets_recv,
            delivered_bytes: v.delivered,
            mode: v.mode,
            pacing_rate: v.pacing,
            loss_factor: v.loss_factor,
            loss_below: v.loss_below,
            loss_at: v.loss_at,
            overdriven: v.overdriven,
            knee: v.knee,
            packet_loss: self.loss.share,
            resume: v.resume,
            keep: v.keep,
            turns: self.turns,
            ..Stats::default()
        };
        let pm = (self.loss.share.clamp(0.0, 1.0) * 1000.0) as u32;
        self.conn.loss_permille.store(pm, Ordering::Relaxed);
        let mut sh = self.conn.shared.lock();
        st.open_streams = sh.streams.len();
        st.datagrams_sent = sh.dg_sent;
        st.datagrams_dropped = sh.dg_dropped;
        sh.snap = st;
    }

    // ---- sender stripe helpers ----

    fn find_stripe(&self, first: u64) -> Option<usize> {
        self.stripes.binary_search_by_key(&first, |s| s.first).ok()
    }

    fn watermark(&mut self, pn: u64) -> u64 {
        while self.stripes.front().is_some_and(|s| s.done) {
            self.stripes.pop_front();
        }
        self.stripes.front().map_or(pn, |s| s.first)
    }

    fn mark_heard(&mut self, w: u64) {
        self.peer_mark = self.peer_mark.max(w);
    }

    fn mark_timer(&mut self, now: Instant) {
        if let Some(due) = self.mark_due
            && now >= due
        {
            self.mark_due = None;
            if self.live == 0 && self.peer_mark <= self.last_member {
                self.ping_due = true;
            }
        }
    }

    fn stripe_size(&self) -> usize {
        if self.pv.mss == 0 {
            return STRIPE_MIN;
        }
        (self.pv.bdp / self.pv.mss).clamp(STRIPE_MIN, STRIPE_MAX)
    }

    fn ahead_conf(&self) -> f64 {
        if self.limited { SURE } else { BULK }
    }

    fn stripe_for(&mut self, pn: u64, now: Instant) -> (Option<u64>, usize) {
        if let Some(open_first) = self.open
            && let Some(idx) = self.find_stripe(open_first)
        {
            let should_close = pn.saturating_sub(self.stripes[idx].first) >= MAX_STRIPE_SPAN
                || self.stripes[idx].members.len() >= STRIPE_MAX;
            if should_close {
                let conf = self.ahead_conf();
                self.stripe_close(open_first, now, conf);
            } else {
                return (Some(open_first), self.stripes[idx].members.len());
            }
        }
        (None, 0)
    }

    fn stripe_full(&mut self, now: Instant) {
        let Some(open_first) = self.open else {
            return;
        };
        let Some(idx) = self.find_stripe(open_first) else {
            self.open = None;
            return;
        };
        let s = &self.stripes[idx];
        let limit = self.stripe_size();
        if s.members.len() >= limit || (self.pn + 1).saturating_sub(s.first) >= MAX_STRIPE_SPAN {
            let conf = self.ahead_conf();
            self.stripe_close(open_first, now, conf);
        }
    }

    fn stripe_add(
        &mut self,
        open_first: Option<u64>,
        pn: u64,
        b: Vec<u8>,
        own: usize,
        must: bool,
        frames: Vec<SentFrame>,
    ) {
        let first = match open_first {
            Some(f) if self.find_stripe(f).is_some() => f,
            _ => {
                let s = Stripe::new(pn);
                self.stripes.push_back(s);
                self.open = Some(pn);
                self.live += 1;
                pn
            }
        };
        let idx = self.find_stripe(first).expect("stripe exists");
        let blen = b.len();
        let s = &mut self.stripes[idx];
        s.members.push(StripeMember {
            pn,
            b: Some(b),
            own,
            must,
            in_far: false,
            frames,
        });
        s.k = s.members.len();
        s.span = pn.saturating_sub(s.first);
        s.size += blen.saturating_sub(own);
        s.fly += 1;
        if must {
            s.must += 1;
        }
        if self.burst_left > 0 {
            s.burst_rate = self.burst_rate;
        }
        self.last_member = pn;
        self.quiet_due = None;
        self.quiet_done = false;
    }

    fn stripe_close(&mut self, first: u64, _now: Instant, conf: f64) {
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        if self.stripes[idx].closed {
            return;
        }
        self.stripes[idx].closed = true;
        self.stripes_closed += 1;
        self.stripe_packets += self.stripes[idx].members.len() as u64;
        if self.open == Some(first) {
            self.open = None;
        }
        if conf > 0.0 {
            self.stripe_ahead(first, conf);
        }
        self.touch(first);
    }

    fn stripe_ahead(&mut self, first: u64, conf: f64) {
        if !self.conn.cfg.tail_repair {
            return;
        }
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        if self.stripes[idx].done || self.stripes[idx].got == self.stripes[idx].k {
            return;
        }
        self.stripe_aim(first, conf, true);
    }

    fn stripe_aim(&mut self, first: u64, conf: f64, ahead: bool) {
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        let s = &mut self.stripes[idx];
        if conf > s.aim {
            s.aim = conf;
            s.ahead = s.ahead || ahead;
        } else if !ahead || s.ahead {
            return;
        } else {
            s.ahead = true;
        }
        self.stripe_queue(first);
    }

    fn stripe_queue(&mut self, first: u64) {
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        if self.stripes[idx].queued || self.stripes[idx].done {
            return;
        }
        self.stripes[idx].queued = true;
        let pos = self.supply.partition_point(|&f| f <= first);
        self.supply.insert(pos, first);
    }

    fn stripe_grants(&mut self, idx: usize, poke: isize, fly: usize) -> bool {
        if poke > 0 {
            return true;
        }
        let s = &self.stripes[idx];
        if s.aim > 0.0 && fly < 4 * s.members.len() + 8 {
            let srcs = if s.ahead { s.fly } else { 0 };
            let margin = s.tail || s.size <= super::stripe::SMALL;
            let aim = s.aim;
            let need = s.need();
            let loss_known = self.pv.loss_known;
            let loss_below = self.pv.loss_below;
            let mut p = self.sizing_loss().sized(margin);
            if aim < SURE && loss_known {
                p = p.min(loss_below);
            }
            if self.odds.covered(p, need, srcs, fly) < aim {
                return true;
            }
        }
        false
    }

    fn stripe_wants(&mut self, first: u64) -> bool {
        let Some(idx) = self.find_stripe(first) else {
            return false;
        };
        if self.stripes[idx].done {
            return false;
        }
        let poke = self.stripes[idx].poke as isize;
        let rep_fly = self.stripes[idx].rep_fly;
        if self.stripe_grants(idx, poke, rep_fly) {
            return true;
        }
        self.stripes[idx].aim = 0.0;
        self.stripes[idx].ahead = false;
        false
    }

    fn stripe_due(&mut self, idx: usize) -> usize {
        let together = fec::together().max(1);
        let poke = self.stripes[idx].poke as isize;
        let rep_fly = self.stripes[idx].rep_fly;
        let mut n = 1usize;
        while n < together && self.stripe_grants(idx, poke - n as isize, rep_fly + n) {
            n += 1;
        }
        n
    }

    fn touch(&mut self, first: u64) {
        if let Some(idx) = self.find_stripe(first) {
            let s = &mut self.stripes[idx];
            if !s.touched && !s.done {
                s.touched = true;
                self.touched.push_back(first);
            }
        }
    }

    fn stripes_review(&mut self, now: Instant) {
        while let Some(first) = self.touched.pop_front() {
            if let Some(idx) = self.find_stripe(first) {
                self.stripes[idx].touched = false;
                self.stripe_review(first, now);
            }
        }
    }

    fn stripe_review(&mut self, first: u64, now: Instant) {
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        if self.stripes[idx].done {
            return;
        }
        if self.stripes[idx].settled() {
            self.stripe_done(first);
            if self.live == 0 && self.peer_mark <= self.last_member {
                self.mark_due = Some(now + MARK_DELAY);
            }
            return;
        }
        if self.stripes[idx].must == 0 || self.stripes[idx].missing() == 0 {
            return;
        }
        if !self.stripes[idx].closed {
            self.stripe_close(first, now, 0.0);
        }
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        let need = self.stripes[idx].need();
        if need <= 0 {
            let s = &mut self.stripes[idx];
            if s.rep_fly == 0 && s.fly == 0 && s.aim == 0.0 && s.poke == 0 {
                s.poke = 1;
                self.stripe_queue(first);
            }
            return;
        }
        let conf = self.stripes[idx].sure();
        let aim = self.stripes[idx].aim;
        let rep_fly = self.stripes[idx].rep_fly;
        let p = self.sizing_loss().sized(false);
        if aim < conf && self.odds.covered(p, need, 0, rep_fly) < 1.0 - conf {
            self.stripe_aim(first, conf, false);
        }
    }

    fn stripe_done(&mut self, first: u64) {
        let Some(idx) = self.find_stripe(first) else {
            return;
        };
        let s = &mut self.stripes[idx];
        if s.done {
            return;
        }
        s.done = true;
        self.live = self.live.saturating_sub(1);
        s.aim = 0.0;
        s.poke = 0;
        s.free_buffers(&mut self.freed);
        s.members.clear();
        s.rep_pns.clear();
        s.block = None;
        s.ready.clear();
    }

    fn stripe_owing(&mut self) -> Option<u64> {
        while let Some(&first) = self.supply.first() {
            if self.stripe_wants(first) {
                return Some(first);
            }
            self.supply.remove(0);
            if let Some(idx) = self.find_stripe(first) {
                self.stripes[idx].queued = false;
            }
            self.touch(first);
        }
        None
    }

    fn stripe_probe(&mut self, now: Instant) -> Option<u64> {
        let target = self
            .stripes
            .iter()
            .find(|s| !s.done && s.must > 0 && s.got < s.k)
            .map(|s| s.first)?;
        let closed = self
            .find_stripe(target)
            .is_some_and(|i| self.stripes[i].closed);
        if !closed {
            self.stripe_close(target, now, 0.0);
        }
        let idx = self.find_stripe(target)?;
        if self.stripes[idx].poke == 0 {
            let p = self.sizing_loss().sized(true);
            let sure = self.stripes[idx].sure();
            let mut poke = 4usize;
            while poke < 16 && self.odds.covered(p, 2, 0, poke) < sure {
                poke += 1;
            }
            self.stripes[idx].poke = poke;
        }
        self.stripe_queue(target);
        Some(target)
    }

    fn quiet(&mut self, now: Instant, held: bool) {
        if self.quiet_done || self.stripes.is_empty() {
            return;
        }
        if self.quiet_due.is_none() {
            self.quiet_due = Some(now + STRIPE_QUIET);
            self.quiet_held = held;
        } else if !held {
            self.quiet_held = false;
        }
    }

    fn quiet_timer(&mut self, now: Instant) {
        let Some(due) = self.quiet_due else {
            return;
        };
        if now < due {
            return;
        }
        self.quiet_due = None;
        self.quiet_done = true;
        let open = self.open;
        if let Some(open_first) = open {
            self.stripe_close(open_first, now, 0.0);
        }
        if self.quiet_held {
            if let Some(open_first) = open {
                let conf = self.ahead_conf();
                self.stripe_ahead(open_first, conf);
                if let Some(idx) = self.find_stripe(open_first) {
                    self.stripes[idx].tail = true;
                }
            }
            return;
        }
        let candidates: Vec<(u64, f64)> = self
            .stripes
            .iter()
            .filter(|s| !s.done && s.closed)
            .map(|s| (s.first, s.sure()))
            .collect();
        for (first, sure) in candidates {
            self.stripe_ahead(first, sure);
            if let Some(idx) = self.find_stripe(first) {
                self.stripes[idx].tail = true;
            }
            self.touch(first);
        }
    }

    /// Gives up what is on its way: it is made good on the path that there is now.
    fn flight_gone(&mut self, now: Instant) {
        self.gone_below = self.pn + 1;
        self.pto_count = 0;
        if let Some(open) = self.open {
            self.stripe_close(open, now, 0.0);
        }
        let mut firsts = Vec::new();
        for s in self.stripes.iter_mut().filter(|s| !s.done) {
            s.fly = 0;
            s.rep_fly = 0;
            firsts.push(s.first);
        }
        for first in firsts {
            self.touch(first);
        }
        self.stripes_review(now);
    }

    /// The number below which the far end waits for nothing more.
    fn passed(&self) -> u64 {
        self.far.settled.max(self.gone_below)
    }

    // ---- tally handling ----

    fn recv_next(&mut self) -> u64 {
        if self.arr.next < self.store.base {
            self.arr.next = self.store.base;
        }
        if self.arr.next == 0 {
            self.arr.next = 1;
        }
        while self.arr.next <= self.arr.top && self.store.got(self.arr.next) {
            let Some(next) = self.arr.next.checked_add(1) else {
                break;
            };
            self.arr.next = next;
        }
        self.arr.next
    }

    fn append_report(&mut self, b: &mut Vec<u8>, now: Instant) {
        self.arr.settle(now);
        let next = self.recv_next();
        let top = self.arr.top;
        let settled = self.arr.settled;
        self.sets_below(next);
        let reads = (self.conn.cfg.peer_reads)();
        let mut n = self.sets.len().min(STRIPES_NAMED);
        self.telling_all = n < self.sets.len()
            && reads.all_stripes
            && self
                .told_all
                .is_none_or(|at| now.saturating_duration_since(at) >= self.rtt() / 8);
        if self.telling_all {
            let mut room = (self.conn.cfg.max_packet)().saturating_sub(TALLY_ROOM);
            let fit = self
                .sets
                .iter()
                .take(MAX_STRIPES_NAMED)
                .take_while(|set| {
                    let takes = if set.whole { WHOLE_ROOM } else { SHORT_ROOM };
                    let fits = takes <= room;
                    room = room.saturating_sub(takes);
                    fits
                })
                .count();
            n = n.max(fit);
        }
        let mut t = Tally {
            largest: top,
            settled,
            next: next.min(top.saturating_add(1)),
            stripes: Vec::with_capacity(n),
            more: n < self.sets.len(),
        };
        for set in &self.sets[..n] {
            t.stripes.push(HeldStripe {
                first: set.first,
                whole: set.whole,
                packets: set.got,
                repairs: set.repairs.len() + set.lent,
            });
        }
        append_tally(b, &t);
        if reads.lost_again {
            self.arr.append_again(b);
        }
    }

    fn sent(&self, pn: u64) -> Option<&SentPacket> {
        let first = self.unacked.front()?.pn;
        if pn < first {
            return None;
        }
        let idx = usize::try_from(pn - first).ok()?;
        self.unacked.get(idx)
    }

    fn on_tally(&mut self, t: &Tally, now: Instant) {
        if t.largest > self.pn {
            self.gone();
            return;
        }
        let was = self.far;
        if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
            return;
        }
        self.far = FarState {
            largest: t.largest,
            settled: t.settled,
            next: t.next,
        };
        if let Some(p) = self.sent(t.largest)
            && t.largest > was.largest
        {
            let mark = p.mark;
            self.mark_heard(mark);
        }
        self.settle_unacked(t);
        self.stripes_held(t, now);
    }

    fn settle_unacked(&mut self, t: &Tally) {
        let below = self.passed().max(t.next); // below next all has arrived
        let mut sent = 0usize;
        while let Some(p) = self.unacked.front() {
            if p.pn >= below {
                break;
            }
            sent += p.size;
            self.unacked.pop_front();
        }
        self.listed = self.listed.saturating_sub(sent);
    }

    fn stripes_held(&mut self, t: &Tally, now: Instant) {
        let mut named_idx = 0usize;
        let last = t.stripes.last().map_or(0, |s| s.first);
        let passed = self.passed();
        let limit = passed.max(t.next);

        let mut acked_frames = Vec::new();
        let mut touched_firsts = Vec::new();

        for s in &mut self.stripes {
            if s.first >= limit && s.first > last {
                break;
            }
            if s.done {
                continue;
            }
            while named_idx < t.stripes.len() && t.stripes[named_idx].first < s.first {
                named_idx += 1;
            }
            while s.heard < s.members.len() && s.members[s.heard].pn < t.next {
                let m = &mut s.members[s.heard];
                if !m.in_far {
                    m.in_far = true;
                    acked_frames.extend_from_slice(&m.frames);
                }
                s.heard += 1;
            }
            if s.closed && s.first.saturating_add(s.span) < t.next {
                for m in &mut s.members {
                    if !m.in_far {
                        m.in_far = true;
                        acked_frames.extend_from_slice(&m.frames);
                    }
                }
                s.got = s.k;
                s.fly = 0;
                touched_firsts.push(s.first);
            } else if named_idx < t.stripes.len() && t.stripes[named_idx].first == s.first {
                let hs = &t.stripes[named_idx];
                if hs.whole {
                    if s.closed {
                        for m in &mut s.members {
                            if !m.in_far {
                                m.in_far = true;
                                acked_frames.extend_from_slice(&m.frames);
                            }
                        }
                        s.got = s.k;
                        s.fly = 0;
                        touched_firsts.push(s.first);
                    }
                } else {
                    s.got = hs.packets.min(s.k);
                    s.rep_got = hs.repairs;
                    if s.got == s.k {
                        for m in &mut s.members {
                            if !m.in_far {
                                m.in_far = true;
                                acked_frames.extend_from_slice(&m.frames);
                            }
                        }
                    }
                    s.fly = s.members.len() - s.members.partition_point(|m| m.pn < passed);
                    s.rep_fly = s.rep_pns.len() - s.rep_pns.partition_point(|&pn| pn < passed);
                    touched_firsts.push(s.first);
                }
            } else if s.first < passed && (!t.more || s.first < last) {
                let below = s.members.partition_point(|m| m.pn < t.next);
                s.got = below.min(s.k);
                s.rep_got = 0;
                if s.got == s.k {
                    for m in &mut s.members {
                        if !m.in_far {
                            m.in_far = true;
                            acked_frames.extend_from_slice(&m.frames);
                        }
                    }
                }
                s.fly = s.members.len() - s.members.partition_point(|m| m.pn < passed);
                s.rep_fly = s.rep_pns.len() - s.rep_pns.partition_point(|&pn| pn < passed);
                touched_firsts.push(s.first);
            }
        }

        if !acked_frames.is_empty() {
            self.on_frames_acked(&acked_frames);
        }
        for first in touched_firsts {
            self.touch(first);
        }
        if t.more && !t.stripes.is_empty() {
            self.stripes_review(now);
            let wm = self.watermark(self.pn + 1);
            if t.stripes[0].first < wm {
                self.ping_due = true;
            }
        }
    }

    fn on_frames_acked(&mut self, frames: &[SentFrame]) {
        for f in frames {
            match f.typ {
                F_STREAM => {
                    if let Some(s) = self.get_stream(f.id) {
                        let mut st = s.state.lock();
                        st.unacked = st.unacked.saturating_sub(f.len);
                        if f.fin {
                            st.fin_acked = true;
                        }
                    }
                }
                F_OPEN => {
                    if let Some(s) = self.get_stream(f.id) {
                        s.state.lock().open_acked = true;
                    }
                }
                F_RESET => {
                    if let Some(s) = self.get_stream(f.id) {
                        s.state.lock().reset_acked = true;
                    }
                }
                _ => {}
            }
        }
    }

    // ---- receiver stripe helpers ----

    fn recv_advance(&mut self, w: u64) {
        if w <= self.store.base {
            return;
        }
        self.store.advance(w, &mut self.spare, self.spare_limit);
        let mut drop_n = 0usize;
        while drop_n < self.sets.len() && self.sets[drop_n].first < w {
            drop_n += 1;
        }
        if drop_n > 0 {
            self.sets.drain(..drop_n);
        }
    }

    fn sets_below(&mut self, next: u64) {
        while self.sets.len() > 1 && self.sets[1].first <= next {
            self.sets.remove(0);
        }
    }

    fn find_set(&self, first: u64) -> Result<usize, usize> {
        self.sets.binary_search_by_key(&first, |s| s.first)
    }

    fn set_fits(&self, first: u64) -> bool {
        self.find_set(first).is_ok() || self.sets.len() < MAX_RECV_SETS
    }

    fn set_of(&mut self, first: u64) -> usize {
        match self.find_set(first) {
            Ok(i) => i,
            Err(i) => {
                self.sets.insert(i, RecvSet::new(first));
                i
            }
        }
    }

    fn recv_cap(&self) -> usize {
        (2 * self.conn.cfg.conn_window) as usize + (4 << 20)
    }

    fn on_repair(&mut self, f: &Frame<'_>, now: Instant) {
        let first = f.off;
        let span = f.max;
        self.repairs_in += 1;
        if first != 0 && first < self.store.base {
            self.repairs_late += 1;
        }
        let Ok(k) = usize::try_from(f.id) else {
            return;
        };
        if !(1..=STRIPE_MAX).contains(&k)
            || span >= MAX_STRIPE_SPAN
            || (k as u64) > span + 1
            || f.data.is_empty()
            || first < self.store.base
            || first == 0
        {
            return;
        }
        let found = self.find_set(first);
        let next = self.recv_next();
        if (found.is_err() && first < next) || found.is_ok_and(|i| self.sets[i].whole) {
            self.repairs_late += 1;
            self.report_whole();
            return;
        }
        let idx = self.set_of(first);
        let set = &mut self.sets[idx];
        if set.k == 0 {
            set.span = span;
            set.k = k;
            set.e = f.data.len();
        }
        if set.span != span
            || set.k != k
            || f.data.len() != set.e
            || set.repairs.len() + set.lent >= 2 * k + 8
        {
            return;
        }
        set.repairs.push(Repair {
            seed: f.seed,
            coded: f.data.to_vec(),
        });
        self.set_try(first, now);
    }

    fn sets_on_data(&mut self, first: u64, now: Instant) {
        if self.find_set(first).is_ok() {
            self.set_try(first, now);
        }
    }

    fn set_try(&mut self, first: u64, now: Instant) {
        let Ok(set_idx) = self.find_set(first) else {
            return;
        };
        let set = &self.sets[set_idx];
        if set.k == 0 || set.whole || set.lent > 0 {
            return;
        }
        let (k, e, last) = (set.k, set.e, set.first.saturating_add(set.span));
        let n_rep = set.repairs.len();
        let est_missing = k.saturating_sub(set.got);
        if est_missing > 0 && n_rep < 2 * est_missing {
            return;
        }

        let mut here: Vec<Option<u64>> = vec![None; k];
        let mut missing = k;
        for pn in first..=last {
            if let Some(sl) = self.store.slot(pn)
                && sl.got
                && sl.first == first
                && sl.index < k
                && here[sl.index].is_none()
            {
                if sl.b.is_none() {
                    return; // here but buffer not retained
                }
                here[sl.index] = Some(pn);
                missing -= 1;
            }
        }

        if missing == 0 {
            self.repairs_over += n_rep as u64;
            self.set_whole(first);
            return;
        }
        if n_rep < 2 * missing {
            return;
        }

        let aside = 4 * missing * k * e > REBUILD_ASIDE;
        if aside && self.rebuilding >= self.rebuilds_at_once {
            if !self.to_rebuild.contains(&first) {
                self.to_rebuild.push_back(first);
            }
            return;
        }
        let mut have = Vec::with_capacity(k - missing);
        for (i, pn) in here.into_iter().enumerate() {
            if let Some(pn) = pn
                && let Some(b) = self.store.lend(pn)
            {
                have.push((pn, i, b));
            }
        }
        let set = &mut self.sets[set_idx];
        set.lent = n_rep;
        let mut job = Rebuild {
            first,
            k,
            e,
            have,
            repairs: std::mem::take(&mut set.repairs),
            rebuilt: None,
        };
        if !aside {
            job.run();
            self.on_rebuild(job, now);
            return;
        }
        // It takes up to a tenth of a second. The driver would stand still for it, and so would
        // what waits for the same thread: nobody reads the socket then, which costs more packets
        // than are rebuilt.
        self.rebuilding += 1;
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            job.run();
            conn.rebuilt.lock().push(job);
            conn.wake();
        });
    }

    fn take_rebuilt(&mut self, now: Instant) {
        if self.rebuilding == 0 {
            return;
        }
        let jobs = std::mem::take(&mut *self.conn.rebuilt.lock());
        self.rebuilding -= jobs.len();
        for job in jobs {
            self.on_rebuild(job, now);
        }
        while self.rebuilding < self.rebuilds_at_once
            && let Some(first) = self.to_rebuild.pop_front()
        {
            self.set_try(first, now);
        }
    }

    /// Takes what became of a rebuild. Its stripe may be forgotten by now.
    fn on_rebuild(&mut self, job: Rebuild, now: Instant) {
        let missing = job.missing();
        let set_idx = self.find_set(job.first);
        if let Ok(i) = set_idx {
            self.sets[i].lent = 0;
        }
        if let Some(packets) = job.rebuilt {
            for (_, _, b) in job.have {
                self.put_spare(b);
            }
            if set_idx.is_ok() {
                self.repairs_over += (job.repairs.len() - 2 * missing) as u64;
                self.set_whole(job.first);
            }
            for b in packets {
                self.on_rebuilt(&b, now);
            }
            return;
        }
        // The repairs were not all independent: those to come may complete them.
        for (pn, _, b) in job.have {
            if let Some(b) = self.store.give_back(pn, b) {
                self.put_spare(b);
            }
        }
        if let Ok(i) = set_idx {
            let set = &mut self.sets[i];
            let more = !set.repairs.is_empty();
            let later = std::mem::replace(&mut set.repairs, job.repairs);
            set.repairs.extend(later);
            if more {
                self.set_try(job.first, now);
            }
        }
    }

    fn set_whole(&mut self, first: u64) {
        let Ok(set_idx) = self.find_set(first) else {
            return;
        };
        let span = self.sets[set_idx].span;
        for pn in first..=first.saturating_add(span) {
            self.store
                .free_if_first(pn, first, &mut self.spare, self.spare_limit);
        }
        self.sets[set_idx].whole = true;
        self.sets[set_idx].repairs.clear();
        self.report_whole();
    }

    fn report_whole(&mut self) {
        self.tell_whole = REPORT_REPEAT;
        self.ack_now = true;
        self.news = true;
    }

    fn reports_sent(&mut self, now: Instant) {
        if std::mem::take(&mut self.telling_all) {
            self.told_all = Some(now);
        }
        if self.news {
            self.news = false;
            let times = self.report_times();
            self.retell = self.retell.max(times);
        }
        self.repeating = false;
        self.tell_whole = self.tell_whole.saturating_sub(1);
        self.retell = self.retell.saturating_sub(1);
        if (self.tell_whole > 0 || self.retell > 0) && self.ack_due.is_none() {
            self.ack_due = Some(now + self.report_gap());
            self.repeating = true;
        }
    }

    fn report_times(&mut self) -> usize {
        let p = self.sizing_loss().sized(true);
        let mut n = 1usize;
        let mut miss = p;
        while miss > 1.0 - SURE && n < REPORT_MOST {
            miss *= p;
            n += 1;
        }
        n
    }

    fn report_gap(&self) -> Duration {
        (self.rtt() / 16).clamp(Duration::from_millis(2), Duration::from_millis(20))
    }

    // ---- receiving ----

    /// Processes an incoming packet. Returns `Some(p)` if the buffer can be recycled.
    fn on_packet(&mut self, p: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        self.packets_recv += 1;
        let (pn, below, nr, of, index, eliciting, repair_off) = {
            let Ok(parsed) = parse_packet(&p) else {
                return Some(p);
            };
            if parsed.below > parsed.pn {
                return Some(p);
            }
            self.last_recv = now;
            let mut nr = 0usize;
            while nr < parsed.frames.len() && is_report(parsed.frames[nr].typ) {
                nr += 1;
            }
            self.on_frames(&parsed.frames[..nr], now);
            if parsed.pn == 0 {
                return Some(p);
            }
            let body = &parsed.frames[nr..];
            let mut eliciting = false;
            let mut repair_off = None;
            let (of, index) = member_of(parsed.pn, body);
            for f in body {
                match f.typ {
                    F_TALLY | F_MEMBER => {}
                    F_REPAIR => {
                        eliciting = true;
                        repair_off = Some(f.off);
                    }
                    _ => eliciting = true,
                }
            }
            (
                parsed.pn,
                parsed.below,
                nr,
                of,
                index,
                eliciting,
                repair_off,
            )
        };

        self.recv_advance(pn - below);
        let is_member = of != 0;
        let dup = self.store.got(pn);
        let mut kept_buf = false;

        let mut p_opt = Some(p);
        if !dup {
            if (is_member && (self.store.held > self.recv_cap() || !self.set_fits(of)))
                || repair_off.is_some_and(|ro| !self.set_fits(ro))
            {
                return p_opt;
            }
            let keep = if is_member { p_opt.take() } else { None };
            if !self.store.put(pn, keep, of, index) {
                return p_opt;
            }
            if is_member {
                kept_buf = self.store.slot(pn).is_some_and(|sl| sl.b.is_some());
                let set_idx = self.set_of(of);
                self.sets[set_idx].got += 1;
            }
        }

        let top = self.arr.top;
        let settled = self.arr.settled;
        self.arr.add(pn, now, !dup);
        if pn > top {
            if self.arr.settle(now) {
                self.ack_now = true;
            }
        } else if eliciting && pn < settled {
            self.ack_now = true;
        }
        if eliciting {
            self.news = true;
            if self.repeating && self.tell_whole == 0 {
                self.ack_due = None;
                self.repeating = false;
            }
            self.elicited_no_ack += 1;
            if self.elicited_no_ack >= self.ack_thresh {
                self.ack_now = true;
            } else if self.ack_due.is_none() {
                self.ack_due = Some(now + self.ack_delay);
            }
        }
        if dup {
            return p_opt;
        }

        // The frames refer to the packet's bytes: out of the store, if those are kept there.
        let kept = if kept_buf { self.store.lend(pn) } else { None };
        if let Some(raw) = kept.as_deref().or(p_opt.as_deref())
            && let Ok(parsed) = parse_packet(raw)
        {
            self.on_frames(&parsed.frames[nr..], now);
        }
        if let Some(b) = kept
            && let Some(b) = self.store.give_back(pn, b)
        {
            self.put_spare(b);
        }
        if is_member && !self.sets.is_empty() {
            self.sets_on_data(of, now);
        }
        p_opt
    }

    fn on_rebuilt(&mut self, b: &[u8], now: Instant) {
        let Ok(parsed) = parse_packet(b) else {
            return;
        };
        if parsed.pn == 0 || self.store.got(parsed.pn) || !self.store.put(parsed.pn, None, 0, 0) {
            return;
        }
        self.rebuilt_packets += 1;
        self.bytes_rebuilt += b.len() as u64;
        self.on_frames(&parsed.frames, now);
    }

    fn on_frames(&mut self, frames: &[Frame<'_>], now: Instant) {
        for f in frames {
            match f.typ {
                F_TALLY => {
                    if let Some(t) = &f.tally {
                        self.on_tally(t, now);
                    }
                }
                F_GONE => {
                    self.conn.close();
                }
                F_REPAIR => {
                    self.on_repair(f, now);
                }
                F_DATAGRAM => {
                    if let Some(s) = self.peer_stream(f.id) {
                        if s.push_datagram(f.data.to_vec()) {
                            self.dg_overrun += 1;
                        }
                        self.dg_recv += 1;
                    }
                }
                F_ACK_FREQ => {
                    if f.id > self.peer_af_seq {
                        self.peer_af_seq = f.id;
                        self.ack_thresh = (f.max.clamp(1, ACK_EVERY as u64)) as usize;
                        self.ack_delay =
                            Duration::from_micros(f.off).min(self.conn.cfg.max_ack_delay);
                    }
                }
                F_STREAM => {
                    let Some(end) = f.off.checked_add(f.data.len() as u64) else {
                        if let Some(s) = self.peer_stream(f.id) {
                            self.reset_stream(&s, 2);
                        }
                        continue;
                    };
                    if let Some(s) = self.peer_stream(f.id) {
                        self.on_stream_data(&s, f.off, end, f.data, f.fin);
                    } else {
                        self.late_data(f.id, end);
                    }
                }
                F_OPEN => {
                    if let Some(s) = self.peer_stream(f.id) {
                        let announce = {
                            let mut st = s.state.lock();
                            let a = st.addr.is_empty() && !st.accepted;
                            st.addr = f.addr.to_owned();
                            st.accepted = st.accepted || a;
                            a
                        };
                        if announce {
                            let stream = TsubasaStream::new(
                                Arc::clone(&self.conn),
                                Arc::clone(&s),
                                f.addr.to_owned(),
                            );
                            if self.conn.accept_tx.try_send(stream).is_err() {
                                self.reset_stream(&s, 1);
                            }
                        }
                    }
                }
                F_WINDOWS => {
                    if !self.conn_told {
                        self.conn_peer_max = f.max;
                    }
                    self.peer_window = f.id;
                    let streams: Vec<Arc<StreamInner>> =
                        { self.conn.shared.lock().streams.values().cloned().collect() };
                    for s in streams {
                        let mut st = s.state.lock();
                        if !st.peer_told {
                            st.peer_max = f.id;
                        }
                    }
                }
                F_MAX_DATA => {
                    if f.id == 0 {
                        self.conn_told = true;
                        if f.max > self.conn_peer_max {
                            self.conn_peer_max = f.max;
                        }
                    } else if let Some(s) = self.get_stream(f.id) {
                        let mut st = s.state.lock();
                        if f.max >= st.peer_max || !st.peer_told {
                            st.peer_max = f.max;
                            st.heard_at = st.send_next;
                        }
                        st.peer_told = true;
                    }
                }
                F_RESET => {
                    if let Some(s) = self.get_stream(f.id) {
                        {
                            let mut st = s.state.lock();
                            st.reset_recv = true;
                            st.write_off();
                        }
                        s.fail(StreamError::Reset);
                    }
                }
                _ => {}
            }
        }
    }

    fn get_stream(&self, id: u64) -> Option<Arc<StreamInner>> {
        self.conn.shared.lock().streams.get(&id).cloned()
    }

    fn peer_stream(&mut self, id: u64) -> Option<Arc<StreamInner>> {
        let mut sh = self.conn.shared.lock();
        if let Some(s) = sh.streams.get(&id) {
            return Some(Arc::clone(s));
        }
        let peer_odd = !self.conn.cfg.client;
        if id == 0 || (id % 2 == 1) != peer_odd || sh.closed {
            return None;
        }
        if sh.forgotten.contains_key(&id) {
            return None;
        }
        let count = sh
            .streams
            .keys()
            .filter(|&&sid| (sid % 2 == 1) == peer_odd)
            .count();
        if count >= self.conn.cfg.max_streams {
            return None;
        }
        let s = Arc::new(StreamInner::new(
            id,
            false,
            String::new(),
            self.peer_window,
            self.conn.cfg.stream_window,
            self.conn.stream_top,
            self.conn.cfg.conn_window,
            self.conn.cfg.send_buffer,
        ));
        sh.streams.insert(id, Arc::clone(&s));
        Some(s)
    }

    fn on_stream_data(&mut self, s: &Arc<StreamInner>, off: u64, end: u64, data: &[u8], fin: bool) {
        let mut reset_code = None;
        {
            let mut st = s.state.lock();
            let slack = DEFAULT_STREAM_WINDOW
                .max(self.conn.cfg.stream_window)
                .saturating_sub(self.conn.cfg.stream_window);
            let max_end = st.recv_max.saturating_add(slack);
            if st.reset_recv || st.reset_sent {
                if end <= max_end && end > st.recv_high {
                    self.conn_recvd = self.conn_recvd.saturating_add(end - st.recv_high);
                    st.recv_high = end;
                }
                st.write_off();
                return;
            }
            if end > max_end {
                reset_code = Some(2);
            } else {
                if end > st.recv_high {
                    self.conn_recvd = self.conn_recvd.saturating_add(end - st.recv_high);
                    st.recv_high = end;
                }
                if st.read_closed && end > st.recv_next && !data.is_empty() {
                    reset_code = Some(RESET_STOPPED);
                } else {
                    if fin {
                        st.fin_recv = true;
                        st.recv_fin_off = end;
                        st.wake_dg();
                    }
                    if end > st.recv_next && !data.is_empty() {
                        if off > st.recv_next {
                            st.keep_segment(off, data);
                        } else {
                            let start = (st.recv_next - off) as usize;
                            st.deliver(&data[start..]);
                            while st.segs.front().is_some_and(|sg| sg.off <= st.recv_next)
                                && let Some(sg) = st.segs.pop_front()
                            {
                                let e = sg.off.saturating_add(sg.b.len() as u64);
                                if e > st.recv_next {
                                    let seg_start = (st.recv_next - sg.off) as usize;
                                    st.deliver(&sg.b[seg_start..]);
                                }
                            }
                        }
                    }
                    st.wake_read();
                }
            }
        }
        if let Some(code) = reset_code {
            self.reset_stream(s, code);
        }
    }

    fn reset_stream(&mut self, s: &Arc<StreamInner>, code: u8) {
        let already = {
            let mut st = s.state.lock();
            let a = st.reset_sent;
            st.reset_sent = true;
            st.write_off();
            a
        };
        if !already {
            self.ctrl.push_back(CtrlFrame {
                typ: F_RESET,
                id: s.id,
                max: 0,
                off: 0,
                code,
            });
        }
        s.fail(StreamError::Reset);
    }

    fn gone(&mut self) {
        let mut pkt = Vec::with_capacity(4);
        append_report_part(&mut pkt, &[F_GONE]);
        let _ = (self.conn.cfg.send)(&pkt, true);
        self.conn.close();
    }

    // ---- timers ----

    fn pto(&self) -> Duration {
        let (srtt, mut v) = if self.pv.srtt > Duration::ZERO {
            (self.pv.srtt, self.pv.rtt_var)
        } else {
            (cc::INITIAL_RTT, cc::INITIAL_RTT / 2)
        };
        if v.saturating_mul(4) < Duration::from_millis(1) {
            v = Duration::from_micros(250);
        }
        let base = srtt + v.saturating_mul(4) + self.conn.cfg.max_ack_delay;
        let shift = self.pto_count.min(10);
        base.saturating_mul(1u32 << shift)
    }

    fn on_timers(&mut self, now: Instant) {
        if !self.conn.cfg.idle_timeout.is_zero()
            && now.saturating_duration_since(self.last_recv) > self.conn.cfg.idle_timeout
        {
            self.conn.close();
            return;
        }
        if self.keeps_alive()
            && !self.ping_due
            && self
                .last_send_at
                .is_none_or(|t| now.saturating_duration_since(t) >= self.conn.cfg.keepalive)
        {
            self.ping_due = true;
        }
        if self.listed > 0
            && let Some(le) = self.last_eliciting
            && now >= le + self.pto()
        {
            self.pto_count = (self.pto_count + 1).min(10);
            self.pto_total += 1;
            self.probes_due = MAX_PTO_PROBES;
            self.last_eliciting = Some(now);
        }
        if self.ack_due.is_some_and(|d| now >= d) {
            self.ack_now = true;
        }
        if self.arr.settle_due().is_some_and(|d| now >= d) && self.arr.settle(now) {
            self.ack_now = true;
            self.news = true;
        }
        self.quiet_timer(now);
        self.mark_timer(now);
    }

    fn keeps_alive(&self) -> bool {
        if self.conn.cfg.keepalive.is_zero() || self.listed != 0 {
            return false;
        }
        !self.conn.shared.lock().streams.is_empty()
    }

    fn next_deadline(&self, now: Instant) -> Duration {
        let mut next = now + Duration::from_secs(3600);
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t
                && t < next
            {
                next = t;
            }
        };
        consider(self.ack_due);
        consider(self.arr.settle_due());
        if !self.conn.cfg.idle_timeout.is_zero() {
            consider(Some(
                self.last_recv + self.conn.cfg.idle_timeout + Duration::from_millis(1),
            ));
        }
        if self.keeps_alive() {
            let base = self.last_send_at.unwrap_or(now);
            consider(Some(base + self.conn.cfg.keepalive));
        }
        consider(self.quiet_due);
        consider(self.mark_due);
        if self.listed > 0
            && let Some(le) = self.last_eliciting
        {
            consider(Some(le + self.pto()));
        }
        let mp = (self.conn.cfg.max_packet)();
        if self.want_send() && self.window_open(mp) {
            consider(self.pace_wake());
        }
        let mut d = next.saturating_duration_since(now);
        if mp < MIN_PACKET_BYTES && d < NO_PACKET_POLL {
            d = NO_PACKET_POLL;
        }
        d
    }

    // ---- sending ----

    fn window_open(&self, size: usize) -> bool {
        let mut w = self.pv.window;
        if let Some(&first) = self.supply.first()
            && self
                .find_stripe(first)
                .is_some_and(|i| self.stripes[i].tail)
            && !self.pv.probe_rtt
        {
            w = w.saturating_mul(2);
        }
        self.pv
            .in_flight
            .saturating_add(size)
            .saturating_add(self.conn.cfg.overhead)
            <= w
    }

    fn pace_may_send(&self, now: Instant) -> bool {
        match self.next_send {
            None => true,
            Some(ns) => ns <= now + PACING_QUANTUM * 2,
        }
    }

    fn pace_wake(&self) -> Option<Instant> {
        self.next_send
            .map(|ns| ns.checked_sub(PACING_QUANTUM).unwrap_or_else(Instant::now))
    }

    fn has_unsent(&self) -> bool {
        if !self.supply.is_empty() {
            return true;
        }
        let sh = self.conn.shared.lock();
        if !sh.dg_out.is_empty() {
            return true;
        }
        for s in sh.streams.values() {
            let st = s.state.lock();
            if !st.reset_sent && !st.reset_recv && st.send_next < st.fin_off() {
                return true;
            }
        }
        false
    }

    fn credit_left(&self) -> u64 {
        self.conn_peer_max
            .saturating_sub(self.conn_sent.min(self.conn_peer_max))
    }

    fn want_send(&self) -> bool {
        if !self.ctrl.is_empty() || self.probes_due > 0 || self.ping_due || !self.supply.is_empty()
        {
            return true;
        }
        let sh = self.conn.shared.lock();
        if !sh.dg_out.is_empty() {
            return true;
        }
        let left = self.credit_left();
        for s in sh.streams.values() {
            if s.state.lock().has_sendable(s.local, left) {
                return true;
            }
        }
        false
    }

    fn reporting(&self) {
        if let Some(cb) = &self.conn.cfg.reporting
            && (self.ack_now || self.ack_due.is_some())
        {
            cb(self.repeating && !self.news);
        }
    }

    fn free_window(&self) -> u64 {
        let held = self
            .conn_recvd
            .saturating_sub(self.conn_consumed.min(self.conn_recvd));
        self.conn
            .cfg
            .conn_window
            .saturating_sub(held.min(self.conn.cfg.conn_window))
    }

    fn queue_window_updates(&mut self, now: Instant) {
        self.backlog = 0;
        let rtt = self.rtt();
        let mp = (self.conn.cfg.max_packet)();
        let renew = (self.free_window() / WINDOW_STEP).max(1);

        let streams: Vec<Arc<StreamInner>> =
            { self.conn.shared.lock().streams.values().cloned().collect() };
        let mut consumed = 0u64;
        let mut resets = Vec::new();
        let mut filling = 0usize;
        let share = self.send_share;
        for s in &streams {
            let mut st = s.state.lock();
            st.send_buffer = share;
            if st.want_reset && !st.reset_sent {
                resets.push((Arc::clone(s), st.reset_code));
            }
            consumed = consumed.saturating_add(st.consumed);
            if !st.reset_sent && !st.reset_recv {
                self.backlog += st.fin_off().saturating_sub(st.send_next);
                filling += usize::from(!st.send_q.is_empty());
            }
            st.reader_pace(now, rtt);
            st.step = renew;
            let limit = st.recv_limit(mp);
            let win_step = st.window(mp) / WINDOW_STEP;
            if !st.fin_recv
                && !st.reset_recv
                && !st.reset_sent
                && (limit >= st.recv_max.saturating_add(win_step)
                    || st.consumed >= st.said.saturating_add(st.step))
            {
                st.recv_max = st.recv_max.max(limit);
                st.said = st.consumed;
                self.ctrl.push_back(CtrlFrame {
                    typ: F_MAX_DATA,
                    id: s.id,
                    max: st.recv_max,
                    off: 0,
                    code: 0,
                });
            }
        }
        self.send_share = share_of(self.conn.cfg.send_buffer, filling);
        for (s, code) in resets {
            self.reset_stream(&s, code);
        }
        let sh = self.conn.shared.lock();
        let dg_bytes: u64 = sh.dg_out.iter().map(|d| d.data.len() as u64).sum();
        self.backlog += dg_bytes;
        self.conn_consumed = sh.conn_consumed_base.saturating_add(consumed);
        drop(sh);

        let next = self.conn_consumed.saturating_add(self.conn.cfg.conn_window);
        if next >= self.conn_recv_max.saturating_add(renew) {
            self.conn_recv_max = next;
            self.ctrl.push_back(CtrlFrame {
                typ: F_MAX_DATA,
                id: 0,
                max: self.conn_recv_max,
                off: 0,
                code: 0,
            });
        }
    }

    fn queue_ack_frequency(&mut self) {
        if self.pv.srtt.is_zero() {
            return;
        }
        let mp = (self.conn.cfg.max_packet)().max(1);
        let every = (self.pv.window / (4 * mp)).clamp(1, ACK_EVERY);
        let delay = (self.pv.srtt / 4).clamp(Duration::from_millis(1), self.conn.cfg.max_ack_delay);
        if every == self.af_thresh
            && delay > self.af_delay.saturating_mul(3) / 4
            && delay < self.af_delay.saturating_mul(5) / 4
        {
            return;
        }
        self.af_seq += 1;
        self.af_thresh = every;
        self.af_delay = delay;
        self.ctrl.push_back(CtrlFrame {
            typ: F_ACK_FREQ,
            id: self.af_seq,
            max: every as u64,
            off: delay.as_micros() as u64,
            code: 0,
        });
    }

    fn send_all(&mut self, mut now: Instant) {
        self.queue_window_updates(now);
        self.queue_ack_frequency();
        self.stripes_review(now);
        if self.backlog == 0 && self.listed > 0 {
            self.quiet(now, false);
        }
        if self.listed == 0
            && self.backlog > 0
            && self.backlog <= MAX_SHORT_BURST as u64
            && self.burst_left <= 0
        {
            self.burst_left = self.backlog as isize;
            let q_rtt = (self.rtt() / 4).as_secs_f64().max(1e-6);
            self.burst_rate = self.backlog as f64 / q_rtt;
        }
        let mp = (self.conn.cfg.max_packet)();
        let waiting = self
            .backlog
            .saturating_add((self.supply.len() as u64).saturating_mul(mp as u64))
            .min(1 << 30) as isize;
        self.limited = self.path.offer(waiting, now);
        if mp < MIN_PACKET_BYTES {
            self.wake_writers();
            return;
        }
        let turn_streams: Vec<Arc<StreamInner>> =
            { self.conn.shared.lock().streams.values().cloned().collect() };
        for _ in 0..1024 {
            self.reporting();
            let probe = self.probes_due > 0;
            let cwnd_ok = self.window_open(mp);
            if !(probe || cwnd_ok && self.pace_may_send(now)) {
                if self.ack_now {
                    self.send_packet(now, mp, false, &turn_streams);
                }
                if !self.want_send() {
                    self.quiet(now, false);
                } else if !cwnd_ok {
                    self.quiet(now, true);
                } else if self.held_at.is_none() {
                    self.held_at = Some(now);
                }
                break;
            }
            let (sent, eliciting) = self.send_packet(now, mp, true, &turn_streams);
            if !sent {
                if cwnd_ok && !self.has_unsent() {
                    let _ = self.path.offer(0, now);
                    self.limited = true;
                    self.quiet(now, false);
                }
                break;
            }
            if probe && eliciting {
                self.probes_due = self.probes_due.saturating_sub(1);
            }
            if !eliciting {
                break;
            }
            if let Some(held) = self.held_at.take() {
                self.path.gap(now.saturating_duration_since(held));
            }
            now = Instant::now();
        }
        self.reclaim();
        self.wake_writers();
    }

    fn datagram_head(&self) -> usize {
        if !self.conn.dg_wait.load(Ordering::Acquire) {
            return 0;
        }
        let sh = self.conn.shared.lock();
        let Some(d) = sh.dg_out.front() else {
            return 0;
        };
        1 + uv_len(d.stream_id) + uv_len(d.data.len() as u64) + d.data.len()
    }

    fn send_packet(
        &mut self,
        now: Instant,
        max_packet: usize,
        mut with_data: bool,
        turn_streams: &[Arc<StreamInner>],
    ) -> (bool, bool) {
        self.stripe_full(now);
        self.pn += 1;
        let pn = self.pn;
        let mark = self.watermark(pn);
        self.head_len = uv_len(pn) + uv_len(pn - mark);

        let mut rep_first: Option<u64> = None;
        let mut rep_data: Option<(u64, u64, usize, u32, Vec<u8>)> = None;
        if with_data {
            rep_first = self.stripe_owing();
            if rep_first.is_none() && self.probes_due > 0 {
                rep_first = self.stripe_probe(now);
            }
            if let Some(first) = rep_first
                && let Some(idx) = self.find_stripe(first)
            {
                let batch = self.stripe_due(idx);
                let (seed, sym, created) = self.stripes[idx].next_repair(batch, &mut self.freed);
                if created {
                    self.repaired += 1;
                }
                let s = &self.stripes[idx];
                rep_data = Some((s.first, s.span, s.k, seed, sym));
            }
        }

        let need = if with_data && rep_data.is_none() {
            self.datagram_head()
        } else {
            0
        };

        let mut reports = Vec::new();
        let mut has_ack = false;
        let ack_rides = !self.ack_now;
        if (self.ack_now || (self.ack_due.is_some() && with_data)) && self.arr.top_at.is_some() {
            let mut ack = Vec::new();
            self.append_report(&mut ack, now);
            let before = 1 + uv_len(ack.len() as u64) + ack.len() + self.head_len;
            let too_big_for_rep = rep_data
                .as_ref()
                .is_some_and(|(_, _, _, _, sym)| before + REPAIR_HEADER + sym.len() > max_packet);
            let too_big_for_dg = need > 0 && before + need > max_packet.saturating_sub(MEMBER_ROOM);
            if too_big_for_rep || too_big_for_dg {
                if self.ack_now {
                    rep_first = None;
                    rep_data = None;
                    with_data = false;
                    reports = ack;
                    has_ack = true;
                }
            } else {
                reports = ack;
                has_ack = true;
            }
        }

        let mut b = self.get_spare(max_packet);
        append_report_part(&mut b, &reports);
        let own = b.len();
        put_uv(&mut b, pn);
        put_uv(&mut b, pn - mark);

        let mut frames = Vec::with_capacity(4);
        let mut of_stripe: Option<u64> = None;
        let mut is_member = false;
        let mut must = false;

        if let Some((first, span, k, seed, ref sym)) = rep_data {
            append_repair(&mut b, first, span, k, seed, sym);
            frames.push(SentFrame {
                id: 0,
                len: 0,
                typ: F_REPAIR,
                fin: false,
            });
        } else if with_data {
            self.fill(
                &mut b,
                max_packet.saturating_sub(MEMBER_ROOM),
                &mut frames,
                turn_streams,
            );
            if frames.is_empty() && (self.ping_due || self.probes_due > 0) {
                b.push(F_PING);
                frames.push(SentFrame {
                    id: 0,
                    len: 0,
                    typ: F_PING,
                    fin: false,
                });
            }
            let (im, mu) = is_stripe_member(&frames);
            is_member = im;
            must = mu;
            if is_member {
                let (of, index) = self.stripe_for(pn, now);
                let first = of.unwrap_or(pn);
                append_member(&mut b, index, pn - first);
                of_stripe = of;
            }
        }

        if frames.is_empty() && (!has_ack || ack_rides) {
            self.pn -= 1;
            self.put_spare(b);
            return (false, false);
        }

        if has_ack {
            self.ack_now = false;
            self.ack_due = None;
            self.elicited_no_ack = 0;
            self.reports_sent(now);
        }

        if frames.is_empty() {
            self.pn -= 1;
            self.sent_bytes += own as u64;
            self.sent_packets += 1;
            let _ = (self.conn.cfg.send)(&b[..own], true);
            self.put_spare(b);
            return (true, false);
        }

        let carries = rep_data.is_some()
            || frames
                .iter()
                .any(|f| f.typ == F_STREAM || f.typ == F_DATAGRAM);
        let pkt_len = b.len();
        self.sent_bytes += pkt_len as u64;
        self.sent_packets += 1;
        let _ = (self.conn.cfg.send)(&b, !carries);
        self.ping_due = false;
        self.last_send_at = Some(now);

        if let Some(first) = rep_first
            && rep_data.is_some()
        {
            if let Some(idx) = self.find_stripe(first) {
                let s = &mut self.stripes[idx];
                s.rep_pns.push(pn);
                s.poke = s.poke.saturating_sub(1);
                s.rep_fly += 1;
            }
            self.repairs_sent += 1;
            self.put_spare(b);
        } else if is_member {
            self.stripe_add(of_stripe, pn, b, own, must, frames);
        } else {
            self.put_spare(b);
        }

        self.unacked.push_back(SentPacket {
            pn,
            size: pkt_len,
            mark,
        });
        self.listed += pkt_len;
        let wire = pkt_len + self.conn.cfg.overhead;
        self.pv.in_flight += wire;
        self.last_eliciting = Some(now);

        let mut rate = self.pv.pacing;
        if self.burst_left > 0 {
            rate = rate.max(self.burst_rate);
            self.burst_left -= pkt_len as isize;
        } else if let Some(first) = rep_first
            && let Some(idx) = self.find_stripe(first)
        {
            rate = rate.max(self.stripes[idx].burst_rate);
        }
        if rate > 0.0 {
            let gap = Duration::from_secs_f64(wire as f64 / rate);
            let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
            let base = self.next_send.unwrap_or(floor).max(floor);
            self.next_send = Some(base + gap);
        }
        if let Some(reserve) = &self.conn.cfg.reserve {
            let t = reserve(pkt_len);
            if self.next_send.is_none_or(|ns| t > ns) {
                self.next_send = Some(t);
            }
        }
        (true, true)
    }

    fn fill(
        &mut self,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrame>,
        turn_streams: &[Arc<StreamInner>],
    ) {
        if self.windows_due {
            let start = b.len();
            append_windows(b, self.conn.cfg.stream_window, self.conn.cfg.conn_window);
            if b.len() <= max_packet {
                frames.push(SentFrame {
                    id: 0,
                    len: 0,
                    typ: F_WINDOWS,
                    fin: false,
                });
                self.windows_due = false;
            } else {
                b.truncate(start);
            }
        }

        while let Some(f) = self.ctrl.front() {
            let start = b.len();
            let typ = f.typ;
            let id = f.id;
            match typ {
                F_MAX_DATA => append_max_data(b, f.id, f.max),
                F_RESET => append_reset(b, f.id, f.code),
                F_ACK_FREQ => append_ack_freq(b, f.id, f.max, f.off),
                _ => {}
            }
            if b.len() > max_packet {
                b.truncate(start);
                break;
            }
            frames.push(SentFrame {
                id,
                len: 0,
                typ,
                fin: false,
            });
            self.ctrl.pop_front();
        }

        self.fill_datagrams(b, max_packet, frames);

        let n = turn_streams.len();
        if n == 0 {
            return;
        }
        for k in 0..n {
            if b.len() + STREAM_FRAME_OVERHEAD >= max_packet {
                return;
            }
            let s = &turn_streams[((self.pn as usize) + k) % n];
            self.fill_stream(s, b, max_packet, frames);
        }
    }

    fn fill_datagrams(&mut self, b: &mut Vec<u8>, max_packet: usize, frames: &mut Vec<SentFrame>) {
        if !self.conn.dg_wait.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        let mut sh = self.conn.shared.lock();
        while let Some(d) = sh.dg_out.front() {
            if now.saturating_duration_since(d.at) > DATAGRAM_MAX_AGE {
                sh.dg_out.pop_front();
                sh.dg_dropped += 1;
                continue;
            }
            let start = b.len();
            append_datagram(b, d.stream_id, &d.data);
            if b.len() > max_packet {
                let dlen = b.len() - start;
                b.truncate(start);
                if self.head_len + dlen > max_packet {
                    sh.dg_out.pop_front();
                    sh.dg_dropped += 1;
                    continue;
                }
                break;
            }
            let id = d.stream_id;
            frames.push(SentFrame {
                id,
                len: 0,
                typ: F_DATAGRAM,
                fin: false,
            });
            sh.dg_out.pop_front();
            sh.dg_sent += 1;
        }
        self.conn
            .dg_wait
            .store(!sh.dg_out.is_empty(), Ordering::Release);
    }

    fn fill_stream(
        &mut self,
        s: &Arc<StreamInner>,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrame>,
    ) {
        let mut st = s.state.lock();
        if st.reset_sent || st.reset_recv {
            return;
        }
        if s.local && !st.open_sent {
            let start = b.len();
            append_open(b, s.id, &st.addr);
            if b.len() + STREAM_FRAME_OVERHEAD < max_packet {
                frames.push(SentFrame {
                    id: s.id,
                    len: 0,
                    typ: F_OPEN,
                    fin: false,
                });
                st.open_sent = true;
            } else {
                b.truncate(start);
                return;
            }
        }
        loop {
            if b.len() + STREAM_FRAME_OVERHEAD >= max_packet {
                return;
            }
            let room = max_packet - b.len() - STREAM_FRAME_OVERHEAD;
            let fin_off = st.fin_off();
            let left = self
                .conn_peer_max
                .saturating_sub(self.conn_sent.min(self.conn_peer_max));
            let end = fin_off.min(st.send_limit(left));
            let (off, n, mut fin) = if st.send_next >= end {
                if st.write_closed && !st.fin_sent && st.send_next == fin_off {
                    (st.send_next, 0u64, true)
                } else {
                    return;
                }
            } else {
                let n = (end - st.send_next).min(room as u64);
                self.conn_sent += n;
                (st.send_next, n, false)
            };
            if st.write_closed && off + n == fin_off {
                fin = true;
            }
            append_stream_header(b, s.id, off, n, fin);
            st.take_bytes(b, n);
            if !st.fed {
                st.fed = true;
                self.fed.push(Arc::clone(s));
            }
            frames.push(SentFrame {
                id: s.id,
                len: n,
                typ: F_STREAM,
                fin,
            });
            if fin {
                st.fin_sent = true;
            }
            if n == 0 {
                return;
            }
        }
    }

    fn wake_writers(&mut self) {
        let fed = std::mem::take(&mut self.fed);
        for s in fed {
            let mut st = s.state.lock();
            st.fed = false;
            st.wake_write();
        }
    }

    fn reap(&mut self) {
        let mut sh = self.conn.shared.lock();
        let now = Instant::now();
        let slack = DEFAULT_STREAM_WINDOW
            .max(self.conn.cfg.stream_window)
            .saturating_sub(self.conn.cfg.stream_window);
        let mut done_ids = Vec::new();
        for (&id, s) in &sh.streams {
            let st = s.state.lock();
            if st.finished() {
                done_ids.push((
                    id,
                    st.consumed,
                    st.recv_high,
                    st.recv_max.saturating_add(slack),
                ));
            }
        }
        for (id, consumed, high, max) in done_ids {
            sh.conn_consumed_base = sh.conn_consumed_base.saturating_add(consumed);
            sh.streams.remove(&id);
            sh.forgotten.insert(id, GoneStream { at: now, high, max });
            sh.gone_order.push_back(id);
        }
        // The last ones stay however long: what opens one of them can still be
        // rebuilt when a line that was cut for minutes is back.
        while sh.gone_order.len() > KEPT_GONE {
            let id = sh.gone_order[0];
            if sh
                .forgotten
                .get(&id)
                .is_some_and(|g| now.saturating_duration_since(g.at) < Duration::from_secs(60))
            {
                break;
            }
            sh.forgotten.remove(&id);
            sh.gone_order.pop_front();
        }
    }

    fn late_data(&mut self, id: u64, end: u64) {
        let mut sh = self.conn.shared.lock();
        let delta = if let Some(g) = sh.forgotten.get_mut(&id)
            && end <= g.max
            && end > g.high
        {
            let d = end - g.high;
            g.high = end;
            d
        } else {
            0
        };
        if delta > 0 {
            sh.conn_consumed_base = sh.conn_consumed_base.saturating_add(delta);
            self.conn_recvd = self.conn_recvd.saturating_add(delta);
        }
    }
}

/// What each of `filling` streams may hold unsent of the connection's `buffer`. By
/// stream alone, many downloads of one client would take many times the buffer.
fn share_of(buffer: usize, filling: usize) -> usize {
    (buffer / filling.max(1)).max(LEAST_SEND_SHARE.min(buffer))
}

fn member_of(pn: u64, frames: &[Frame<'_>]) -> (u64, usize) {
    for f in frames {
        if f.typ == F_MEMBER && f.off < pn && f.id < STRIPE_MAX as u64 {
            return (pn - f.off, f.id as usize);
        }
    }
    (0, 0)
}

fn is_stripe_member(frames: &[SentFrame]) -> (bool, bool) {
    let mut is_mem = false;
    let mut must = false;
    for f in frames {
        if f.typ != F_PING {
            is_mem = true;
            must = must || f.typ != F_DATAGRAM;
        }
    }
    (is_mem, must)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::wire::{append_reset, append_stream, put_uv};

    fn config(peer_reads: PeerReads) -> Config {
        Config {
            client: false,
            send: Arc::new(|_, _| Ok(())),
            overhead: 40,
            path: {
                let path = Arc::new(cc::Estimator::new());
                Arc::new(move || Arc::clone(&path))
            },
            reporting: None,
            max_packet: Arc::new(|| 1200),
            peer_reads: Arc::new(move || peer_reads),
            stream_window: 0,
            conn_window: 0,
            send_buffer: 0,
            max_ack_delay: Duration::ZERO,
            max_streams: 0,
            reserve: None,
            tail_repair: false,
            idle_timeout: Duration::from_secs(60),
            keepalive: Duration::ZERO,
            resume: None,
        }
    }

    #[test]
    fn the_inbox_takes_used_buffers() {
        let mut inbox = Inbox::new();
        inbox.supply(&mut vec![b"what was in it before".to_vec()]);
        assert!(inbox.put(b"new", 100));
        let mut out = Vec::new();
        assert!(!inbox.take_up_to(&mut out, 1));
        assert_eq!(out, [b"new"]);
        assert_eq!(inbox.bytes, 0);
    }

    #[tokio::test]
    async fn every_stripe_is_told_of_now_and_then() {
        let all = PeerReads {
            all_stripes: true,
            lost_again: false,
        };
        for (reads, named) in [(PeerReads::default(), [32, 32]), (all, [100, 32])] {
            let mut driver = Driver::new(StreamConn::new(config(reads)));
            let now = Instant::now();
            driver.arr.add(100 * 256, now, true);
            driver.sets = (0..100).map(|i| RecvSet::new(1 + 256 * i)).collect();
            for named in named {
                let mut report = Vec::new();
                driver.append_report(&mut report, now);
                driver.reports_sent(now);
                assert!(report.len() < 1200);
                let mut packet = Vec::new();
                append_report_part(&mut packet, &report);
                let parsed = parse_packet(&packet).unwrap();
                let tally = parsed.frames[0].tally.as_ref().unwrap();
                assert_eq!(tally.stripes.len(), named);
                assert_eq!(tally.more, named < 100);
            }
        }
    }

    #[tokio::test]
    async fn stream_window_and_late_offset_bounds() {
        let conn = StreamConn::new(config(PeerReads::default()));
        conn.closed_flag.store(true, Ordering::Release);

        let mut driver = Driver::new(Arc::clone(&conn));
        let now = Instant::now();

        let mut p1 = Vec::new();
        put_uv(&mut p1, 1);
        put_uv(&mut p1, 0);
        append_stream(&mut p1, 1, 0, b"ping", false);
        append_reset(&mut p1, 1, 1);
        driver.on_packet(p1, now);
        assert_eq!(driver.conn_recvd, 4);

        let mut p2 = Vec::new();
        put_uv(&mut p2, 2);
        put_uv(&mut p2, 0);
        append_stream(&mut p2, 1, u64::MAX - 8, b"1234", false);
        driver.on_packet(p2, now);
        assert_eq!(driver.conn_recvd, 4);

        let mut p3 = Vec::new();
        put_uv(&mut p3, 3);
        put_uv(&mut p3, 0);
        append_stream(&mut p3, 3, u64::MAX - 1, b"abcd", false);
        driver.on_packet(p3, now);
        assert_eq!(driver.conn_recvd, 4);

        if let Some(s1) = driver.get_stream(1) {
            let mut st = s1.state.lock();
            st.reset_sent = true;
            st.reset_acked = true;
            st.read_closed = true;
        }
        driver.reap();
        assert_eq!(conn.shared.lock().conn_consumed_base, 4);

        let mut p4 = Vec::new();
        put_uv(&mut p4, 4);
        put_uv(&mut p4, 0);
        append_stream(&mut p4, 1, u64::MAX - 16, b"late", false);
        driver.on_packet(p4, now);
        assert_eq!(driver.conn_recvd, 4);
        assert_eq!(conn.shared.lock().conn_consumed_base, 4);
    }
}
