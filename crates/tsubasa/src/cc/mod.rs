// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Congestion control and one-way path estimator for `calibox-tsubasa`.
//!
//! Translated from `AFK-in-RL/tsubasa` `internal/cc`. Every datagram sent on a
//! path is entered via [`Estimator::on_send`], and peer reports enter via
//! [`Estimator::on_ack`]. One-way queueing delay and delivery rate are read on
//! the receiver's clock so reverse-path delay never triggers a false backoff.

pub mod chance;
pub mod pacer;
pub mod rate;
pub mod resume;
pub mod view;

pub use chance::{LOSS_ALARM, binom_row, too_few, too_many};
pub use pacer::*;
pub use rate::FIRST_WINDOW;
pub use resume::Resume;
pub use view::{INITIAL_RTT, View};

use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::cc::rate::{BbrMode, INIT_CWND_PACKETS, PHASE_UNCOUNTED, Rate, RateSample};
use crate::cc::resume::CR_PHASE;

/// How many moments an [`Estimator`] counts its loss from (`mark` / `loss_since`).
pub const MARKS: usize = 16;

const TAG_SHARE: usize = 8;
const SEND_RING: usize = 1 << 14;
const LOSS_TAU: Duration = Duration::from_secs(15);
const MIN_LOSS_PACKETS: f64 = 50.0;
const DEFAULT_MSS: usize = 1200;
/// The longest hold a report can state. One held for longer measures no round trip.
const MAX_HOLD: Duration = Duration::from_micros(u32::MAX as u64);

/// What the receiving end reports about one path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ack {
    /// Highest packet received, by the counter it was sent under.
    pub ctr: u64,
    /// That packet's number on the path (one more than packets sent before it).
    pub number: u64,
    /// Total packets received on the path.
    pub packets: u64,
    /// Total bytes received on the path.
    pub bytes: u64,
    /// Receiver's monotonic clock when `ctr` arrived.
    pub recv_at: Duration,
    /// How long the receiver held the report before sending it.
    pub hold: Duration,
}

/// What one report told the sender.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Round trip of the reported packet with receiver hold removed; zero if
    /// the packet was not tracked.
    pub rtt: Duration,
    /// Queueing delay on the way to the receiver; valid when `rtt > 0`.
    pub queue: Duration,
}

#[derive(Clone, Copy, Debug, Default)]
struct SentTag {
    n: u32,
    delivered: u64,
    recv_at_ns: i128,
    sent_at_ns: i128,
    clocked: bool,
    limited: bool,
    phase: u8,
    cycle: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct SendInfo {
    ctr: u64,
    at_ns: i128,
    sum: u64,
    tag: u32,
    bytes: u16,
    set: bool,
    told: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct LossBucket {
    sent: f64,
    recv: f64,
}

/// Minimum of samples over the last one to two windows using two rotating
/// halves. Stores signed nanoseconds so receiver/sender clock offsets of either
/// sign never underflow.
#[derive(Clone, Debug)]
struct WindowedMin {
    window: Duration,
    cur: i128,
    prev: i128,
    cur_at: Option<Instant>,
    have_cur: bool,
    have_prev: bool,
}

impl WindowedMin {
    fn new(window: Duration) -> Self {
        Self {
            window,
            cur: 0,
            prev: 0,
            cur_at: None,
            have_cur: false,
            have_prev: false,
        }
    }

    fn add(&mut self, v: i128, now: Instant) -> i128 {
        if !self.have_cur {
            self.cur = v;
            self.cur_at = Some(now);
            self.have_cur = true;
        } else if self
            .cur_at
            .is_some_and(|at| now.saturating_duration_since(at) > self.window)
        {
            self.prev = self.cur;
            self.have_prev = true;
            self.cur = v;
            self.cur_at = Some(now);
        } else if v < self.cur {
            self.cur = v;
        }
        if self.have_prev && self.prev < self.cur {
            self.prev
        } else {
            self.cur
        }
    }

    fn min(&self) -> Option<i128> {
        if !self.have_cur {
            return None;
        }
        if self.have_prev && self.prev < self.cur {
            Some(self.prev)
        } else {
            Some(self.cur)
        }
    }
}

#[inline]
fn signed_duration_ns(later: Instant, earlier: Instant) -> i128 {
    if later >= earlier {
        later.duration_since(earlier).as_nanos() as i128
    } else {
        -(earlier.duration_since(later).as_nanos() as i128)
    }
}

#[inline]
fn ns_to_duration(ns: i128) -> Duration {
    if ns <= 0 {
        Duration::ZERO
    } else if ns > u64::MAX as i128 {
        Duration::from_nanos(u64::MAX)
    } else {
        Duration::from_nanos(ns as u64)
    }
}

pub(crate) struct EstimatorInner {
    sent: Vec<SendInfo>,
    tags: Vec<SentTag>,
    tag: SentTag,
    retag: bool,

    pub(crate) last_rtt: Duration,
    rtt_samples: u64,
    pub(crate) srtt: Duration,
    pub(crate) rttvar: Duration,

    pub(crate) sum: u64,
    pub(crate) ack_sum: u64,
    last_sent_at_ns: i128,
    pub(crate) limited_until: u64,
    pub(crate) told: bool,
    pub(crate) fated: u64,
    pub(crate) lost: u64,
    late: u64,
    pub(crate) rate: Rate,
    pub(crate) held_at: Option<Instant>,

    epoch: Option<Instant>,

    owd: WindowedMin,
    /// Shortest raw round trip of the last ten to twenty seconds.
    least: WindowedMin,
    pub(crate) queue: Duration,

    pub(crate) last: Ack,
    have_last: bool,
    first: bool,

    loss_sent: f64,
    loss_recv: f64,
    loss_counted: f64,
    loss_at: Option<Instant>,
    since: [LossBucket; MARKS],
}

impl EstimatorInner {
    fn new(mss: usize, epoch: Option<Instant>) -> Self {
        Self {
            sent: Vec::new(),
            tags: Vec::new(),
            tag: SentTag::default(),
            retag: false,
            last_rtt: Duration::ZERO,
            rtt_samples: 0,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            sum: 0,
            ack_sum: 0,
            last_sent_at_ns: 0,
            limited_until: 0,
            told: false,
            fated: 0,
            lost: 0,
            late: 0,
            rate: Rate::new(mss),
            held_at: None,
            epoch,
            owd: WindowedMin::new(Duration::from_secs(10)),
            least: WindowedMin::new(Duration::from_secs(10)),
            queue: Duration::ZERO,
            last: Ack::default(),
            have_last: false,
            first: true,
            loss_sent: 0.0,
            loss_recv: 0.0,
            loss_counted: 0.0,
            loss_at: None,
            since: [LossBucket::default(); MARKS],
        }
    }

    fn lengthen(&mut self) {
        let new_sent_len = self.sent.len() * 2;
        let new_tags_len = self.tags.len() * 2;
        let mut sent = vec![SendInfo::default(); new_sent_len];
        let mut tags = vec![SentTag::default(); new_tags_len];
        let sent_mask = (new_sent_len - 1) as u64;
        for si in &self.sent {
            if si.set {
                sent[(si.ctr & sent_mask) as usize] = *si;
            }
        }
        let tags_mask = new_tags_len - 1;
        for g in &self.tags {
            if g.n != 0 {
                tags[(g.n as usize) & tags_mask] = *g;
            }
        }
        self.sent = sent;
        self.tags = tags;
    }

    fn tag_of(&self, n: u32) -> Option<SentTag> {
        if n == 0 || self.tags.is_empty() {
            return None;
        }
        let g = self.tags[(n as usize) & (self.tags.len() - 1)];
        if g.n == n { Some(g) } else { None }
    }

    fn sent_index(&self, ctr: u64) -> Option<usize> {
        if self.sent.is_empty() {
            return None;
        }
        let idx = (ctr & (self.sent.len() - 1) as u64) as usize;
        let si = self.sent[idx];
        if si.set && si.ctr == ctr {
            Some(idx)
        } else {
            None
        }
    }

    fn decay_loss(&mut self, now: Instant) {
        if let Some(loss_at) = self.loss_at {
            let decay = (-now.saturating_duration_since(loss_at).as_secs_f64()
                / LOSS_TAU.as_secs_f64())
            .exp();
            self.loss_sent *= decay;
            self.loss_recv *= decay;
            for b in &mut self.since {
                b.sent *= decay;
                b.recv *= decay;
            }
        }
        self.loss_at = Some(now);
    }

    fn span(&mut self, a: Ack) {
        let mut from = self.last.number;
        let to = a.number;
        let sent = to - from;
        let got = (a.packets - self.last.packets).saturating_add(self.late);
        let arrived = got.min(sent);
        self.late = got - arrived;
        self.fated = self.fated.saturating_add(sent);
        self.lost = self.lost.saturating_add(sent - arrived);
        let share = arrived as f64 / sent as f64;

        if self.sent.is_empty() {
            return;
        }
        let ring = self.sent.len() as u64;
        if sent > ring {
            from = to - ring;
        }
        let mask = ring - 1;
        let base = a.ctr.wrapping_sub(a.number);
        let mut kinds: Vec<(u8, u8, f64)> = Vec::new();
        for n in (from + 1)..=to {
            let ctr = base.wrapping_add(n);
            let si = self.sent[(ctr & mask) as usize];
            if !si.set || si.ctr != ctr {
                continue;
            }
            let (phase, cycle) = if let Some(g) = self.tag_of(si.tag) {
                (g.phase, g.cycle)
            } else {
                (PHASE_UNCOUNTED, 0)
            };
            match kinds.last_mut() {
                Some(last) if last.0 == phase && last.1 == cycle => {
                    last.2 += si.bytes as f64;
                }
                _ => kinds.push((phase, cycle, si.bytes as f64)),
            }
        }
        for (phase, cycle, bytes) in kinds {
            let delivered = bytes * share;
            let lost = bytes - delivered;
            self.rate.fate_of(phase, delivered, lost);
            self.rate.cycle_fate_of(cycle, phase, delivered, lost);
            if phase == CR_PHASE {
                self.rate.cr_fate(delivered, lost);
            }
        }
    }
}

/// Thread-safe per-path congestion and loss estimator.
pub struct Estimator {
    pub(crate) inner: Mutex<EstimatorInner>,
}

impl Default for Estimator {
    fn default() -> Self {
        Self::new()
    }
}

impl Estimator {
    /// Returns an `Estimator` with 10-second min/max windows and default 1200-byte MSS.
    pub fn new() -> Self {
        Self::with_mss(DEFAULT_MSS)
    }

    /// Returns an `Estimator` configured with the given datagram MSS.
    pub fn with_mss(mss: usize) -> Self {
        let mss = if mss > 0 { mss } else { DEFAULT_MSS };
        Self {
            inner: Mutex::new(EstimatorInner::new(mss, None)),
        }
    }

    /// Returns an `Estimator` sharing a session's clock zero so [`Estimator::out`]
    /// can be compared across paths.
    pub fn new_at(epoch: Instant) -> Self {
        Self {
            inner: Mutex::new(EstimatorInner::new(DEFAULT_MSS, Some(epoch))),
        }
    }

    /// Tells the estimator how large the path's datagrams are.
    pub fn sizes(&self, mss: usize) {
        let mut g = self.inner.lock();
        if mss > 0 && g.rate.mss != mss {
            g.rate.mss = mss;
            g.rate.init_cwnd = INIT_CWND_PACKETS * mss;
        }
    }

    /// Alias for [`Estimator::sizes`].
    #[inline]
    pub fn set_mss(&self, mss: usize) {
        self.sizes(mss);
    }

    /// Records that packet `ctr` of wire size `size` bytes left at `now`.
    /// When `filler` is `true`, the packet was not sent because data was
    /// waiting (keepalive, report, ping).
    pub fn on_send(&self, ctr: u64, size: usize, filler: bool, now: Instant) {
        let mut g = self.inner.lock();
        let epoch = *g.epoch.get_or_insert(now);
        if g.sent.is_empty() {
            g.sent = vec![SendInfo::default(); SEND_RING];
            g.tags = vec![SentTag::default(); SEND_RING / TAG_SHARE];
        }
        let at_ns = signed_duration_ns(now, epoch);
        let idle = g.sum == g.ack_sum;
        let limited = filler || g.limited_until > 0 || g.rate.mode == BbrMode::ProbeRTT;
        let (phase, cycle) = if filler {
            (g.rate.phase(true), 0)
        } else {
            (g.rate.send_phase(limited), g.rate.cycle_id(limited))
        };
        if g.retag
            || idle
            || g.tag.n == 0
            || g.tag.limited != limited
            || g.tag.phase != phase
            || g.tag.cycle != cycle
        {
            let mut t = SentTag {
                n: g.tag.n.wrapping_add(1).max(1),
                delivered: g.last.bytes,
                recv_at_ns: g.last.recv_at.as_nanos() as i128,
                sent_at_ns: g.last_sent_at_ns,
                clocked: g.have_last,
                limited,
                phase,
                cycle,
            };
            if idle {
                t.sent_at_ns = at_ns;
                if let Some(d) = g.owd.min() {
                    t.recv_at_ns = at_ns + d;
                    t.clocked = true;
                } else {
                    t.clocked = false;
                }
            }
            g.tag = t;
            g.retag = false;
            let t_idx = (t.n as usize) & (g.tags.len() - 1);
            g.tags[t_idx] = t;
        }
        if phase == CR_PHASE {
            g.rate.cr.sent += size as f64;
        }
        if !filler {
            g.sum += size as u64;
        }
        let mask = (g.sent.len() - 1) as u64;
        let mut idx = (ctr & mask) as usize;
        let prev = g.sent[idx];
        if prev.set && prev.sum > g.ack_sum && (g.sum - g.ack_sum) as usize <= 2 * g.rate.cwnd() {
            g.lengthen();
            idx = (ctr & (g.sent.len() - 1) as u64) as usize;
        }
        let tag_n = g.tag.n;
        let sum = g.sum;
        g.sent[idx] = SendInfo {
            ctr,
            at_ns,
            sum,
            tag: tag_n,
            bytes: size.min(u16::MAX as usize) as u16,
            set: true,
            told: false,
        };
    }

    /// Processes a receiver report `ack` observed at `now` and returns the RTT
    /// and one-way queueing sample for the reported packet.
    pub fn on_ack(&self, ack: Ack, now: Instant) -> Sample {
        let mut g = self.inner.lock();
        let mut sample = Sample::default();
        let mut rs = RateSample::default();

        let si_opt = g.sent_index(ack.ctr).and_then(|idx| {
            let si = g.sent[idx];
            if si.told || ack.hold >= MAX_HOLD {
                None
            } else {
                Some((idx, si))
            }
        });

        let epoch = g.epoch;
        if let (Some(epoch), Some((idx, si))) = (epoch, si_opt) {
            let now_ns = signed_duration_ns(now, epoch);
            let elapsed_ns = now_ns - si.at_ns;
            if elapsed_ns >= 0 {
                let elapsed = ns_to_duration(elapsed_ns);
                let rtt = elapsed
                    .saturating_sub(ack.hold)
                    .max(Duration::from_micros(1));
                sample.rtt = rtt;
                g.last_rtt = rtt;
                g.rtt_samples += 1;
                if g.srtt.is_zero() {
                    g.srtt = rtt;
                    g.rttvar = rtt / 2;
                } else {
                    let abs_diff = g.srtt.abs_diff(rtt);
                    g.rttvar = (g.rttvar * 3 + abs_diff) / 4;
                    g.srtt = (g.srtt * 7 + rtt) / 8;
                }
                let owd_ns = ack.recv_at.as_nanos() as i128 - si.at_ns;
                let owd_min_ns = g.owd.add(owd_ns, now);
                sample.queue = ns_to_duration(owd_ns - owd_min_ns);
                g.queue = sample.queue;
                rs.rtt = rtt;
                let base = g.least.add(rtt.as_nanos() as i128, now);
                rs.out = ns_to_duration(base).saturating_add(sample.queue);
                rs.queue = sample.queue;
                g.rate.cr_rtt(rs.out);
            }
            g.sent[idx].told = true;
        }

        if g.have_last
            && (ack.bytes < g.last.bytes
                || ack.packets < g.last.packets
                || ack.number < g.last.number)
        {
            return sample;
        }

        if let Some((_, si)) = si_opt {
            if let Some(tag) = g.tag_of(si.tag) {
                let interval_ns = if tag.clocked {
                    ack.recv_at.as_nanos() as i128 - tag.recv_at_ns
                } else if let Some(epoch) = epoch {
                    signed_duration_ns(now, epoch) - tag.sent_at_ns
                } else {
                    0
                };
                let interval_ns = interval_ns.max(si.at_ns - tag.sent_at_ns);
                let floor = if g.rate.min_rtt.is_zero() {
                    Duration::from_millis(1)
                } else {
                    g.rate.min_rtt
                };
                let half_floor_ns = (floor / 2).as_nanos() as i128;
                if interval_ns >= half_floor_ns && interval_ns > 0 && ack.bytes > tag.delivered {
                    rs.rate = (ack.bytes - tag.delivered) as f64 / (interval_ns as f64 * 1e-9);
                }
                rs.prior_delivered = tag.delivered;
                rs.app_limited = tag.limited;
            }
            if si.sum > g.ack_sum {
                g.ack_sum = si.sum;
            }
            g.last_sent_at_ns = si.at_ns;
        }

        if g.limited_until > 0 && ack.bytes > g.limited_until {
            g.limited_until = 0;
        }

        let advanced = !g.have_last || ack.bytes > g.last.bytes || ack.number > g.last.number;
        if g.have_last || g.first {
            let sent = ack.number - g.last.number;
            if sent > 0 {
                g.decay_loss(now);
                let recv = (ack.packets - g.last.packets) as f64;
                let sent_f = sent as f64;
                g.loss_sent += sent_f;
                g.loss_counted += sent_f;
                g.loss_recv += recv;
                for b in &mut g.since {
                    b.sent += sent_f;
                    b.recv += recv;
                }
                g.span(ack);
            } else {
                g.late = g.late.saturating_add(ack.packets - g.last.packets);
            }
        } else {
            g.decay_loss(now);
        }

        g.last = ack;
        g.have_last = true;
        g.first = false;
        g.retag = true;

        if advanced {
            let inflight = g.sum.saturating_sub(g.ack_sum) as usize;
            g.rate.on_ack(now, ack.bytes, rs, inflight);
        }
        sample
    }

    /// Decayed packet loss fraction in `0.0..=1.0`, and whether enough packets
    /// have been observed (`>= 50`).
    pub fn loss(&self) -> (f64, bool) {
        let g = self.inner.lock();
        if g.loss_sent < MIN_LOSS_PACKETS {
            return (0.0, false);
        }
        ((1.0 - g.loss_recv / g.loss_sent).clamp(0.0, 1.0), true)
    }

    /// Resets the `i`-th loss marker so [`Estimator::loss_since`] measures loss
    /// from now on.
    pub fn mark(&self, i: usize) {
        let mut g = self.inner.lock();
        g.since[i] = LossBucket::default();
    }

    /// Returns `(loss, packets)` observed since [`Estimator::mark(i)`], decayed
    /// with the same time constant as [`Estimator::loss`].
    pub fn loss_since(&self, i: usize) -> (f64, f64) {
        let g = self.inner.lock();
        let s = g.since[i];
        if s.sent <= 0.0 {
            return (0.0, 0.0);
        }
        ((1.0 - s.recv / s.sent).clamp(0.0, 1.0), s.sent)
    }

    /// Starts a new count on the next report so packets sent into an outage are
    /// not attributed to path loss.
    pub fn skip_outage(&self) {
        self.inner.lock().have_last = false;
    }

    /// Shortest one-way delay plus clock offset in signed nanoseconds over the
    /// last window or two; comparable across estimators created with the same
    /// [`Estimator::new_at`] epoch.
    pub fn out_ns(&self) -> Option<i128> {
        self.inner.lock().owd.min()
    }

    /// Forgets all path measurements while keeping the send ring and clock zero.
    pub fn reset(&self) {
        let mut g = self.inner.lock();
        let mss = g.rate.mss;
        let window = g.owd.window;
        g.last_rtt = Duration::ZERO;
        g.queue = Duration::ZERO;
        g.srtt = Duration::ZERO;
        g.rttvar = Duration::ZERO;
        g.owd = WindowedMin::new(window);
        g.loss_sent = 0.0;
        g.loss_recv = 0.0;
        g.loss_counted = 0.0;
        g.have_last = false;
        g.since = [LossBucket::default(); MARKS];
        g.last = Ack::default();
        g.last_sent_at_ns = 0;
        g.ack_sum = g.sum;
        g.limited_until = 0;
        g.late = 0;
        g.retag = true;
        g.rate = Rate::new(mss);
    }

    /// Total un-aged packets loss has been measured on since creation or reset.
    pub fn loss_counted(&self) -> f64 {
        self.inner.lock().loss_counted
    }

    /// Forgets the loss measured so far.
    pub fn reset_loss(&self) {
        let mut g = self.inner.lock();
        g.loss_sent = 0.0;
        g.loss_recv = 0.0;
        g.have_last = false;
    }

    /// Effective decayed packet count behind [`Estimator::loss`].
    pub fn loss_samples(&self) -> f64 {
        self.inner.lock().loss_sent
    }

    /// Path minimum RTT as held by the rate controller.
    pub fn min_rtt(&self) -> Duration {
        self.inner.lock().rate.min_rtt
    }

    /// Most recent RTT sample.
    pub fn last_rtt(&self) -> Duration {
        self.inner.lock().last_rtt
    }

    /// Total RTT samples recorded.
    pub fn rtt_samples(&self) -> u64 {
        self.inner.lock().rtt_samples
    }

    /// Estimated bottleneck delivery rate in bytes/sec (`0.0` if unknown).
    pub fn btl_bw(&self) -> f64 {
        self.inner.lock().rate.bw.get()
    }
}

/// Loss tally counted directly at the receiver over approximately `LOSS_TAU`.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    sent: f64,
    recv: f64,
    counted: f64,
    at: Option<Instant>,
    last_sent: u64,
    last_recv: u64,
    have: bool,
}

impl Tally {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, sent: u64, recv: u64, now: Instant) {
        let step = LOSS_TAU / 1000;
        match self.at {
            None => self.at = Some(now),
            Some(at) if now.saturating_duration_since(at) > step => {
                let decay = (-now.saturating_duration_since(at).as_secs_f64()
                    / LOSS_TAU.as_secs_f64())
                .exp();
                self.sent *= decay;
                self.recv *= decay;
                self.at = Some(now);
            }
            Some(_) => {}
        }
        if self.have && sent >= self.last_sent && recv >= self.last_recv {
            let ds = (sent - self.last_sent) as f64;
            let dr = (recv - self.last_recv) as f64;
            self.sent += ds;
            self.recv += dr;
            self.counted += ds;
        }
        self.last_sent = sent;
        self.last_recv = recv;
        self.have = true;
    }

    pub fn loss(&self) -> (f64, f64, bool) {
        if self.sent < MIN_LOSS_PACKETS {
            return (0.0, self.sent, false);
        }
        (
            (1.0 - self.recv / self.sent).clamp(0.0, 1.0),
            self.sent,
            true,
        )
    }

    pub fn counted(&self) -> f64 {
        self.counted
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cc::rate::{BBR_HIGH_GAIN, CycleFate, PROBE_BW_GAINS, PhaseFate};
    use crate::cc::resume::CrState;
    use std::collections::HashMap;

    const RECEIVER_CLOCK_AHEAD: Duration =
        Duration::from_nanos((7 * 3600 * 1_000_000 + 123) * 1_000);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    struct SimPath {
        e: Estimator,
        base: Instant,
        sent_at: HashMap<u64, Duration>,
        size: HashMap<u64, usize>,
        packets: u64,
        bytes: u64,
    }

    impl SimPath {
        fn new() -> Self {
            Self {
                e: Estimator::new(),
                base: Instant::now(),
                sent_at: HashMap::new(),
                size: HashMap::new(),
                packets: 0,
                bytes: 0,
            }
        }

        fn send(&mut self, ctr: u64, size: usize, at: Duration) {
            self.e.on_send(ctr, size, false, self.base + at);
            self.sent_at.insert(ctr, at);
            self.size.insert(ctr, size);
        }

        fn ack(
            &mut self,
            ctr: u64,
            out: Duration,
            hold: Duration,
            back: Duration,
            counted: &[u64],
        ) -> Sample {
            for &c in counted.iter().chain(std::iter::once(&ctr)) {
                self.packets += 1;
                self.bytes += self.size[&c] as u64;
            }
            let arrived = self.sent_at[&ctr] + out;
            self.e.on_ack(
                Ack {
                    ctr,
                    number: ctr,
                    packets: self.packets,
                    bytes: self.bytes,
                    recv_at: arrived + RECEIVER_CLOCK_AHEAD,
                    hold,
                },
                self.base + arrived + hold + back,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn flow(
            &mut self,
            first: u64,
            n: usize,
            size: usize,
            start: Duration,
            gap: Duration,
            out: Duration,
            back: impl Fn(usize) -> Duration,
        ) {
            let mut next = 0;
            for i in 0..n {
                let at = start + gap * i as u32;
                while next < i && start + gap * next as u32 + out + back(next) <= at {
                    let b = back(next);
                    self.ack(first + next as u64, out, Duration::ZERO, b, &[]);
                    next += 1;
                }
                self.send(first + i as u64, size, at);
            }
            while next < n {
                let b = back(next);
                self.ack(first + next as u64, out, Duration::ZERO, b, &[]);
                next += 1;
            }
        }
    }

    #[test]
    fn rate_is_measured_by_receiver_clock() {
        for (name, slowing) in [("steady", false), ("slowing", true)] {
            let mut p = SimPath::new();
            p.flow(1, 400, 1000, Duration::ZERO, ms(10), ms(25), |i| {
                if slowing { ms(25 + i as u64) } else { ms(25) }
            });
            let got = p.e.btl_bw();
            assert!(
                (99_000.0..=101_000.0).contains(&got),
                "way back {name}: rate {got:.0} B/s, want ~100000"
            );
        }
    }

    #[test]
    fn queue_is_way_out_only() {
        let mut p = SimPath::new();
        let mut at = Duration::ZERO;
        let mut next = |out: Duration, back: Duration| {
            at += ms(10);
            let ctr = at.as_millis() as u64 / 10;
            p.send(ctr, 1000, at);
            p.ack(ctr, out, Duration::ZERO, back, &[])
        };
        for _ in 0..5 {
            assert_eq!(next(ms(20), ms(20)).queue, Duration::ZERO);
        }
        for _ in 0..5 {
            let s = next(ms(20), ms(120));
            assert_eq!(s.queue, Duration::ZERO);
            assert_eq!(s.rtt, ms(140));
        }
        for _ in 0..5 {
            assert_eq!(next(ms(70), ms(20)).queue, ms(50));
        }
        assert_eq!(p.e.view().queue, ms(50));
    }

    #[test]
    fn random_loss_keeps_full_rate() {
        let mut r = Rate::new(1200);
        let now = Instant::now();
        r.mode = BbrMode::ProbeBW;
        r.bw.reset(0, 10_000_000.0);
        r.min_rtt = ms(100);
        r.min_at = Some(now);
        r.filled = true;
        r.path_sampled = true;
        // Same 20% loss across down, cruise, and probe: line, not knee.
        for i in 1..=6 {
            let c = CycleFate {
                n: i,
                id: i as u8,
                full: true,
                cruise: ms(500),
                fate: [
                    PhaseFate {
                        delivered: 800_000.0,
                        lost: 200_000.0,
                    },
                    PhaseFate {
                        delivered: 4_000_000.0,
                        lost: 1_000_000.0,
                    },
                    PhaseFate {
                        delivered: 1_000_000.0,
                        lost: 250_000.0,
                    },
                ],
            };
            r.judge_cycle(c);
        }
        assert_eq!(r.knee, 0.0, "random loss must not set a limiter knee");
        assert!(
            (r.bw.get() - 10_000_000.0).abs() < 1.0,
            "bandwidth should remain full"
        );
    }

    #[test]
    fn policer_knee_caps_rate() {
        let mut r = Rate::new(1200);
        let now = Instant::now();
        r.mode = BbrMode::ProbeBW;
        r.bw.reset(0, 10_000_000.0);
        r.min_rtt = ms(100);
        r.min_at = Some(now);
        r.filled = true;
        r.path_sampled = true;
        // Down loses 0%, cruise loses 20% (delivers 8 MB/s), probe loses 36% (extra dropped).
        for i in 1..=4 {
            let c = CycleFate {
                n: i,
                id: i as u8,
                full: true,
                cruise: ms(500),
                fate: [
                    PhaseFate {
                        delivered: 1_000_000.0,
                        lost: 0.0,
                    },
                    PhaseFate {
                        delivered: 4_000_000.0,
                        lost: 1_000_000.0,
                    },
                    PhaseFate {
                        delivered: 4_000_000.0,
                        lost: 2_250_000.0,
                    },
                ],
            };
            r.judge_cycle(c);
        }
        assert!(r.knee > 0.0, "policer must set a knee");
        assert!(
            (r.knee - 8_000_000.0).abs() < 100_000.0,
            "knee = {}, want ~8e6",
            r.knee
        );
        assert_eq!(r.bw.get(), r.knee);
    }

    #[test]
    fn careful_resume_empty_validation_retreats_cleanly() {
        let mut p = SimPath::new();
        p.e.resume(Resume {
            bandwidth: 4e6,
            min_rtt: ms(100),
            loss: 0.2,
            seen: 0.0,
        });
        p.e.on_send(1, 64, true, p.base);
        p.sent_at.insert(1, Duration::ZERO);
        p.size.insert(1, 64);
        p.ack(1, ms(50), Duration::ZERO, ms(50), &[]);
        p.e.offer(1 << 20, p.base + ms(100));
        let v = p.e.view();
        assert_eq!(v.resume, "jumped");
        assert!(p.e.inner.lock().rate.hold);

        p.e.offer(1 << 20, p.base + ms(200));
        let v = p.e.view();
        assert_eq!(v.resume, "not used: nothing sent");
        assert_eq!(p.e.inner.lock().rate.cr.state, CrState::Done);
        assert!(!p.e.inner.lock().rate.hold);
        assert_eq!(v.bandwidth, 0.0);
        assert!(!v.loss_known);
        assert_eq!(v.loss_factor, 1.0);
        assert_eq!(p.e.inner.lock().rate.pacing_gain, BBR_HIGH_GAIN);

        p.flow(2, 100, 1000, ms(200), ms(10), ms(50), |_| ms(50));
        assert!(p.e.view().filled);
    }

    #[test]
    fn careful_resume_small_burst_validates_and_retreats_on_loss() {
        // Validated path.
        let mut p = SimPath::new();
        p.e.resume(Resume {
            bandwidth: 4e6,
            min_rtt: ms(100),
            loss: 0.05,
            seen: 0.0,
        });
        p.e.on_send(1, 64, true, p.base);
        p.sent_at.insert(1, Duration::ZERO);
        p.size.insert(1, 64);
        p.ack(1, ms(50), Duration::ZERO, ms(50), &[]);
        p.e.offer(1 << 20, p.base + ms(100));
        p.send(2, 1200, ms(105));
        p.send(3, 1200, ms(110));
        p.ack(2, ms(40), Duration::ZERO, ms(40), &[]);
        p.ack(3, ms(40), Duration::ZERO, ms(40), &[]);
        p.e.offer(1 << 20, p.base + ms(200));
        let v = p.e.view();
        assert_eq!(v.resume, "validated");
        assert_eq!(p.e.inner.lock().rate.ceiling, 4e6);

        // Retreated path (50% loss).
        let mut q = SimPath::new();
        q.e.resume(Resume {
            bandwidth: 4e6,
            min_rtt: ms(100),
            loss: 0.2,
            seen: 0.0,
        });
        q.e.on_send(1, 64, true, q.base);
        q.sent_at.insert(1, Duration::ZERO);
        q.size.insert(1, 64);
        q.ack(1, ms(50), Duration::ZERO, ms(50), &[]);
        q.e.offer(1 << 20, q.base + ms(100));
        q.send(2, 1200, ms(105));
        q.send(3, 1200, ms(110));
        q.ack(3, ms(40), Duration::ZERO, ms(40), &[]);
        q.e.offer(1 << 20, q.base + ms(200));
        let v = q.e.view();
        assert_eq!(v.resume, "retreated");
        assert!(v.loss_known);
        assert!((v.loss_below - 0.2).abs() < 1e-9);
        assert!((v.loss_factor - 1.25).abs() < 1e-9);
    }

    #[test]
    fn probe_queue_ignores_skipped_cycle() {
        let now = Instant::now();
        let mut r = Rate::new(1200);
        r.min_rtt = ms(100);
        r.min_at = Some(now);
        r.bw.update(0, 4e6);
        r.filled = true;
        r.path_sampled = true;
        r.gap(Duration::from_micros(2500)); // keep = 5ms
        r.mode = BbrMode::ProbeBW;
        r.cwnd_gain = 2.0;
        r.fruitless = 1;
        r.cycle_idx = 0;
        r.begin_cycle(true);
        r.pacing_gain = 1.0;
        r.cycle_at = Some(now);
        assert!(r.skip);

        let mut t = now;
        let step = |r: &mut Rate, t: &mut Instant, q: Duration| {
            *t += ms(101);
            let inflight = r.bdp_gain(1.25);
            r.on_ack(
                *t,
                0,
                RateSample {
                    rtt: ms(100),
                    out: ms(100) + q,
                    queue: q,
                    ..RateSample::default()
                },
                inflight,
            );
        };
        step(&mut r, &mut t, Duration::ZERO);
        step(&mut r, &mut t, ms(20));
        for _ in 0..PROBE_BW_GAINS.len() {
            if r.cycle_idx == 0 {
                break;
            }
            step(&mut r, &mut t, Duration::ZERO);
        }
        assert_eq!(r.cycle_idx, 0);
        assert!(!r.skip);
        step(&mut r, &mut t, Duration::ZERO);
        step(&mut r, &mut t, Duration::ZERO);
        assert!(!r.queues);
        assert!((r.gain() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn tally_tracks_loss_and_ignores_restart() {
        let mut tl = Tally::new();
        let mut now = Instant::now();
        assert!(!tl.loss().2);
        tl.add(0, 0, now);
        for i in 1..=100 {
            now += ms(10);
            tl.add(10 * i, 9 * i, now);
        }
        let (loss, n, ok) = tl.loss();
        assert!(ok && (0.099..=0.101).contains(&loss) && n >= 900.0);
        tl.add(5, 5, now);
        let (l2, _, _) = tl.loss();
        assert!((0.099..=0.101).contains(&l2));
        tl.reset();
        assert!(!tl.loss().2);
    }

    #[test]
    fn a_queue_on_the_way_back_is_no_queue_of_the_senders() {
        // 10 MB/s and 40 ms there and back; from the third second on every report waits
        // 60 ms more behind an upload.
        let start = Instant::now();
        let mut e = Rate::new(1200);
        let mut delivered = 0u64;
        for i in 0..2000u64 {
            let late = if i > 600 { ms(60) } else { Duration::ZERO };
            delivered += 50_000;
            let rs = RateSample {
                rate: 10e6,
                prior_delivered: delivered.saturating_sub(400_000),
                rtt: ms(40) + late,
                out: ms(40),
                ..RateSample::default()
            };
            e.fate_of(PHASE_UNCOUNTED, 50_000.0, 0.0);
            e.on_ack(start + ms(5 * i), delivered, rs, 400_000);
            assert!(i < 50 || e.mode != BbrMode::ProbeRTT);
        }
        assert_eq!(e.min_rtt, ms(40));
        let waits = e.unheard() as f64 / 600_000.0;
        assert!((0.95..1.3).contains(&waits), "{waits}");
        assert!(e.cwnd() >= 1_000_000);

        // Then hardly anything arrives any more, and its reports come two seconds late:
        // the window does not grow by what the path once took.
        let end = start + ms(10_000);
        for i in 0..60u64 {
            delivered += 1_000;
            let rs = RateSample {
                rate: 1e4,
                prior_delivered: delivered.saturating_sub(1_000),
                rtt: ms(2040),
                out: ms(40),
                ..RateSample::default()
            };
            e.fate_of(PHASE_UNCOUNTED, 1_000.0, 0.0);
            e.on_ack(end + ms(100 * i), delivered, rs, 400_000);
        }
        assert!(e.unheard() <= 50_000, "{}", e.unheard());
    }
}
