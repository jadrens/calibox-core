//! How fast FEC mode sends, after BBR (draft-ietf-ccwg-bbr), from which the gains are taken.
//!
//! The rate follows what the path delivers and not whether packets get lost. To deliver as much
//! on a path that loses packets by itself, more has to be sent. A path that is sent too much
//! loses packets as well, but no longer when less is sent. So of the losses only as many are
//! made up for as there are while the flow sends less than is delivered, which it does
//! regularly to empty the queue that its search for more bandwidth has built up.

use std::collections::VecDeque;
use std::time::Duration;

use crate::arq::DeliveryRateSample;
use crate::clock::Instant;
use crate::config::{Startup, StartupOverrides};
use crate::path_cache::PathProfile;

const STARTUP_GAIN: f64 = 2.77;
/// While a long queue may still turn out to be a receiver that stalled for a moment (as the
/// conservative slow start of RFC 9406, which grows a quarter as fast).
const DOUBT_GAIN: f64 = 1.0 + (STARTUP_GAIN - 1.0) / 4.0;
const DRAIN_GAIN: f64 = 0.5;
const UP_GAIN: f64 = 1.25;
const DOWN_GAIN: f64 = 0.75;
/// Slightly less than delivered, so that no queue remains.
const CRUISE_GAIN: f64 = 0.99;
/// Growth in a round that shows there is more to find.
const GROWTH: f64 = 1.25;
const ROUNDS_WITHOUT_GROWTH: u32 = 3;
/// The same for a round with `UP_GAIN`. A full path delivers what it did before, give or take.
const UP_GROWTH: f64 = 1.1;
const PROBE_INTERVAL: Duration = Duration::from_millis(2_500);
/// Standard errors that chance hardly exceeds.
const SIGNIFICANT: f64 = 3.0;

/// Share of packets that got lost lately.
#[derive(Debug, Default)]
pub struct Loss {
    last: VecDeque<bool>,
    lost: usize,
}

impl Loss {
    pub const PACKETS: usize = 512;

    pub fn add(&mut self, lost: bool) {
        self.last.push_back(lost);
        self.lost += usize::from(lost);
        if self.last.len() > Self::PACKETS && self.last.pop_front() == Some(true) {
            self.lost -= 1;
        }
    }

    /// `n` of those that were lost have arrived after all.
    fn found(&mut self, n: usize) {
        let n = n.min(self.lost);
        for lost in self.last.iter_mut().rev().filter(|lost| **lost).take(n) {
            *lost = false;
        }
        self.lost -= n;
    }

    pub fn any(&self) -> bool {
        self.lost > 0
    }

    /// With the prior of Jeffreys, as a path without a loss yet is not one that never loses.
    pub fn rate(&self) -> f64 {
        (self.lost as f64 + 0.5) / (self.last.len() as f64 + 1.0)
    }

    fn at_most(&self) -> f64 {
        let p = self.rate();
        p + SIGNIFICANT * (p * (1.0 - p) / (self.last.len() as f64 + 1.0)).sqrt()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    Cruise,
    Up,
    Down,
}

/// What an acknowledgement told.
pub struct Ack<'a> {
    pub now: Instant,
    pub largest_acked: u64,
    /// Number of the next packet to be sent.
    pub next_pn: u64,
    pub sample: DeliveryRateSample,
    /// The last RTT if it is a new one, and the least one.
    pub rtt: Option<Duration>,
    pub min_rtt: Duration,
    /// How long packets wait in a queue, and by how much the RTT varies without one.
    pub queue: Duration,
    pub jitter: Duration,
    pub in_flight: u64,
    /// When the packets were sent that arrived or got lost.
    pub arrived: &'a [Instant],
    pub lost: &'a [Instant],
    /// How many arrived that were taken for lost before.
    pub found: usize,
    /// The connection has no other path.
    pub alone: bool,
}

#[derive(Debug)]
pub struct RateController {
    /// What may be sent at once on an unknown path.
    first_flight: u64,
    /// From an earlier connection, until an RTT shows that the path is the same.
    resume: Option<PathProfile>,
    state: State,
    since: Instant,
    min_rtt: Duration,
    /// Most delivered per second, in the last and in this probing cycle.
    bw: [f64; 2],
    /// Speed at which the last burst arrived, until more is known.
    first_arrived: f64,
    /// Bound until the next probe, once more got lost than the path loses by itself.
    bw_now: f64,

    round_end: u64,
    round_rate: f64,
    round_queued: bool,
    /// Least RTT in this round and in the one before.
    round_rtt: [Option<Duration>; 2],
    /// As last told.
    queue: Duration,
    jitter: Duration,
    round_arrived: usize,
    round_lost: usize,
    best_round: f64,
    rounds_without_growth: u32,
    /// Since when there has been a long queue without a break, on a path that is the only one.
    long_since: Option<Instant>,
    /// Loss in the startup while there was no queue.
    calm: Loss,
    /// A queue ended the startup, not a rate that no longer grew. A receiver that stalls for a
    /// moment looks the same, so this has to be tried again soon (as RFC 9406 does).
    cut_short: bool,

    /// Loss of what was sent below the delivered rate, and at it or before it was known.
    below: Loss,
    at: Loss,
    /// The last such times.
    below_from: Option<Instant>,
    at_from: Option<Instant>,
    at_until: Option<Instant>,

    /// Bytes sent since the last pause, and when the last of them were.
    sent: u64,
    last_sent: Instant,
    burst: Burst,
}

/// The speed of the first packets after a pause, for which there is no recent bandwidth. It is
/// raised until they arrive more slowly than they were sent.
#[derive(Debug)]
struct Burst {
    /// None until the first one arrived.
    rate: Option<f64>,
    growth: f64,
    /// When the packets of the current one were sent and acknowledged, first and last.
    first: Option<(Instant, Instant)>,
    last: Option<(Instant, Instant)>,
    from: Instant,
    until: Instant,
    bytes: u64,
    packets: u32,
    /// Packets that arrived after the first acknowledgement.
    arrived: u32,
    /// Shorter ones say nothing.
    enough: u64,
}

impl Burst {
    /// Growth while nothing shows how much the path takes, and after.
    const SEARCH: f64 = 3.0;

    /// Bytes per second at which this one arrived, once half of it did.
    fn arrived_at(&self) -> Option<f64> {
        let (first, last) = (self.first?, self.last?);
        // The first acknowledgement starts the clock, so what it covers does not count.
        let share = self.arrived as f64 / self.packets as f64;
        (self.bytes >= self.enough && share >= 0.5)
            .then(|| share * self.bytes as f64 / (last.1 - first.1).as_secs_f64().max(1e-3))
    }

    fn on_arrived(&mut self, sent: Instant, now: Instant) {
        if sent >= self.from && sent <= self.until {
            let first = self.first.get_or_insert((sent, now));
            self.arrived += u32::from(now > first.1);
            self.last = Some((sent, now));
        }
    }

    /// The next one begins.
    fn finish(&mut self, queue: Duration, now: Instant) {
        self.from = now;
        (self.packets, self.arrived) = (0, 0);
        let (Some(first), Some(last)) = (self.first.take(), self.last.take()) else {
            return;
        };
        if self.bytes < self.enough {
            return;
        }
        let (sending, arriving) = (last.0 - first.0, last.1 - first.1);
        // Clocks and timers are not better than this.
        let speed = |took: Duration| self.bytes as f64 / took.as_secs_f64().max(1e-3);
        self.rate = Some(if arriving > sending + queue {
            self.growth = UP_GAIN;
            speed(arriving)
        } else {
            self.growth * speed(sending)
        });
    }
}

/// How much later than the first packets others may arrive without a queue (RFC 9406).
fn queue_delay(min_rtt: Duration) -> Duration {
    (min_rtt / 8).clamp(Duration::from_millis(4), Duration::from_millis(16))
}

impl RateController {
    pub fn new(now: Instant) -> Self {
        Self {
            first_flight: Startup::Normal.first_flight(),
            resume: None,
            state: State::Startup,
            since: now,
            min_rtt: Duration::from_micros(crate::arq::INITIAL_RTT_US),
            bw: [0.0; 2],
            first_arrived: 0.0,
            bw_now: f64::INFINITY,
            round_end: 0,
            round_rate: 0.0,
            round_queued: false,
            round_rtt: [None; 2],
            queue: Duration::ZERO,
            jitter: Duration::ZERO,
            round_arrived: 0,
            round_lost: 0,
            best_round: 0.0,
            rounds_without_growth: 0,
            long_since: None,
            calm: Loss::default(),
            cut_short: false,
            below: Loss::default(),
            at: Loss::default(),
            below_from: None,
            at_from: Some(now),
            at_until: None,
            sent: 0,
            last_sent: now,
            burst: Burst {
                rate: None,
                growth: Burst::SEARCH,
                first: None,
                last: None,
                from: now,
                until: now,
                bytes: 0,
                packets: 0,
                arrived: 0,
                enough: Startup::Normal.first_flight() / 2,
            },
        }
    }

    pub(crate) fn configure(&mut self, startup: Startup, overrides: StartupOverrides) {
        self.first_flight = overrides.first_flight(startup);
        self.burst.enough = self.first_flight / 2;
        if overrides.initial_pacing_mib_s.is_some() {
            self.burst.rate = Some(overrides.initial_pacing(startup) as f64);
        }
    }

    pub fn resume(&mut self, profile: PathProfile) {
        self.resume = Some(profile);
    }

    pub fn profile(&self) -> Option<PathProfile> {
        let bandwidth = self.bandwidth() as u64;
        (bandwidth > 0).then_some(PathProfile {
            bandwidth,
            min_rtt: self.min_rtt,
            full: self.state != State::Startup,
        })
    }

    /// Loss at the current rate.
    pub fn loss(&self) -> &Loss {
        &self.at
    }

    pub fn state(&self) -> &'static str {
        match self.state {
            State::Startup => "Startup",
            State::Drain => "Drain",
            State::Cruise => "Cruise",
            State::Up => "Up",
            State::Down => "Down",
        }
    }

    pub fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    /// Bytes per second that the path delivers.
    pub fn bandwidth(&self) -> f64 {
        let measured = self.bw[0].max(self.bw[1]);
        measured.max(self.first_arrived).min(self.bw_now)
    }

    /// Chance and short bursts delay some packets, a queue delays all.
    pub fn queued(&self) -> bool {
        self.queue > queue_delay(self.min_rtt)
    }

    /// Longer than what chance and a receiver that is briefly busy make it.
    fn long_queue(&self) -> bool {
        self.queue > queue_delay(self.min_rtt).max(self.min_rtt / 4)
    }

    /// How long a long queue has to stay until it ends the startup. To end it wrongly costs the
    /// three round trips until the next probe. That is little on a short path, where the wait
    /// would only fill the queue. Several paths do not wait either: the longer they all fill their
    /// queues at once, the more these look like a single one.
    fn doubt(&self) -> Duration {
        3 * self.min_rtt.saturating_sub(Duration::from_millis(100))
    }

    /// Share of the packets that get lost however little is sent.
    pub fn path_loss(&self) -> f64 {
        // More than half of it lost is no path to push harder.
        self.at.rate().min(self.below.at_most()).min(0.5)
    }

    fn burst_rate(&self) -> f64 {
        // A part of the RTT that does not matter much, but gives short queues time to drain.
        let first = self.first_flight as f64 / (self.min_rtt.as_secs_f64() / 4.0).max(1e-3);
        self.burst.rate.unwrap_or(first)
    }

    /// Bytes per second.
    pub fn pacing_rate(&self) -> u64 {
        let bw = self.bandwidth();
        let to_send = bw / (1.0 - self.path_loss());
        let rate = match self.state {
            State::Startup if self.long_since.is_some() => DOUBT_GAIN * to_send,
            State::Startup => STARTUP_GAIN * to_send,
            // These have to stay below the capacity even if `path_loss` is wrong.
            State::Drain => DRAIN_GAIN * bw,
            State::Down => DOWN_GAIN * bw,
            State::Cruise => CRUISE_GAIN * to_send,
            State::Up => UP_GAIN * to_send,
        };
        let least = if self.sent < self.first_flight {
            self.burst_rate()
        } else {
            self.first_flight as f64 / self.min_rtt.as_secs_f64().max(1e-3)
        };
        rate.max(least) as u64
    }

    pub fn cwnd(&self) -> u64 {
        let gain = if self.state == State::Startup {
            // Leaves room for the pacing gain.
            STARTUP_GAIN + 1.0
        } else {
            2.0
        };
        ((gain * self.pipe()) as u64).max(self.first_flight)
    }

    /// Bytes in flight that keep the path busy without a queue.
    fn pipe(&self) -> f64 {
        self.bandwidth() * self.min_rtt.as_secs_f64() / (1.0 - self.path_loss())
    }

    pub fn on_sent(&mut self, bytes: u64, now: Instant) {
        // Long enough for a queue of the burst before to be gone.
        if now - self.last_sent > self.min_rtt / 2 {
            self.burst.finish(queue_delay(self.min_rtt), now);
            self.sent = 0;
        }
        self.last_sent = now;
        self.sent = self.sent.saturating_add(bytes);
        if self.sent < self.first_flight {
            self.burst.until = now;
            self.burst.bytes = self.sent;
            self.burst.packets += 1;
        }
    }

    pub fn on_ack(&mut self, ack: &Ack<'_>) {
        self.min_rtt = ack.min_rtt;
        self.queue = ack.queue;
        self.jitter = ack.jitter;
        if ack.rtt.is_some()
            && let Some(old) = self.resume.take()
            && ack.min_rtt >= old.min_rtt / 2
        {
            // Half of it, as with careful resume (draft-ietf-tsvwg-careful-resume).
            self.bw[1] = self.bw[1].max(old.bandwidth as f64 / 2.0);
        }
        self.count_losses(ack);
        for &sent in ack.arrived {
            self.burst.on_arrived(sent, ack.now);
        }
        let rate = ack.sample.delivery_rate_bps as f64;
        // What the application limits says nothing about the path unless it is more.
        if rate > self.bandwidth() || !ack.sample.is_app_limited {
            self.bw[1] = self.bw[1].max(rate);
            self.round_rate = self.round_rate.max(rate);
        }
        if self.state == State::Startup
            && let Some(rate) = self.burst.arrived_at()
        {
            // The delivery rate counts the round trip in which nothing more could be sent.
            self.first_arrived = rate;
        }
        let queue = queue_delay(ack.min_rtt);
        if let Some(rtt) = ack.rtt {
            let least = self.round_rtt[0].map_or(rtt, |r| r.min(rtt));
            self.round_rtt[0] = Some(least);
        }
        let queued = self.queued();
        self.round_queued |= queued;
        let long = self.long_queue();
        self.long_since = (long && ack.alone).then(|| self.long_since.unwrap_or(ack.now));
        let full = match self.long_since {
            Some(since) => ack.now - since >= self.doubt(),
            None => long,
        };
        let overflows = ack.alone && self.overflows();
        // What looks like a short queue may be jitter that keeps the order of the packets. If it is,
        // the rate goes on growing.
        if self.state == State::Startup
            && queued
            && (self.rounds_without_growth > 1 || full || overflows)
            && !ack.sample.is_app_limited
        {
            // What arrives now is what the path carries, and the burst was only part of it.
            self.bw[1] = self.bw[1].max(self.first_arrived);
            self.cut_short = true;
            self.enter(State::Drain, ack.now);
        }
        if ack.largest_acked >= self.round_end {
            self.on_round(ack);
            self.round_end = ack.next_pn;
            self.round_rate = 0.0;
            self.round_queued = false;
            self.round_rtt = [None, self.round_rtt[0]];
            self.round_arrived = 0;
            self.round_lost = 0;
        }
        // What is sent at least may keep more than that in flight without a queue.
        let empty = ack.now - self.since >= ack.min_rtt
            && ack.rtt.is_some_and(|rtt| rtt <= ack.min_rtt + queue);
        if matches!(self.state, State::Drain | State::Down)
            && (empty || ack.in_flight as f64 <= self.pipe().max(self.first_flight as f64))
        {
            self.enter(State::Cruise, ack.now);
        }
    }

    fn count_losses(&mut self, ack: &Ack<'_>) {
        if ack.found > 0 {
            self.at.found(ack.found);
            self.below.found(ack.found);
            self.round_lost = self.round_lost.saturating_sub(ack.found);
        }
        self.round_arrived += ack.arrived.len();
        self.round_lost += ack.lost.len();
        let packets = ack.arrived.iter().map(|at| (at, false));
        let calm = self.state == State::Startup && !self.round_queued && !self.queued();
        for (sent, lost) in packets.chain(ack.lost.iter().map(|at| (at, true))) {
            if calm {
                self.calm.add(lost);
            }
            if self.at_from.is_some_and(|from| *sent >= from) {
                if self.at_until.is_none_or(|until| *sent < until) {
                    self.at.add(lost);
                }
            } else if self.below_from.is_some_and(|from| *sent >= from) {
                self.below.add(lost);
            }
        }
    }

    fn on_round(&mut self, ack: &Ack<'_>) {
        let grew = self.round_rate >= GROWTH * self.best_round;
        let busy = !ack.sample.is_app_limited && self.round_rate > 0.0;
        match self.state {
            State::Startup if grew => {
                self.best_round = self.round_rate;
                self.rounds_without_growth = 0;
            }
            State::Startup if busy => {
                self.rounds_without_growth += 1;
                if self.rounds_without_growth >= ROUNDS_WITHOUT_GROWTH {
                    self.enter(State::Drain, ack.now);
                }
            }
            State::Up if ack.now - self.since >= self.min_rtt => {
                // Go on as long as all that is added arrives. What arrives in the first round trip
                // was sent before, so it cannot show that yet.
                let grew = busy && self.round_rate >= UP_GROWTH * self.best_round;
                let tried = ack.now - self.since >= 2 * self.min_rtt;
                if self.long_queue() || self.too_much_lost() || (tried && !grew) {
                    self.cut_short = false;
                    self.enter(State::Down, ack.now);
                } else if grew {
                    self.best_round = self.round_rate;
                    self.since = ack.now;
                    if std::mem::take(&mut self.cut_short) {
                        self.rounds_without_growth = 0;
                        self.enter(State::Startup, ack.now);
                    }
                }
            }
            // The queue remains although less is sent than was delivered: it is no longer.
            State::Drain | State::Down
                if busy && self.queue_stays() && ack.now - self.since >= 2 * self.min_rtt =>
            {
                self.bw_now = self.round_rate;
            }
            State::Cruise if busy => {
                let settled = ack.now - self.since >= 2 * self.min_rtt;
                if self.too_much_lost() || (settled && self.queue_stays()) {
                    self.bw_now = self.round_rate;
                }
                // Not before the queue of the startup is gone and the rate without it is known.
                let wait = if self.cut_short {
                    (3 * self.min_rtt).min(PROBE_INTERVAL)
                } else {
                    PROBE_INTERVAL
                };
                if ack.now - self.since >= wait {
                    self.bw = [self.bw[1], 0.0];
                    self.enter(State::Up, ack.now);
                }
            }
            _ => {}
        }
    }

    /// There was a queue for all of this round, and it did not get shorter by even half of what
    /// is sent less than the path is thought to carry.
    fn queue_stays(&self) -> bool {
        let [Some(now), Some(before)] = self.round_rtt else {
            return false;
        };
        let capacity = self.bandwidth() / (1.0 - self.path_loss());
        let less = 1.0 - self.pacing_rate() as f64 / capacity.max(1.0);
        now > self.min_rtt + queue_delay(self.min_rtt) + self.jitter
            && now + before.mul_f64(less.max(0.0) / 2.0) >= before
    }

    /// More got lost in this round than the path loses by itself.
    fn too_much_lost(&self) -> bool {
        self.lost_more_than(&self.below)
    }

    /// More got lost in this round than before there was a queue. Of a few packets, one or two
    /// are no sign of it.
    fn overflows(&self) -> bool {
        self.round_lost > 8 && self.lost_more_than(&self.calm)
    }

    fn lost_more_than(&self, usual: &Loss) -> bool {
        let n = (self.round_arrived + self.round_lost) as f64;
        // The bound exceeds 1 as long as next to nothing is known.
        let p = usual.at_most().min(1.0);
        let chance = SIGNIFICANT * (p * (1.0 - p) / n.max(1.0)).sqrt();
        self.round_lost as f64 / n.max(1.0) > p + chance
    }

    fn enter(&mut self, state: State, now: Instant) {
        self.state = state;
        self.since = now;
        self.first_arrived = 0.0;
        self.long_since = None;
        match state {
            State::Drain | State::Down => {
                self.below_from = Some(now);
                self.at_from = None;
            }
            State::Cruise => {
                self.at_from = Some(now);
                self.at_until = None;
            }
            State::Up => {
                self.at_until = Some(now);
                self.bw_now = f64::INFINITY;
                self.best_round = self.bandwidth();
            }
            State::Startup => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKET: u64 = 1250;

    /// A bottleneck with a queue, which drops at random as well.
    struct Path {
        rate: f64,
        delay: f64,
        queue: f64,
        loss: f64,
        /// At most, for each packet by itself.
        jitter: f64,
    }

    /// Mean rate delivered and mean queueing delay in the last three quarters of the run.
    fn run(path: impl Fn(f64) -> Path, secs: f64) -> (f64, f64) {
        let start = Instant::now();
        let at = |t: f64| start + Duration::from_secs_f64(t);
        let mut rc = RateController::new(start);
        let mut rtt = crate::arq::RttEstimator::default();
        // Sent, arrival of the acknowledgement or none, delivered at sending and when that was.
        let mut packets: VecDeque<(f64, Option<f64>, u64, f64)> = VecDeque::new();
        let (mut t, mut next, mut free) = (0.0, 0.0f64, 0.0f64);
        let (mut pn, mut acked) = (0u64, 0u64);
        let (mut delivered, mut delivered_at) = (0u64, 0.0);
        let (mut random, mut good, mut waited, mut n) = (1u64, 0u64, 0.0, 0u64);
        while t < secs {
            t += 0.001;
            let p = path(t);
            while next <= t && packets.len() as u64 * PACKET < rc.cwnd() {
                rc.on_sent(PACKET, at(t));
                next = next.max(t - 0.002) + PACKET as f64 / rc.pacing_rate() as f64;
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let wait = (free - t).max(0.0);
                let lost = wait > p.queue || ((random >> 33) as f64) < p.loss * (1u64 << 31) as f64;
                if !lost {
                    free = free.max(t) + PACKET as f64 / p.rate;
                }
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let late = p.jitter * (random >> 33) as f64 / (1u64 << 31) as f64;
                packets.push_back((
                    t,
                    (!lost).then_some(free + p.delay + late),
                    delivered,
                    delivered_at,
                ));
                pn += 1;
                if t > secs / 4.0 {
                    waited += wait;
                    n += 1;
                }
            }
            let (mut arrived, mut lost) = (Vec::new(), Vec::new());
            let mut newest = None;
            while let Some(&(sent, ack, before, before_at)) = packets.front() {
                match ack {
                    Some(ack) if ack <= t => {
                        delivered += PACKET;
                        delivered_at = t;
                        arrived.push(at(sent));
                        newest = Some((sent, before, before_at));
                    }
                    None if packets.iter().skip(1).any(|p| p.1.is_some_and(|a| a <= t)) => {
                        lost.push(at(sent));
                    }
                    _ => break,
                }
                packets.pop_front();
                acked += 1;
            }
            let Some((sent, before, before_at)) = newest else {
                continue;
            };
            if t > secs / 4.0 {
                good += arrived.len() as u64 * PACKET;
            }
            rtt.update_at(((t - sent) * 1e6) as u64, 0, at(t));
            let interval = (t - before_at).max(p.delay);
            rc.on_ack(&Ack {
                now: at(t),
                largest_acked: acked - 1,
                next_pn: pn,
                sample: DeliveryRateSample {
                    delivery_rate_bps: ((delivered - before) as f64 / interval) as u64,
                    ..DeliveryRateSample::default()
                },
                rtt: Some(Duration::from_secs_f64(t - sent)),
                min_rtt: Duration::from_micros(rtt.min_rtt_us),
                queue: Duration::from_micros(rtt.queueing_delay_us()),
                jitter: Duration::from_micros(rtt.jitter_us()),
                in_flight: packets.len() as u64 * PACKET,
                arrived: &arrived,
                lost: &lost,
                found: 0,
                alone: true,
            });
        }
        (good as f64 / (secs * 0.75), waited / n as f64)
    }

    #[test]
    fn random_loss_does_not_slow_it_down() {
        for loss in [0.0, 0.01, 0.2] {
            let (rate, wait) = run(
                |_| Path {
                    rate: 5e6,
                    delay: 0.1,
                    queue: 1.0,
                    loss,
                    jitter: 0.0,
                },
                20.0,
            );
            assert!(rate > 0.93 * 5e6, "loss {loss}: {rate}");
            assert!(wait < 0.02, "loss {loss}: waited {wait}");
        }
    }

    #[test]
    fn packets_that_were_only_late_are_not_lost() {
        let mut loss = Loss::default();
        for n in 0..100 {
            loss.add(n % 2 == 0);
        }
        loss.found(49);
        assert!(loss.any() && loss.rate() < 0.02);
        loss.found(9);
        assert!(!loss.any());
    }

    #[test]
    fn jitter_is_not_taken_for_a_queue() {
        for jitter in [0.005, 0.02, 0.05] {
            let (rate, wait) = run(
                |_| Path {
                    rate: 5e7,
                    delay: 0.2,
                    queue: 1.0,
                    loss: 0.0,
                    jitter,
                },
                8.0,
            );
            assert!(rate > 0.85 * 5e7, "jitter {jitter}: {rate}");
            assert!(wait < 0.05, "jitter {jitter}: waited {wait}");
        }
    }

    #[test]
    fn a_receiver_that_is_slow_for_a_moment_does_not_end_the_search() {
        for from in [0.3, 0.5, 0.7, 0.9] {
            let (rate, _) = run(
                |t| Path {
                    rate: if (from..from + 0.1).contains(&t) {
                        2e6
                    } else {
                        5e7
                    },
                    delay: 0.2,
                    queue: 1.0,
                    loss: 0.0,
                    jitter: 0.0,
                },
                8.0,
            );
            assert!(rate > 0.8 * 5e7, "slow at {from}: {rate}");
        }
    }

    #[test]
    fn a_long_path_is_filled_at_once_although_the_receiver_stalls() {
        for from in [0.5, 0.7] {
            let (rate, _) = run(
                |t| Path {
                    rate: if (from..from + 0.06).contains(&t) {
                        2e6
                    } else {
                        5e7
                    },
                    delay: 0.2,
                    queue: 1.0,
                    loss: 0.0,
                    jitter: 0.0,
                },
                2.0,
            );
            // Including the time in which it is found.
            assert!(rate > 0.235 * 5e7, "slow at {from}: {rate}");
        }
    }

    #[test]
    fn an_overflow_ends_the_startup_before_the_queue_is_long() {
        let start = Instant::now();
        let mut rc = RateController::new(start);
        rc.min_rtt = Duration::from_millis(200);
        for _ in 0..100 {
            rc.calm.add(false);
        }
        (rc.round_arrived, rc.round_lost) = (100, 8);
        assert!(!rc.overflows());
        rc.round_lost = 30;
        assert!(rc.overflows());
        // As much was lost without a queue.
        for n in 0..Loss::PACKETS {
            rc.calm.add(n % 4 == 0);
        }
        assert!(!rc.overflows());
    }

    #[test]
    fn a_queue_that_gets_shorter_is_no_reason_to_slow_down() {
        let ms = |n| Some(Duration::from_millis(n));
        let mut rc = RateController::new(Instant::now());
        rc.min_rtt = Duration::from_millis(30);
        rc.sent = rc.first_flight;
        for _ in 0..Loss::PACKETS {
            rc.below.add(false);
            rc.at.add(false);
        }
        rc.bw[1] = 1e7;
        rc.state = State::Down;
        // A quarter less is sent, so 80 ms should become 60.
        rc.round_rtt = [ms(60), ms(80)];
        assert!(!rc.queue_stays());
        rc.round_rtt = [ms(78), ms(80)];
        assert!(rc.queue_stays());
        rc.round_rtt = [ms(31), ms(31)];
        assert!(!rc.queue_stays());
    }

    #[test]
    fn a_burst_finds_how_fast_the_path_takes_it() {
        let start = Instant::now();
        let at = |us: u64| start + Duration::from_micros(us);
        let mut rc = RateController::new(start);
        for burst in 0..20u64 {
            let begin = burst * 1_000_000;
            let gap = |rate: f64| (PACKET as f64 / rate * 1e6) as u64;
            for n in 0..52 {
                let sent = begin + n * gap(rc.burst_rate());
                rc.on_sent(PACKET, at(sent));
            }
            for n in 0..52 {
                let sent = begin + n * gap(rc.burst_rate());
                let arrives = begin + 100_000 + n * gap(rc.burst_rate().min(1e6));
                rc.burst.on_arrived(at(sent), at(arrives));
            }
        }
        let rate = rc.burst_rate();
        // A short queue goes unnoticed.
        assert!((1e6..2e6).contains(&rate), "{rate}");
    }

    #[test]
    fn packets_sent_in_one_batch_show_the_speed_of_the_path() {
        let start = Instant::now();
        let mut rc = RateController::new(start);
        for _ in 0..52 {
            rc.on_sent(PACKET, start);
        }
        // 10 packets per millisecond, two in every acknowledgement.
        for n in 1..=26 {
            let now = start + Duration::from_micros(50_000 + 200 * n);
            rc.burst.on_arrived(start, now);
            rc.burst.on_arrived(start, now);
        }
        let rate = rc.burst.arrived_at().unwrap() / PACKET as f64;
        assert!((9_000.0..11_000.0).contains(&rate), "{rate}");
    }

    #[test]
    fn a_policer_is_not_flooded() {
        // Almost no queue: what is too much gets dropped.
        let (rate, _) = run(
            |_| Path {
                rate: 5e6,
                delay: 0.1,
                queue: 0.004,
                loss: 0.0,
                jitter: 0.0,
            },
            20.0,
        );
        assert!(rate > 0.85 * 5e6, "{rate}");
    }

    #[test]
    fn it_follows_the_path_up_and_down() {
        let up = |t: f64| Path {
            rate: if t < 5.0 { 1e6 } else { 8e6 },
            delay: 0.05,
            queue: 0.5,
            loss: 0.0,
            jitter: 0.0,
        };
        let (rate, _) = run(up, 40.0);
        assert!(rate > 0.75 * 8e6, "{rate}");
        let down = |t: f64| Path {
            rate: if t < 5.0 { 8e6 } else { 1e6 },
            delay: 0.05,
            queue: 0.5,
            loss: 0.0,
            jitter: 0.0,
        };
        let (rate, wait) = run(down, 40.0);
        assert!(rate > 0.9 * 1e6, "{rate}");
        assert!(wait < 0.1, "{wait}");
    }
}
