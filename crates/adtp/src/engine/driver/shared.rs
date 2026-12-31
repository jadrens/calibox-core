//! Finds paths that go through the same bottleneck queue.
//!
//! Several controllers behind one queue would take several times the share of a single flow. So
//! only one of them works, and the others stand by.
//!
//! Packets that pass one queue at the same time wait there equally long, whichever path they
//! belong to. Delays that move together raise a suspicion, but no more than that: the paths also
//! start, and wait for data, at the same time. Therefore a suspect stops sending data for a
//! moment and only measures. If its delay still follows the other path, the queue is a common
//! one. If they are apart, its own queue is empty by then and its delay stays flat.

use std::time::Duration;

use crate::clock::Instant;

/// Path ids have 3 bits.
const PATHS: usize = 8;
const BIN: Duration = Duration::from_millis(50);
const BINS: usize = 64;
/// Intervals with packets on both paths needed to compare them.
const MIN_COMMON: usize = 10;
/// Below this mean deviation (us) of the delays their course tells nothing.
const MIN_SWING_US: i64 = 1_000;
/// Below this mean delay (us) there is no queue to speak of.
const MIN_QUEUE_US: i64 = 3_000;
const SUSPECT: f64 = 0.75;
const ALIKE: f64 = 0.4;
/// A test goes on until the other path has a queue to compare with, but no longer than this.
const TEST_MAX: Duration = Duration::from_secs(4);
pub(super) const TEST_PING: Duration = Duration::from_millis(15);
/// Wait before two paths that turned out to be apart are suspected again.
const APART_MIN: Duration = Duration::from_secs(20);
const APART_MAX: Duration = Duration::from_secs(640);
/// The same if the other path had no queue to compare with, which tells nothing. It may have to
/// find first that it can take the share of the one that rests, so the next test is a longer one.
const UNKNOWN_MIN: Duration = Duration::from_secs(2);
const TEST_AGAIN_MAX: Duration = Duration::from_secs(10);
/// Wait before a path that stands by measures again. That costs a few pings.
const STANDBY_MIN: Duration = Duration::from_secs(10);
const STANDBY_MAX: Duration = Duration::from_secs(160);

/// Least RTT per interval in which the packets were sent, over the last 3.2 s. The least one
/// leaves out jitter, which does not come from a full queue.
#[derive(Clone)]
pub(super) struct DelayTrace {
    epoch: Instant,
    bins: [(u32, u32); BINS],
    /// The delay without a queue.
    least: u32,
}

impl DelayTrace {
    /// `epoch` has to be the same for all paths that are compared.
    pub(super) fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            bins: [(u32::MAX, 0); BINS],
            least: u32::MAX,
        }
    }

    fn bin(&self, at: Instant) -> u32 {
        (at.saturating_duration_since(self.epoch).as_millis() / BIN.as_millis()) as u32
    }

    pub(super) fn note(&mut self, sent_at: Instant, rtt_us: u64) {
        let bin = self.bin(sent_at);
        let rtt = rtt_us.min(u64::from(u32::MAX)) as u32;
        self.least = self.least.min(rtt);
        let slot = &mut self.bins[bin as usize % BINS];
        if slot.0 == bin {
            slot.1 = slot.1.min(rtt);
        } else {
            *slot = (bin, rtt);
        }
    }

    fn is_busy(&self, now: Instant) -> bool {
        let last = self.bin(now);
        let recent = |b: &&(u32, u32)| b.0 <= last && last - b.0 < 20;
        self.bins.iter().filter(recent).count() >= MIN_COMMON
    }

    /// Which part of the queueing delay since `since` both paths have in common, up to 1. `None`
    /// if there is too little to tell.
    fn likeness(&self, other: &Self, since: Instant, now: Instant) -> Option<f64> {
        let oldest = (self.bin(since) + 1).max(self.bin(now).saturating_sub(BINS as u32 - 1));
        let mut common = [(0i64, 0i64); BINS];
        let mut n = 0;
        for (a, b) in self.bins.iter().zip(&other.bins) {
            if a.0 == b.0 && a.0 != u32::MAX && a.0 >= oldest {
                common[n] = (i64::from(a.1), i64::from(b.1));
                n += 1;
            }
        }
        if n < MIN_COMMON {
            return None;
        }
        let common = &common[..n];
        let mean_a = common.iter().map(|c| c.0).sum::<i64>() / n as i64;
        let mean_b = common.iter().map(|c| c.1).sum::<i64>() / n as i64;
        let (mut apart, mut total) = (0, 0);
        for &(a, b) in common {
            let (a, b) = (a - mean_a, b - mean_b);
            apart += (a - b).abs();
            total += a.abs() + b.abs();
        }
        if total >= MIN_SWING_US * n as i64 {
            return Some(1.0 - apart as f64 / total as f64);
        }
        // A queue that is always full has no course, but a level.
        let a = mean_a - i64::from(self.least);
        let b = mean_b - i64::from(other.least);
        (a.max(b) >= MIN_QUEUE_US).then(|| a.min(b) as f64 / a.max(b) as f64)
    }
}

/// A working path as [`QueueWatch::update`] needs it.
pub(super) struct Seen<'a> {
    pub(super) id: u8,
    pub(super) delays: &'a DelayTrace,
    pub(super) srtt: Duration,
    pub(super) capacity: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Duty {
    Working,
    /// Only measures. What was sent before `from` still met its own data. `twin` is set if the
    /// path stood by before.
    Testing {
        from: Instant,
        twin: Option<(u8, Duration)>,
    },
    StandsBy {
        twin: u8,
        test_at: Instant,
        wait: Duration,
    },
}

#[derive(Clone, Copy)]
struct Apart {
    until: Instant,
    wait: Duration,
    /// Nothing was seen of them, neither one queue nor two.
    unknown: bool,
}

pub(super) struct QueueWatch {
    duty: [Duty; PATHS],
    /// Since when the delays of a path are its own as a working path.
    since: [Instant; PATHS],
    /// By lower and higher id.
    apart: [[Option<Apart>; PATHS]; PATHS],
}

impl QueueWatch {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            duty: [Duty::Working; PATHS],
            since: [now; PATHS],
            apart: [[None; PATHS]; PATHS],
        }
    }

    /// The path takes a new route.
    pub(super) fn reset(&mut self, id: u8, now: Instant) {
        let i = usize::from(id);
        self.duty[i] = Duty::Working;
        self.since[i] = now;
        self.apart[i] = [None; PATHS];
        for of in &mut self.apart {
            of[i] = None;
        }
    }

    /// Whether the path is to send no data.
    pub(super) fn rests(&self, id: u8) -> bool {
        self.duty[usize::from(id)] != Duty::Working
    }

    pub(super) fn is_testing(&self, id: u8) -> bool {
        matches!(self.duty[usize::from(id)], Duty::Testing { .. })
    }

    fn work(&mut self, i: usize, now: Instant) {
        self.duty[i] = Duty::Working;
        self.since[i] = now;
    }

    fn set_apart(&mut self, i: usize, j: usize, least: Duration, now: Instant) {
        let (i, j) = (i.min(j), i.max(j));
        let wait = self.apart[i][j].map_or(least, |a| (a.wait * 2).clamp(least, APART_MAX));
        self.apart[i][j] = Some(Apart {
            until: now + wait,
            wait,
            unknown: least == UNKNOWN_MIN,
        });
    }

    /// `paths` are the usable ones. The one of a group that carries most keeps working.
    pub(super) fn update(&mut self, paths: &mut [Seen<'_>], now: Instant) {
        paths.sort_unstable_by_key(|p| (std::cmp::Reverse(p.capacity), p.id));
        let paths = &*paths;
        // The others must keep sending while one is measuring.
        let quiet = paths.iter().any(|p| self.is_testing(p.id));
        for id in 0..PATHS as u8 {
            if self.rests(id) && paths.iter().all(|p| p.id != id) {
                self.work(usize::from(id), now);
            }
        }
        for (n, path) in paths.iter().enumerate() {
            let i = usize::from(path.id);
            match self.duty[i] {
                Duty::Working => {
                    if quiet {
                        continue;
                    }
                    let suspicious = paths[..n].iter().any(|p| {
                        let j = usize::from(p.id);
                        let since = self.since[i].max(self.since[j]);
                        !self.rests(p.id)
                            && self.apart[i.min(j)][i.max(j)].is_none_or(|a| now >= a.until)
                            && path
                                .delays
                                .likeness(p.delays, since, now)
                                .is_some_and(|l| l >= SUSPECT)
                    });
                    if suspicious {
                        self.duty[i] = Duty::Testing {
                            from: now + path.srtt,
                            twin: None,
                        };
                    }
                }
                Duty::Testing { from, twin } => {
                    let mut working = paths.iter().filter(|p| !self.rests(p.id));
                    let clear =
                        working.all(|p| path.delays.likeness(p.delays, from, now).is_some());
                    let again = paths.iter().any(|p| {
                        let j = usize::from(p.id);
                        self.apart[i.min(j)][i.max(j)].is_some_and(|a| a.unknown)
                    });
                    let most = if again { TEST_AGAIN_MAX } else { TEST_MAX };
                    if clear || now >= from + most {
                        self.conclude(path, paths, from, twin, now);
                    }
                }
                Duty::StandsBy {
                    twin,
                    test_at,
                    wait,
                } => {
                    let of = paths.iter().find(|p| p.id == twin);
                    match (of, self.duty[usize::from(twin)]) {
                        (None, _) => self.work(i, now),
                        (_, Duty::StandsBy { twin, .. }) => {
                            self.duty[i] = Duty::StandsBy {
                                twin,
                                test_at,
                                wait,
                            };
                        }
                        (Some(of), Duty::Working) if now >= test_at && of.delays.is_busy(now) => {
                            self.duty[i] = Duty::Testing {
                                from: now,
                                twin: Some((twin, wait)),
                            };
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn conclude(
        &mut self,
        path: &Seen<'_>,
        others: &[Seen<'_>],
        from: Instant,
        before: Option<(u8, Duration)>,
        now: Instant,
    ) {
        let i = usize::from(path.id);
        let mut best = None;
        let mut told_apart = false;
        for p in others {
            let j = usize::from(p.id);
            if self.rests(p.id) {
                continue;
            }
            match path.delays.likeness(p.delays, from, now) {
                Some(l) if l >= ALIKE => {
                    if best.is_none_or(|(most, _)| l > most) {
                        best = Some((l, p.id));
                    }
                }
                Some(_) => {
                    told_apart |= before.is_some_and(|(twin, _)| twin == p.id);
                    self.set_apart(i, j, APART_MIN, now);
                }
                None if before.is_none() => self.set_apart(i, j, UNKNOWN_MIN, now),
                None => {}
            }
        }
        self.duty[i] = match (best, before) {
            (Some((_, twin)), _) => {
                let wait = before.map_or(STANDBY_MIN, |(_, w)| (w * 2).min(STANDBY_MAX));
                Duty::StandsBy {
                    twin,
                    test_at: now + wait,
                    wait,
                }
            }
            (None, Some((twin, wait))) if !told_apart => Duty::StandsBy {
                twin,
                test_at: now + wait,
                wait,
            },
            _ => {
                self.since[i] = now;
                Duty::Working
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT_US: u64 = 40_000;

    /// Feed paths 0 to `n` for `secs`. `queue` gives the delay (us) of a path by the time and
    /// whether that path sends data.
    fn run(
        watch: &mut QueueWatch,
        epoch: Instant,
        n: u8,
        secs: std::ops::Range<u64>,
        queue: impl Fn(u8, f64, bool) -> u64,
    ) {
        let mut traces: Vec<_> = (0..n).map(|_| DelayTrace::new(epoch)).collect();
        for ms in (secs.start * 1000..secs.end * 1000).step_by(15) {
            let now = epoch + Duration::from_millis(ms);
            for (id, trace) in traces.iter_mut().enumerate() {
                let id = id as u8;
                // The first packets meet an empty queue.
                let delay = if ms < secs.start * 1000 + 50 {
                    0
                } else {
                    queue(id, ms as f64 / 1000.0, !watch.rests(id))
                };
                trace.note(now, RTT_US + delay);
            }
            let mut seen: Vec<_> = traces
                .iter()
                .enumerate()
                .map(|(id, delays)| Seen {
                    id: id as u8,
                    delays,
                    srtt: Duration::from_micros(RTT_US),
                    capacity: 1_000 + id as u64,
                })
                .collect();
            watch.update(&mut seen, now);
        }
    }

    fn wave(t: f64) -> u64 {
        (10_000.0 * (1.0 + (t * 5.0).sin())) as u64
    }

    #[test]
    fn a_common_queue_is_left_to_the_path_that_carries_most() {
        let epoch = Instant::now();
        let mut watch = QueueWatch::new(epoch);
        run(&mut watch, epoch, 3, 0..6, |_, t, _| wave(t));
        assert_eq!([0, 1, 2].map(|id| watch.rests(id)), [true, true, false]);
        // It stays that way when tested again.
        run(&mut watch, epoch, 3, 6..60, |_, t, _| wave(t));
        assert_eq!([0, 1, 2].map(|id| watch.rests(id)), [true, true, false]);
    }

    #[test]
    fn a_queue_that_is_always_full_is_recognized_by_its_level() {
        let epoch = Instant::now();
        let mut watch = QueueWatch::new(epoch);
        run(&mut watch, epoch, 2, 0..6, |_, _, _| 14_000);
        assert_eq!([0, 1].map(|id| watch.rests(id)), [true, false]);
    }

    #[test]
    fn queues_that_move_in_step_are_told_apart() {
        let epoch = Instant::now();
        let mut watch = QueueWatch::new(epoch);
        let own = |_, t, sends| if sends { wave(t) } else { 0 };
        run(&mut watch, epoch, 2, 0..6, own);
        assert!(watch.apart[0][1].is_some(), "never tested");
        assert!(!watch.rests(0) && !watch.rests(1));
    }

    #[test]
    fn paths_that_no_longer_share_a_queue_work_again() {
        let epoch = Instant::now();
        let mut watch = QueueWatch::new(epoch);
        run(&mut watch, epoch, 2, 0..6, |_, t, _| wave(t));
        assert!(watch.rests(0));
        let own = |_, t, sends| if sends { wave(t) } else { 0 };
        run(&mut watch, epoch, 2, 6..20, own);
        assert!(!watch.rests(0) && !watch.rests(1));
    }

    #[test]
    fn a_path_steps_in_when_the_working_one_is_gone() {
        let epoch = Instant::now();
        let mut watch = QueueWatch::new(epoch);
        run(&mut watch, epoch, 2, 0..6, |_, t, _| wave(t));
        assert!(watch.rests(0));
        run(&mut watch, epoch, 1, 6..7, |_, t, _| wave(t));
        assert!(!watch.rests(0));
    }
}
