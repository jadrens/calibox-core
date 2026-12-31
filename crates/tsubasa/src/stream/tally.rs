// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Receiver arrival account (`Arrivals`) and idempotent `TALLY` report codec.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::stripe::STRIPE_MAX;
use super::wire::{F_AGAIN, F_TALLY, Reader, put_uv};

/// How many arrivals back the receiver remembers timestamps and keeps open.
pub const ARRIVAL_SPAN: usize = 4096;
/// How many arrivals the out-of-order lateness is remembered for.
pub const LATE_SPAN: usize = 512;
/// How many stripes a `TALLY` report names, the oldest ones. What those after them lack the sender
/// does not hear, nor make up for, until they are among the oldest: on a fast line that loses in
/// bursts, a hundred stripes wait at a time.
pub const STRIPES_NAMED: usize = 32;
/// How many it names now and then, to a peer that reads it ([`crate::crypto::CAP_ALL_STRIPES`]).
/// In every report they would take a good part of the way back.
pub const MAX_STRIPES_NAMED: usize = 400;
/// The most bytes that a stripe takes in a report, whole and not, and what else a packet that
/// holds nothing but a report needs.
pub const WHOLE_ROOM: usize = 3;
pub const SHORT_ROOM: usize = 6;
pub const TALLY_ROOM: usize = 84;

/// How many numbers after a lost one count for [`Arrivals::lost_again`].
const AGAIN_SPAN: f64 = 128.0;
/// What is told of it.
const AGAIN_UNIT: f64 = 1000.0;

/// What a `TALLY` report says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

/// What a `TALLY` report says of one stripe: whole, or held packets and repairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: usize,
    pub repairs: usize,
}

/// Encodes a `TALLY` frame into `b`.
///
/// Format:
/// ```text
/// TALLY  = 0x0D | largest uv | largest+1-settled uv | largest+1-next uv |
///          2n+more uv | n stripes
/// stripe = gap uv | 0                        whole
///        | gap uv | packets+1 uv | repairs uv
/// ```
pub fn append_tally(b: &mut Vec<u8>, t: &Tally) {
    b.push(F_TALLY);
    put_uv(b, t.largest);
    put_uv(b, t.largest.saturating_add(1).saturating_sub(t.settled));
    put_uv(b, t.largest.saturating_add(1).saturating_sub(t.next));
    let mut n = (t.stripes.len() as u64) << 1;
    if t.more {
        n |= 1;
    }
    put_uv(b, n);
    let mut prev = t.largest;
    for (i, s) in t.stripes.iter().enumerate() {
        if i == 0 {
            put_uv(b, prev.saturating_sub(s.first));
        } else {
            put_uv(b, s.first.saturating_sub(prev));
        }
        prev = s.first;
        if s.whole {
            b.push(0);
        } else {
            put_uv(b, (s.packets as u64) + 1);
            put_uv(b, s.repairs as u64);
        }
    }
}

/// Decodes a `TALLY` frame body (after the `0x0D` type byte).
pub fn read_tally(r: &mut Reader<'_>) -> Option<Tally> {
    let largest = r.uv();
    let settled = r.uv();
    let next = r.uv();
    let n = r.uv();
    let limit = largest.checked_add(1)?;
    if r.err.is_some() || settled > limit || next > limit || (n >> 1) > MAX_STRIPES_NAMED as u64 {
        return None;
    }
    let count = (n >> 1) as usize;
    let mut t = Tally {
        largest,
        settled: limit - settled,
        next: limit - next,
        stripes: Vec::with_capacity(count),
        more: (n & 1) != 0,
    };
    let mut prev = largest;
    for i in 0..count {
        let gap = r.uv();
        let first = if i == 0 && gap <= prev {
            prev - gap
        } else if i > 0 && gap > 0 && gap <= largest - prev {
            prev + gap
        } else {
            return None;
        };
        prev = first;
        let st = r.uv();
        let hs = if st == 0 {
            HeldStripe {
                first,
                whole: true,
                packets: 0,
                repairs: 0,
            }
        } else {
            let rep = r.uv();
            if st - 1 > STRIPE_MAX as u64 || rep > 4 * STRIPE_MAX as u64 {
                return None;
            }
            HeldStripe {
                first,
                whole: false,
                packets: (st - 1) as usize,
                repairs: rep as usize,
            }
        };
        if r.err.is_some() || hs.first == 0 {
            return None;
        }
        t.stripes.push(hs);
    }
    Some(t)
}

#[derive(Clone, Copy, Debug)]
struct TopMark {
    n: u64,
    at: Instant,
}

/// Receiver's account of numbered packets and out-of-order `settled` watermark.
#[derive(Debug, Default)]
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub settled: u64,
    pub next: u64,
    here: VecDeque<bool>,
    open: usize,

    pub passed: u64,
    pub gone: u64,
    /// The numbers that came after a lost one, and those of them lost too: of the last
    /// `AGAIN_SPAN` or so.
    after: f64,
    again: f64,
    was_gone: bool,

    tops: VecDeque<TopMark>,
    past: usize,

    late: Duration,
    late_was: Duration,
    late_in: usize,
}

impl Arrivals {
    pub fn new() -> Self {
        Self::default()
    }

    /// How long a missing packet number is waited for after a higher number arrived.
    pub fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    /// Records arrival of numbered packet `pn` at `now`.
    /// `fresh` indicates it is not known to have been seen before (matters below `settled`).
    pub fn add(&mut self, pn: u64, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= 4 * ARRIVAL_SPAN as u64 {
                self.settle_to(pn - ARRIVAL_SPAN as u64);
            }
            let i = (pn - self.settled) as usize;
            while self.here.len() <= i {
                self.here.push_back(false);
                self.open += 1;
            }
            if self.here[i] {
                return;
            }
            self.here[i] = true;
            self.open -= 1;
        } else if !fresh {
            return;
        }
        self.late_in += 1;
        if self.late_in >= LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }
        if pn > self.top || self.top_at.is_none() {
            self.top = pn;
            self.top_at = Some(now);
            self.tops.push_back(TopMark { n: pn, at: now });
            if self.tops.len() >= 2 * ARRIVAL_SPAN {
                let drop_n = self.tops.len() - ARRIVAL_SPAN;
                if self.past < drop_n {
                    let w = self.tops[drop_n - 1].n.saturating_add(1);
                    self.settle_to(w);
                }
                self.past = self.past.saturating_sub(drop_n);
                self.tops.drain(..drop_n);
            }
            return;
        }
        // Out of order: measure lateness against the first top mark > pn.
        let i = self.tops.partition_point(|m| m.n <= pn);
        if i < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[i].at);
            if d > self.late {
                self.late = d;
            }
        }
    }

    /// Advances `settled` based on `now` and measured out-of-order lateness.
    /// Returns true if any missing packet number was passed.
    pub fn settle(&mut self, now: Instant) -> bool {
        let late = self.lateness();
        let Some(before) = now.checked_sub(late) else {
            return false;
        };
        let mut i = self.past;
        while i < self.tops.len() && self.tops[i].at <= before {
            i += 1;
        }
        if i == self.past {
            return false;
        }
        let target = self.tops[i - 1].n.saturating_add(1);
        self.settle_to(target)
    }

    /// Advances `settled` up to `w`. Returns true if any missing number was passed.
    pub fn settle_to(&mut self, w: u64) -> bool {
        if self.settled == 0 {
            self.settled = 1;
        }
        if w <= self.settled {
            return false;
        }
        let n = w - self.settled;
        self.passed = self.passed.saturating_add(n);
        let mut lost = false;
        let take = usize::try_from(n)
            .unwrap_or(usize::MAX)
            .min(self.here.len());
        for _ in 0..take {
            let Some(here) = self.here.pop_front() else {
                break;
            };
            if self.was_gone {
                self.after += 1.0;
                if !here {
                    self.again += 1.0;
                }
                if self.after >= AGAIN_SPAN {
                    self.after /= 2.0;
                    self.again /= 2.0;
                }
            }
            self.was_gone = !here;
            if !here {
                self.open = self.open.saturating_sub(1);
                self.gone = self.gone.saturating_add(1);
                lost = true;
            }
        }
        if n > take as u64 {
            lost = true;
            self.gone = self.gone.saturating_add(n - take as u64);
        }
        self.settled = w;
        while self.past < self.tops.len() && self.tops[self.past].n < w {
            self.past += 1;
        }
        lost
    }

    /// How likely the way here loses the next packet too, once it has lost one. A line that loses
    /// in bursts does so far more often than it loses any, and the sender then needs more repairs.
    pub fn lost_again(&self) -> f64 {
        if self.passed == 0 || self.gone == 0 {
            return 0.0;
        }
        // Taken for the share of all that is lost until eight have been seen.
        let p = self.gone as f64 / self.passed as f64;
        ((self.again + 8.0 * p) / (self.after + 8.0)).max(p)
    }

    /// Writes an `AGAIN` frame, `0x12 | thousandths uv`, which goes behind a `TALLY`.
    pub fn append_again(&self, b: &mut Vec<u8>) {
        b.push(F_AGAIN);
        put_uv(b, (self.lost_again() * AGAIN_UNIT).round() as u64);
    }

    /// Returns when `settled` will next pass an open (missing) packet number.
    pub fn settle_due(&self) -> Option<Instant> {
        if self.open == 0 || self.past >= self.tops.len() {
            return None;
        }
        Some(self.tops[self.past].at + self.lateness())
    }
}

/// Sender's view of the far end's latest accepted `TALLY`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_settled_tracking() {
        let mut a = Arrivals::new();
        let t0 = Instant::now();

        // Packets 1, 2, 4 arrive (3 missing).
        a.add(1, t0, true);
        a.add(2, t0 + Duration::from_millis(1), true);
        a.add(4, t0 + Duration::from_millis(2), true);
        assert_eq!(a.top, 4);
        assert_eq!(a.settled, 1);
        assert_eq!(a.open, 1);

        // Before any out-of-order packet arrives, lateness is 0, so settle passes 3.
        // Instead first deliver 3 late by 10ms to train lateness.
        a.add(3, t0 + Duration::from_millis(12), true);
        assert_eq!(a.open, 0);
        assert!(a.lateness() >= Duration::from_millis(10));

        // Now packet 6 arrives (5 missing).
        let t1 = t0 + Duration::from_millis(20);
        a.add(6, t1, true);
        assert_eq!(a.open, 1);
        // At t1 + 5ms, 5 is still within the 10ms lateness window.
        assert!(!a.settle(t1 + Duration::from_millis(5)));
        assert!(a.settled <= 5);
        // At t1 + 15ms, 5 is settled as lost.
        assert!(a.settle(t1 + Duration::from_millis(15)));
        assert!(a.settled >= 7);
        assert_eq!(a.gone, 1);
    }

    #[test]
    fn losses_in_bursts_are_told_apart() {
        let at = Instant::now();
        let lost_again = |lost: fn(u64) -> bool| {
            let mut a = Arrivals::new();
            for pn in (1..=4000).filter(|&pn| !lost(pn)) {
                a.add(pn, at, true);
            }
            a.settle_to(4000);
            a.lost_again()
        };
        assert_eq!(lost_again(|_| false), 0.0);
        // One of ten either way: each by itself, and forty in a row.
        assert!(lost_again(|pn| pn % 10 == 0) < 0.11);
        assert!(lost_again(|pn| pn % 400 < 40) > 0.8);
    }

    #[test]
    fn settle_due_reports_deadline() {
        let mut a = Arrivals::new();
        let t0 = Instant::now();
        a.add(1, t0, true);
        assert!(a.settle_due().is_none());

        a.add(3, t0 + Duration::from_millis(1), true);
        assert!(a.settle_due().is_some());
        a.add(2, t0 + Duration::from_millis(5), true);
        assert!(a.settle_due().is_none());
    }

    #[test]
    fn tally_rejects_invalid_fields() {
        let mut buf = Vec::new();
        put_uv(&mut buf, 10); // largest
        put_uv(&mut buf, 12); // settled > largest+1
        put_uv(&mut buf, 0);
        put_uv(&mut buf, 0);
        let mut r = Reader::new(&buf);
        assert!(read_tally(&mut r).is_none());
    }

    #[test]
    fn tally_and_arrivals_upper_bound() {
        let mut buf = Vec::new();
        put_uv(&mut buf, u64::MAX);
        put_uv(&mut buf, 0);
        put_uv(&mut buf, 0);
        put_uv(&mut buf, 0);
        let mut r = Reader::new(&buf);
        assert!(read_tally(&mut r).is_none());

        let mut a = Arrivals::new();
        let t0 = Instant::now();
        a.add(u64::MAX, t0, true);
        let _ = a.settle(t0 + Duration::from_secs(1));
        assert_eq!(a.top, u64::MAX);
        assert_eq!(a.settled, u64::MAX);
    }
}
