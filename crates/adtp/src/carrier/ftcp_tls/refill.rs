//! `fill-holes`: lost segments are sent again, as TCP does.
//!
//! ADTP makes up for lost packets by itself, in new segments, so what fills a hole is only there
//! for those who watch the TCP stream. It is the very bytes that were lost, because an observer
//! may have seen them already, and the receiver throws them away: ADTP would take them for
//! packets that were late and not lost, and wait longer before it calls a packet lost.
//!
//! Both ends have to take part. An acknowledgment that waits at a hole nobody fills would be more
//! conspicuous than the hole, so the handshake settles whether they do.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::carrier::ftcp::segment::{Sack, WINDOW_SCALE};

/// The receive window of both ends. Older holes are given up, by the sender and the receiver.
const WINDOW: u64 = (u16::MAX as u64) << WINDOW_SCALE;
/// Of Linux: `TCP_RTO_MIN`, `TCP_TIMEOUT_INIT` and `TCP_DELACK_MIN`.
const MIN_RTO: Duration = Duration::from_millis(200);
const INITIAL_RTT: Duration = Duration::from_secs(1);
const DELAYED_ACK: Duration = Duration::from_millis(40);
/// Default maximum segment size (RFC 9293). Segments up to this size have room for options.
const SMALL_SEGMENT: usize = 536;
/// Doublings of the wait between two attempts to fill the same hole.
const MAX_BACKOFF: u32 = 6;

/// A segment the peer has not reported.
struct Sent {
    bytes: Bytes,
    at: Instant,
    refills: u32,
}

/// Received bytes behind a hole.
struct Island {
    end: u64,
    /// When the hole in front of it was noticed.
    noticed: Instant,
    /// The higher, the later its last segment arrived.
    touched: u64,
}

/// The sequence numbers of one connection. They are 64 bits long here, and the lower 32 are those
/// of the segments.
pub(crate) struct Refill {
    sent: BTreeMap<u64, Sent>,
    sent_to: u64,
    acked_to: u64,
    /// End of the highest block the peer reported. Whatever is missing before it is a hole.
    reported_to: u64,
    /// When the peer last reported something new, or a timeout made up for that.
    progress: Instant,
    timeouts: u32,
    rtt: Option<(Duration, Duration)>,
    min_rtt: Duration,

    received_to: u64,
    islands: BTreeMap<u64, Island>,
    touches: u64,
    /// Value of `touches` in the last acknowledgment, and how many islands changed since.
    told: u64,
    untold: usize,
    ack_at: Option<Instant>,
}

fn widen(near: u64, seq: u32) -> u64 {
    near.wrapping_add_signed(i64::from(seq.wrapping_sub(near as u32) as i32))
}

impl Refill {
    /// The next sequence numbers to send and to receive.
    pub(crate) fn new(send: u32, receive: u32, now: Instant) -> Self {
        let [send, receive] = [send, receive].map(|seq| 1 << 32 | u64::from(seq));
        Self {
            sent: BTreeMap::new(),
            sent_to: send,
            acked_to: send,
            reported_to: send,
            progress: now,
            timeouts: 0,
            rtt: None,
            min_rtt: Duration::MAX,
            received_to: receive,
            islands: BTreeMap::new(),
            touches: 0,
            told: 0,
            untold: 0,
            ack_at: None,
        }
    }

    /// Remember a segment that was sent for the first time.
    pub(crate) fn sent(&mut self, seq: u32, bytes: Bytes, now: Instant) {
        let start = widen(self.sent_to, seq);
        let end = start + bytes.len() as u64;
        self.sent_to = self.sent_to.max(end);
        // The acknowledgment can be faster than the call that sent the segment.
        if end > self.acked_to && !bytes.is_empty() {
            let segment = Sent {
                bytes,
                at: now,
                refills: 0,
            };
            self.sent.insert(start, segment);
        }
        while let Some(first) = self.sent.first_entry()
            && self.sent_to - first.key() > WINDOW
        {
            first.remove();
        }
    }

    /// Take the acknowledgment of a received segment into account.
    pub(crate) fn acked(&mut self, ack: u32, sack: Sack, now: Instant) {
        let ack = widen(self.acked_to, ack);
        if ack > self.sent_to {
            return;
        }
        let mut newest: Option<Instant> = None;
        let mut news = false;
        let mut reported = |segment: Sent| {
            news = true;
            // It is unknown which copy of a repeated segment arrived.
            if segment.refills == 0 {
                newest = newest.max(Some(segment.at));
            }
        };
        self.acked_to = self.acked_to.max(ack);
        while let Some(first) = self.sent.first_entry()
            && first.key() + first.get().bytes.len() as u64 <= ack
        {
            reported(first.remove());
        }
        for &(start, end) in sack.blocks() {
            let (start, end) = (widen(self.acked_to, start), widen(self.acked_to, end));
            if start < self.acked_to || start >= end || end > self.sent_to {
                continue;
            }
            self.reported_to = self.reported_to.max(end);
            let arrived: Vec<u64> = (self.sent.range(start..end))
                .filter(|(at, segment)| *at + segment.bytes.len() as u64 <= end)
                .map(|(at, _)| *at)
                .collect();
            for at in arrived {
                self.sent.remove(&at).into_iter().for_each(&mut reported);
            }
        }
        if news {
            self.progress = now;
            self.timeouts = 0;
        }
        if let Some(at) = newest {
            self.sample(now.saturating_duration_since(at));
        }
    }

    /// RFC 6298.
    fn sample(&mut self, rtt: Duration) {
        self.min_rtt = self.min_rtt.min(rtt);
        self.rtt = Some(match self.rtt {
            None => (rtt, rtt / 2),
            Some((smooth, var)) => ((smooth * 7 + rtt) / 8, (var * 3 + smooth.abs_diff(rtt)) / 4),
        });
    }

    /// When a hole is filled (again): a round trip after the last attempt and a quarter more,
    /// in case the segment is only late.
    fn hole_due(&self, segment: &Sent) -> Instant {
        let rtt = self.rtt.map_or(INITIAL_RTT, |(smooth, _)| smooth);
        segment.at + rtt * 5 / 4 * (1 << segment.refills.min(MAX_BACKOFF))
    }

    /// When the first segment is sent again because the peer reports nothing at all.
    fn timeout(&self) -> Option<Instant> {
        let (_, first) = self.sent.first_key_value()?;
        let rto = self
            .rtt
            .map_or(INITIAL_RTT, |(smooth, var)| (smooth + var * 4).max(MIN_RTO));
        Some(self.progress.max(first.at) + rto * (1 << self.timeouts.min(MAX_BACKOFF)))
    }

    /// The segments to send again now.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<(u32, Bytes)> {
        let mut due: Vec<u64> = (self.sent.range(..self.reported_to))
            .filter(|(_, segment)| self.hole_due(segment) <= now)
            .map(|(at, _)| *at)
            .collect();
        if due.is_empty() && self.timeout().is_some_and(|at| at <= now) {
            due.extend(self.sent.keys().next());
            self.progress = now;
            self.timeouts += 1;
        }
        let again = due.into_iter().filter_map(|at| {
            let segment = self.sent.get_mut(&at)?;
            segment.at = now;
            segment.refills += 1;
            Some((at as u32, segment.bytes.clone()))
        });
        again.collect()
    }

    /// Note a segment that arrived, `len` with its FIN. Returns whether ADTP should see it.
    pub(crate) fn received(&mut self, seq: u32, len: usize, now: Instant) -> bool {
        if len == 0 {
            return true;
        }
        let mut start = widen(self.received_to, seq);
        let mut end = start + len as u64;
        let highest = (self.islands.last_key_value()).map_or(self.received_to, |(_, i)| i.end);
        // The hole it falls into was noticed when something behind it arrived.
        let hole = (self.islands.range(start..).next()).map(|(_, island)| island.noticed);
        let known = end <= self.received_to
            || (self.islands.range(..=start).next_back()).is_some_and(|(_, i)| end <= i.end);
        // Whatever fills a hole has taken a round trip. Packets that overtook each other have not.
        let late = |noticed| now.saturating_duration_since(noticed) < self.min_rtt / 2;
        let wanted = end > highest || !known && hole.is_some_and(late);

        if !known && start <= self.received_to {
            self.received_to = end;
        } else if !known {
            let mut noticed = hole.unwrap_or(now);
            let mut touched = 0;
            if let Some((&at, before)) = self.islands.range(..=start).next_back()
                && before.end >= start
            {
                (start, noticed) = (at, before.noticed);
                touched = before.touched;
            }
            while let Some((&at, next)) = self.islands.range(start..=end).next() {
                end = end.max(next.end);
                touched = touched.max(next.touched);
                self.islands.remove(&at);
            }
            self.touches += 1;
            self.untold += usize::from(touched <= self.told);
            let island = Island {
                end,
                noticed,
                touched: self.touches,
            };
            self.islands.insert(start, island);
        }
        let had_holes = highest > self.received_to || hole.is_some();
        while let Some(first) = self.islands.first_entry()
            && (*first.key() <= self.received_to || highest.max(end) - self.received_to > WINDOW)
        {
            self.received_to = self.received_to.max(first.remove().end);
        }

        let ack_at = if known || had_holes || !self.islands.is_empty() {
            now
        } else {
            now + DELAYED_ACK
        };
        self.ack_at = Some(self.ack_at.map_or(ack_at, |at| at.min(ack_at)));
        wanted
    }

    /// The acknowledgment for a segment with a payload of `len` bytes that is about to be sent.
    pub(crate) fn acknowledge(&mut self, len: usize) -> (u32, Sack) {
        let mut sack = Sack::default();
        if len <= SMALL_SEGMENT - Sack::MAX_LEN {
            let mut latest: Vec<_> = self.islands.iter().collect();
            latest.sort_unstable_by_key(|(_, island)| std::cmp::Reverse(island.touched));
            for (start, island) in latest.into_iter().take(Sack::MAX_BLOCKS) {
                sack.push(*start as u32, island.end as u32);
            }
        }
        if self.islands.is_empty() || !sack.blocks().is_empty() {
            self.ack_at = None;
            (self.told, self.untold) = (self.touches, 0);
        }
        (self.received_to as u32, sack)
    }

    /// Whether an acknowledgment is due that no other segment has carried.
    pub(crate) fn ack_due(&self, now: Instant) -> bool {
        self.ack_at.is_some_and(|at| at <= now)
    }

    /// Whether an acknowledgment cannot wait until all segments that are here have been handled:
    /// it would not have room for more, and the peer would send again what has arrived.
    pub(crate) fn ack_full(&self) -> bool {
        self.untold >= Sack::MAX_BLOCKS
    }

    /// When [`Self::due`] or [`Self::ack_due`] have something to say.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let holes = self.sent.range(..self.reported_to);
        let holes = holes.map(|(_, segment)| self.hole_due(segment));
        holes.chain(self.timeout()).chain(self.ack_at).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn sack(blocks: &[(u32, u32)]) -> Sack {
        let mut sack = Sack::default();
        blocks
            .iter()
            .for_each(|&(start, end)| sack.push(start, end));
        sack
    }

    fn segment(tag: u8) -> Bytes {
        vec![tag; 100].into()
    }

    /// Five segments that begin shortly before the sequence numbers wrap, and a known round trip.
    fn five_sent(now: Instant) -> (Refill, [u32; 5]) {
        let first = u32::MAX - 249;
        let mut refill = Refill::new(first.wrapping_sub(100), 7, now);
        refill.sent(first.wrapping_sub(100), segment(9), now);
        refill.acked(first, Sack::default(), now + MS * 80);
        let seqs = [0, 1, 2, 3, 4].map(|i| first.wrapping_add(i * 100));
        for (i, seq) in seqs.into_iter().enumerate() {
            refill.sent(seq, segment(i as u8), now + MS * 80);
        }
        (refill, seqs)
    }

    #[test]
    fn a_reported_hole_is_filled_with_the_same_bytes_after_a_round_trip() {
        let start = Instant::now();
        let (mut refill, seqs) = five_sent(start);
        let sent_at = start + MS * 80;
        let heard = sent_at + MS * 80;
        refill.acked(
            seqs[1],
            sack(&[(seqs[2], seqs[3]), (seqs[4], seqs[4].wrapping_add(100))]),
            heard,
        );
        assert!(refill.due(heard).is_empty());
        assert_eq!(refill.deadline(), Some(sent_at + MS * 100));
        let filled = refill.due(sent_at + MS * 100);
        assert_eq!(filled, [(seqs[1], segment(1)), (seqs[3], segment(3))]);
        // Not again until another round trip has passed, and then less often.
        assert!(refill.due(sent_at + MS * 199).is_empty());
        assert_eq!(refill.due(sent_at + MS * 300).len(), 2);
        refill.acked(
            seqs[4].wrapping_add(100),
            Sack::default(),
            sent_at + MS * 380,
        );
        assert_eq!(refill.deadline(), None);
    }

    #[test]
    fn silence_repeats_only_the_first_segment() {
        let start = Instant::now();
        let (mut refill, seqs) = five_sent(start);
        // 80 ms and four times half of that.
        let timeout = start + MS * (80 + 240);
        assert_eq!(refill.deadline(), Some(timeout));
        assert_eq!(refill.due(timeout), [(seqs[0], segment(0))]);
        assert_eq!(refill.deadline(), Some(timeout + MS * 480));
    }

    #[test]
    fn acknowledgments_of_nothing_that_was_sent_are_ignored() {
        let start = Instant::now();
        let (mut refill, seqs) = five_sent(start);
        let end = seqs[4].wrapping_add(100);
        refill.acked(end.wrapping_add(1), Sack::default(), start + MS * 90);
        refill.acked(
            seqs[0],
            sack(&[(seqs[2], end.wrapping_add(1)), (seqs[3], seqs[2])]),
            start + MS * 90,
        );
        assert_eq!(refill.sent.len(), 5);
        assert_eq!(refill.reported_to, refill.acked_to - 100);
    }

    #[test]
    fn the_acknowledgment_waits_at_a_hole_and_reports_the_rest() {
        let now = Instant::now();
        let base = u32::MAX - 149;
        let at = |i: u32| base.wrapping_add(i * 100);
        let mut refill = Refill::new(1, base, now);
        refill.sample(MS * 80);

        assert!(refill.received(at(0), 100, now));
        assert!(!refill.ack_due(now) && refill.ack_due(now + DELAYED_ACK));
        assert_eq!(refill.acknowledge(1400), (at(1), Sack::default()));
        assert_eq!(refill.deadline(), None);

        for i in [2, 3, 5] {
            assert!(refill.received(at(i), 100, now));
            assert!(refill.ack_due(now));
        }
        // A full segment has no room for the blocks, so the news still has to get out.
        assert_eq!(refill.acknowledge(1400), (at(1), Sack::default()));
        assert!(refill.ack_due(now));
        let blocks = sack(&[(at(5), at(6)), (at(2), at(4))]);
        assert_eq!(refill.acknowledge(0), (at(1), blocks));
        assert!(!refill.ack_due(now));

        // More islands than fit cannot wait for the segments behind them.
        let mut busy = Refill::new(1, base, now);
        for i in [2, 4, 6, 7, 6] {
            assert!(!busy.ack_full());
            busy.received(at(i), 100, now);
        }
        busy.received(at(9), 100, now);
        assert!(busy.ack_full());
        busy.acknowledge(0);
        assert!(!busy.ack_full());

        // Overtaken on the way, so ADTP has not given it up.
        assert!(refill.received(at(4), 100, now + MS * 10));
        assert_eq!(refill.acknowledge(0), (at(1), sack(&[(at(2), at(6))])));
        // Fills the hole, but ADTP must not see it.
        assert!(!refill.received(at(1), 100, now + MS * 100));
        assert!(refill.ack_due(now + MS * 100));
        assert_eq!(refill.acknowledge(0), (at(6), Sack::default()));
        // Neither a second copy, which is acknowledged at once.
        assert!(!refill.received(at(1), 100, now + MS * 100));
        assert!(refill.ack_due(now + MS * 100));
    }

    #[test]
    fn both_ends_give_up_a_hole_that_leaves_the_window() {
        let now = Instant::now();
        let big = (1 << 20) - 17;
        let (mut tx, mut rx) = (Refill::new(0, 0, now), Refill::new(0, 0, now));
        tx.sent(0, vec![0; 100].into(), now);
        for i in 0..32u32 {
            tx.sent(100 + i * big, vec![0; big as usize].into(), now);
            rx.received(100 + i * big, big as usize, now);
        }
        assert_eq!(
            tx.sent.first_key_value().map(|(at, _)| *at as u32),
            Some(100)
        );
        assert_eq!(rx.acknowledge(0), (100 + 32 * big, Sack::default()));
    }
}
