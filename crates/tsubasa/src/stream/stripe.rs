// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Stripe-based no-retransmit FEC engine, loss changepoint tracker, coverage odds,
//! and receiver reconstruction store.

use std::collections::VecDeque;
use std::time::Duration;

use crate::cc;
use crate::fec::{self, Block, Repair};

use super::wire::own_part;

pub const STRIPE_MIN: usize = 64;
pub const STRIPE_MAX: usize = 256;
pub const MAX_STRIPE_SPAN: u64 = 4 * STRIPE_MAX as u64;
pub const STRIPE_QUIET: Duration = Duration::from_millis(2);
pub const SURE: f64 = 0.97;
pub const DOUBT: f64 = 1.0 - SURE;
pub const SMALL: usize = 512;
pub const CERTAIN: f64 = 0.999;
pub const BULK: f64 = 0.5;
pub const MAX_LOSS: f64 = 0.8;
/// Maximum byte overhead of a `REPAIR` frame beyond its coded symbol.
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3;
pub const REPORT_REPEAT: usize = 3;
pub const REPORT_MOST: usize = 16;
pub const MARK_DELAY: Duration = Duration::from_secs(1);
pub const MAX_RECV_SPAN: u64 = 1 << 18;
pub const MAX_RECV_SETS: usize = 1 << 12;

pub const LOSS_SPAN: usize = 512;
pub const LOSS_RECENT: usize = 64;
pub const LOSS_HINT: usize = 64;

/// Running share of packets lost over the last `LOSS_SPAN` packets, with a
/// `LOSS_RECENT`-packet binomial changepoint detector.
#[derive(Clone, Debug, Default)]
pub struct LossShare {
    pub share: f64,
    pub seen: usize,
    recent: u64,
    filled: usize,
    settle: usize,
}

impl LossShare {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_estimate(share: f64, seen: usize) -> Self {
        Self {
            share,
            seen,
            recent: 0,
            filled: 0,
            settle: 0,
        }
    }

    /// Counts `n` packets of which `lost` were lost, evenly spread.
    pub fn fates(&mut self, n: usize, lost: usize) {
        if n == 0 {
            return;
        }
        let lost = lost.min(n);
        let (steps, step_lost) = if n > 2 * LOSS_SPAN {
            let s = 2 * LOSS_SPAN;
            let sl = ((lost as u128 * s as u128) + (n as u128 / 2)) / (n as u128);
            (s, (sl as usize).min(s))
        } else {
            (n, lost)
        };
        let mut prev = 0u128;
        for i in 0..steps {
            let next = ((i as u128 + 1) * (step_lost as u128)) / (steps as u128);
            self.fate(step_lost > 0 && next > prev);
            prev = next;
        }
    }

    pub fn fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.seen < LOSS_SPAN {
            self.seen += 1;
        }
        self.share += (x - self.share) / (self.seen as f64);
        self.recent <<= 1;
        if lost {
            self.recent |= 1;
        }
        if self.filled < LOSS_RECENT {
            self.filled += 1;
        }
        if self.filled < LOSS_RECENT {
            return;
        }
        let k = self.recent.count_ones() as usize;
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = k as f64 / LOSS_RECENT as f64;
                self.seen = LOSS_RECENT;
            }
            return;
        }
        if self.seen <= LOSS_RECENT {
            return;
        }
        let p = self
            .share
            .clamp(1.0 / LOSS_SPAN as f64, 1.0 - 1.0 / LOSS_SPAN as f64);
        if cc::too_few(LOSS_RECENT, k, p) || cc::too_many(LOSS_RECENT, k, p) {
            self.share = k as f64 / LOSS_RECENT as f64;
            self.seen = LOSS_RECENT;
            self.settle = LOSS_RECENT;
        }
    }

    /// Seeds the loss estimate from a prior connection's measurement.
    pub fn remember(&mut self, loss: f64) {
        if loss > 0.0 && self.seen == 0 {
            self.share = loss.min(1.0);
            self.seen = LOSS_HINT;
        }
    }

    /// Loss share used to size repairs, optionally adding one standard error margin.
    pub fn sized(&self, margin: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / self.seen as f64).sqrt();
        }
        p.min(MAX_LOSS)
    }
}

/// Scratch buffers for binomial coverage calculations.
#[derive(Debug, Default)]
pub struct Odds {
    reps: Vec<f64>,
    srcs: Vec<f64>,
}

impl Odds {
    pub fn new() -> Self {
        Self::default()
    }

    /// Probability that a stripe short of `need` symbols recovers them from
    /// `reps` repairs (1 symbol each) and `srcs` in-flight packets (losing one
    /// leaves the stripe 2 more symbols short), under independent loss `p`.
    pub fn covered(&mut self, p: f64, need: isize, srcs: usize, reps: usize) -> f64 {
        if need <= 0 && srcs == 0 {
            return 1.0;
        }
        if p <= 0.0 {
            return if reps as isize >= need { 1.0 } else { 0.0 };
        }
        if (reps as isize) < need {
            return 0.0;
        }
        cc::binom_row(&mut self.reps, reps, 1.0 - p);
        let mut sum = 0.0;
        for m in (0..=reps).rev() {
            sum += self.reps[m];
            self.reps[m] = sum;
        }
        let at = |m: isize, at_least: &[f64]| -> f64 {
            if m <= 0 {
                1.0
            } else if m > reps as isize {
                0.0
            } else {
                at_least[m as usize]
            }
        };
        if srcs == 0 {
            return at(need, &self.reps);
        }
        let mut chance = 0.0;
        cc::binom_row(&mut self.srcs, srcs, p);
        for (y, &py) in self.srcs.iter().enumerate() {
            let req = need + 2 * y as isize;
            if req > reps as isize {
                break;
            }
            chance += py * at(req, &self.reps);
        }
        chance
    }
}

/// Lightweight summary of a frame carried by a numbered packet (for ack accounting).
#[derive(Clone, Copy, Debug)]
pub struct SentFrame {
    pub id: u64,
    pub len: u64,
    pub typ: u8,
    pub fin: bool,
}

/// One member packet retained inside a sender `Stripe`.
pub struct StripeMember {
    pub pn: u64,
    pub b: Option<Vec<u8>>,
    pub own: usize,
    pub must: bool,
    pub in_far: bool,
    pub frames: Vec<SentFrame>,
}

/// Sender's state for one coding stripe.
pub struct Stripe {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub members: Vec<StripeMember>,
    pub size: usize,
    pub rep_pns: Vec<u64>,
    pub heard: usize,
    pub closed: bool,
    pub done: bool,
    pub touched: bool,

    pub block: Option<Block>,
    pub next_r: usize,
    pub ready: VecDeque<Repair>,

    pub fly: usize,
    pub must: usize,
    pub rep_fly: usize,
    pub got: usize,
    pub rep_got: usize,

    pub aim: f64,
    pub ahead: bool,
    pub poke: usize,
    pub queued: bool,
    pub tail: bool,

    pub burst_rate: f64,
}

impl Stripe {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            members: Vec::new(),
            size: 0,
            rep_pns: Vec::new(),
            heard: 0,
            closed: false,
            done: false,
            touched: false,
            block: None,
            next_r: 0,
            ready: VecDeque::new(),
            fly: 0,
            must: 0,
            rep_fly: 0,
            got: 0,
            rep_got: 0,
            aim: 0.0,
            ahead: false,
            poke: 0,
            queued: false,
            tail: false,
            burst_rate: 0.0,
        }
    }

    /// True if nothing more needs to be done for this stripe.
    pub fn settled(&self) -> bool {
        if !self.closed || self.fly > 0 {
            return false;
        }
        if self.missing() == 0 {
            return true;
        }
        self.must == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0
    }

    /// Number of member packets neither at the far end nor in flight.
    pub fn missing(&self) -> usize {
        self.k.saturating_sub(self.fly + self.got)
    }

    /// Number of repair symbols still needed if in-flight member packets arrive.
    pub fn need(&self) -> isize {
        (2 * self.missing() as isize) - (self.rep_got as isize)
    }

    /// Target confidence when supplying this stripe defensively.
    pub fn sure(&self) -> f64 {
        if self.size <= SMALL { CERTAIN } else { SURE }
    }

    /// Frees retained member packet buffers.
    pub fn free_buffers(&mut self, freed: &mut Vec<Vec<u8>>) {
        for m in &mut self.members {
            if let Some(buf) = m.b.take() {
                freed.push(buf);
            }
        }
    }

    /// Builds or pops the next repair symbol `(seed, coded)`.
    /// Returns `(seed, coded, newly_created_block)`.
    pub fn next_repair(&mut self, batch: usize, freed: &mut Vec<Vec<u8>>) -> (u32, Vec<u8>, bool) {
        let mut created_block = false;
        if self.block.is_none() {
            let mut src = Vec::with_capacity(2 * self.members.len());
            for m in &self.members {
                let raw = m.b.as_deref().unwrap_or(&[]);
                let b = if m.own <= raw.len() {
                    &raw[m.own..]
                } else {
                    &[]
                };
                let h = b.len().div_ceil(2);
                src.push(b[..h].to_vec());
                src.push(b[h..].to_vec());
            }
            let block = Block::new(src);
            if block.copied() {
                self.free_buffers(freed);
            }
            self.block = Some(block);
            created_block = true;
        }
        if self.ready.is_empty() {
            let block = self.block.as_ref().expect("block initialized");
            let reps = block.repairs(self.next_r, batch.max(1));
            self.ready.extend(reps);
        }
        let rep = self.ready.pop_front().expect("repair available");
        self.next_r += 1;
        (rep.seed, rep.coded, created_block)
    }
}

/// Slot in the receiver's packet store.
#[derive(Default)]
pub struct RecvSlot {
    pub got: bool,
    pub b: Option<Vec<u8>>,
    pub first: u64,
    pub index: usize,
}

/// Receiver's tracking table of packets at and above the sender's watermark.
#[derive(Default)]
pub struct RecvStore {
    pub base: u64,
    pub slots: VecDeque<RecvSlot>,
    pub held: usize,
}

impl RecvStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advances the watermark to `w`, releasing buffers below it into `spare`.
    pub fn advance(&mut self, w: u64, spare: &mut Vec<Vec<u8>>, spare_limit: usize) {
        if w <= self.base {
            return;
        }
        let n = ((w - self.base).min(self.slots.len() as u64)) as usize;
        for _ in 0..n {
            if let Some(mut sl) = self.slots.pop_front() {
                self.free_slot(&mut sl, spare, spare_limit);
            }
        }
        self.base = w;
    }

    /// Releases the packet bytes held by `sl`.
    pub fn free_slot(&mut self, sl: &mut RecvSlot, spare: &mut Vec<Vec<u8>>, spare_limit: usize) {
        if let Some(buf) = sl.b.take() {
            self.held = self.held.saturating_sub(buf.len());
            if spare.len() < spare_limit {
                spare.push(buf);
            }
        }
    }

    /// Releases the packet bytes at `pn` if it belongs to stripe `first`.
    pub fn free_if_first(
        &mut self,
        pn: u64,
        first: u64,
        spare: &mut Vec<Vec<u8>>,
        spare_limit: usize,
    ) {
        if pn < self.base {
            return;
        }
        let Ok(i) = usize::try_from(pn - self.base) else {
            return;
        };
        if let Some(sl) = self.slots.get_mut(i)
            && sl.first == first
            && let Some(buf) = sl.b.take()
        {
            self.held = self.held.saturating_sub(buf.len());
            if spare.len() < spare_limit {
                spare.push(buf);
            }
        }
    }

    /// Returns true if packet `pn` has arrived or been rebuilt (or is below watermark).
    pub fn got(&self, pn: u64) -> bool {
        if pn < self.base {
            return true;
        }
        let Ok(i) = usize::try_from(pn - self.base) else {
            return false;
        };
        self.slots.get(i).is_some_and(|s| s.got)
    }

    /// Records packet `pn`. Returns false if `pn` is too far above the watermark.
    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: usize) -> bool {
        if pn < self.base {
            return true;
        }
        let i = pn - self.base;
        if i >= MAX_RECV_SPAN {
            return false;
        }
        let idx = i as usize;
        while self.slots.len() <= idx {
            self.slots.push_back(RecvSlot::default());
        }
        if !self.slots[idx].got {
            let blen = b.as_ref().map_or(0, Vec::len);
            self.slots[idx] = RecvSlot {
                got: true,
                b,
                first,
                index,
            };
            self.held += blen;
        }
        true
    }

    /// Takes the bytes of packet `pn` out. It stays known to have arrived.
    pub fn lend(&mut self, pn: u64) -> Option<Vec<u8>> {
        let b = self.slot_mut(pn)?.b.take()?;
        self.held = self.held.saturating_sub(b.len());
        Some(b)
    }

    /// Puts back what `lend` took. Returns it where nothing keeps it any more.
    pub fn give_back(&mut self, pn: u64, b: Vec<u8>) -> Option<Vec<u8>> {
        let len = b.len();
        match self.slot_mut(pn) {
            Some(sl) if sl.b.is_none() => sl.b = Some(b),
            _ => return Some(b),
        }
        self.held += len;
        None
    }

    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base {
            return None;
        }
        let i = usize::try_from(pn - self.base).ok()?;
        self.slots.get(i)
    }

    pub fn slot_mut(&mut self, pn: u64) -> Option<&mut RecvSlot> {
        if pn < self.base {
            return None;
        }
        let i = usize::try_from(pn - self.base).ok()?;
        self.slots.get_mut(i)
    }
}

/// Receiver's state for one stripe.
pub struct RecvSet {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize,
    pub whole: bool,
    /// How many of its repairs are with a `Rebuild` that is under way.
    pub lent: usize,
    pub repairs: Vec<Repair>,
}

impl RecvSet {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            e: 0,
            got: 0,
            whole: false,
            lent: 0,
            repairs: Vec::new(),
        }
    }
}

/// The missing packets of one stripe, rebuilt from what is here of it.
pub struct Rebuild {
    pub first: u64,
    pub k: usize,
    pub e: usize,
    /// The packets that are here: number, place in the stripe, bytes.
    pub have: Vec<(u64, usize, Vec<u8>)>,
    pub repairs: Vec<Repair>,
    /// The packets that were missing. None before `run`, or where the repairs do not suffice.
    pub rebuilt: Option<Vec<Vec<u8>>>,
}

impl Rebuild {
    pub fn missing(&self) -> usize {
        self.k - self.have.len()
    }

    pub fn run(&mut self) {
        let mut halves: Vec<Option<&[u8]>> = vec![None; 2 * self.k];
        for (_, i, raw) in &self.have {
            let b = own_part(raw);
            let (lo, hi) = b.split_at(b.len().div_ceil(2));
            halves[2 * i] = Some(lo);
            halves[2 * i + 1] = Some(hi);
        }
        self.rebuilt = fec::rebuild(&halves, &self.repairs, self.e).map(|symbols| {
            // Those of one packet come one behind the other.
            symbols
                .chunks_exact(2)
                .map(|two| [two[0].1.as_slice(), two[1].1.as_slice()].concat())
                .collect()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_share_and_recv_store_large_spans() {
        let mut ls = LossShare::new();
        ls.fates(1usize << 50, 1usize << 48);
        assert!((0.20..0.30).contains(&ls.share), "{}", ls.share);

        let mut store = RecvStore::new();
        store.base = 1;
        assert!(store.put(1, None, 0, 0));
        assert!(!store.got(1 + (1u64 << 32)));
        assert!(store.slot(1 + (1u64 << 32)).is_none());
    }
}
