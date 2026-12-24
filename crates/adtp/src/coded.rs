//! Coded streams (`stream-recovery: coded`).
//!
//! New stream data is cut into source symbols, one per packet, and up to `k` consecutive
//! symbols form a stripe. A stripe is complete at the receiver once it holds as many
//! independent symbols as the stripe has sources, no matter which: a lost packet is never
//! named or resent, any fresh repair symbol of the stripe replaces it.
//!
//! - Source symbols are usable the moment they arrive, so loss only delays the lost bytes.
//! - The receiver reports the rank of every incomplete stripe next to each ACK.
//! - The sender tops up `sources - rank - in flight`, and sends some repairs ahead.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;

use crate::clock::Instant;
use crate::config::SimdMode;
use crate::fec::{TinyMt32, frame_source_symbol, unframe_source_symbol};
use crate::gf256::{MulAddFn, gf_inv, mul_slice_in_place, select_mul_add_fn};
use crate::wire::Frame;

/// Most source symbols in one stripe. The wire format allows no more.
pub const MAX_STRIPE: usize = 64;
/// Stripes the sender keeps unfinished before it stops taking new data.
const MAX_TX_STRIPES: usize = 1024;
/// Stripes the receiver tracks. Above the sender's bound, so an honest peer never hits it.
const MAX_RX_SPAN: u64 = 4096;
/// Incomplete stripes listed in one report.
pub const MAX_REPORT: usize = 128;

struct TxStripe {
    symbols: Vec<Bytes>,
    closed: bool,
    next_seed: u16,
    /// Symbols sent and neither acknowledged nor declared lost.
    in_flight: usize,
    acked: usize,
    /// Rank from the receiver's report.
    rank: usize,
    /// Repairs to send ahead of any loss report.
    ahead: usize,
}

impl TxStripe {
    fn missing(&self, reported: bool) -> usize {
        let held = if reported { self.rank } else { self.rank.max(self.acked) };
        let lacking = self.symbols.len().saturating_sub(held + self.in_flight);
        // Reported and still here: the receiver may hold all of a stripe that closed early
        // and only miss that it closed. Any further repair says so.
        lacking.max(usize::from(reported && self.closed && self.in_flight == 0))
    }
}

/// Sending half: builds stripes and decides which repair symbols to send.
pub struct CodedSender {
    k: usize,
    mul_add: MulAddFn,
    stripes: BTreeMap<u64, TxStripe>,
    /// Stripe taking new sources; it exists in `stripes` once it has one.
    open: u64,
    /// Stripes below this one were covered by the last report.
    reported_end: u64,
    /// Stripes that may owe a repair.
    due: BTreeSet<u64>,
    /// Fractions of a proactive repair carried from stripe to stripe.
    carry: f64,
    buffered: usize,
    max_buffered: usize,
    pub repairs_sent: u64,
}

impl CodedSender {
    pub fn new(k: usize, max_buffered: usize, simd: SimdMode) -> Self {
        Self {
            k: k.clamp(1, MAX_STRIPE),
            mul_add: select_mul_add_fn(simd),
            stripes: BTreeMap::new(),
            open: 0,
            reported_end: 0,
            due: BTreeSet::new(),
            carry: 0.0,
            buffered: 0,
            max_buffered,
            repairs_sent: 0,
        }
    }

    /// Whether another source may be buffered.
    pub fn has_room(&self) -> bool {
        self.stripes.len() < MAX_TX_STRIPES && self.buffered < self.max_buffered
    }

    /// Turn an encoded `STREAM` frame into the next source symbol. `loss` sizes the repairs
    /// that follow a full stripe.
    pub fn push_source(&mut self, plain: &[u8], loss: f64) -> Frame {
        let id = self.open;
        let k = self.k;
        let stripe = self.stripes.entry(id).or_insert_with(|| TxStripe {
            symbols: Vec::with_capacity(k),
            closed: false,
            next_seed: 1,
            in_flight: 0,
            acked: 0,
            rank: 0,
            ahead: 0,
        });
        let symbol = Bytes::from(frame_source_symbol(plain));
        self.buffered += symbol.len();
        let index = stripe.symbols.len() as u8;
        let payload = symbol.slice(2..);
        stripe.symbols.push(symbol);
        let last = stripe.symbols.len() == k;
        if last {
            stripe.closed = true;
            self.open += 1;
            self.carry += bulk_repairs(k, loss);
            stripe.ahead = self.carry as usize;
            self.carry -= stripe.ahead as f64;
            if stripe.ahead > 0 {
                self.due.insert(id);
            }
        }
        Frame::Coded { stripe: id, index, last, payload }
    }

    /// The sender ran out of data: protect the unfinished stripe now instead of waiting for
    /// a loss report, and start the next one fresh. At most `max` repairs; returns how many.
    pub fn on_idle(&mut self, loss: f64, max: usize) -> usize {
        let id = self.open;
        let Some(stripe) = self.stripes.get_mut(&id) else {
            return 0;
        };
        let ahead = tail_repairs(stripe.symbols.len(), loss).min(max);
        if ahead == 0 {
            return 0;
        }
        stripe.ahead = ahead;
        stripe.closed = true;
        self.open += 1;
        self.due.insert(id);
        ahead
    }

    pub fn on_sent(&mut self, stripe: u64) {
        if let Some(s) = self.stripes.get_mut(&stripe) {
            s.in_flight += 1;
        }
    }

    pub fn on_acked(&mut self, stripe: u64) {
        if let Some(s) = self.stripes.get_mut(&stripe) {
            s.in_flight = s.in_flight.saturating_sub(1);
            s.acked += 1;
            self.due.insert(stripe);
        }
    }

    pub fn on_lost(&mut self, stripe: u64) {
        if let Some(s) = self.stripes.get_mut(&stripe) {
            s.in_flight = s.in_flight.saturating_sub(1);
            self.due.insert(stripe);
        }
    }

    /// The symbol could not leave this host.
    pub fn on_unsent(&mut self, stripe: u64) {
        self.due.insert(stripe);
    }

    /// Apply a report: everything below `base`, and below `end` without an entry, is complete.
    pub fn on_report(&mut self, base: u64, end: u64, ranks: &[(u64, u8)]) {
        // Never beyond what was sent, whatever the peer claims.
        let end = end.min(self.stripes.last_key_value().map_or(self.open, |(id, _)| id + 1));
        for &(id, rank) in ranks {
            if let Some(s) = self.stripes.get_mut(&id) {
                s.rank = s.rank.max(usize::from(rank)).min(s.symbols.len());
                self.due.insert(id);
            }
        }
        let done: Vec<u64> = self
            .stripes
            .range(..end)
            .map(|(id, _)| *id)
            .filter(|id| *id < base || !ranks.iter().any(|(r, _)| r == id))
            .collect();
        for id in done {
            self.finish(id);
        }
        self.reported_end = self.reported_end.max(end);
    }

    fn finish(&mut self, id: u64) {
        if let Some(s) = self.stripes.remove(&id) {
            self.buffered -= s.symbols.iter().map(Bytes::len).sum::<usize>();
            self.due.remove(&id);
            if id == self.open {
                self.open += 1;
            }
        }
    }

    pub fn has_repair_due(&mut self) -> bool {
        while let Some(&id) = self.due.first() {
            if self.stripes.get(&id).is_some_and(|s| s.ahead > 0 || s.missing(id < self.reported_end) > 0) {
                return true;
            }
            self.due.remove(&id);
        }
        false
    }

    /// The next repair symbol to send, oldest stripe first. The caller reports it with
    /// [`Self::on_sent`] once it left.
    pub fn next_repair(&mut self) -> Option<Frame> {
        if !self.has_repair_due() {
            return None;
        }
        let id = *self.due.first()?;
        let mul_add = self.mul_add;
        let s = self.stripes.get_mut(&id)?;
        s.ahead = s.ahead.saturating_sub(1);
        let seed = s.next_seed;
        s.next_seed = s.next_seed.wrapping_add(1).max(1);
        let n = s.symbols.len();
        let mut coeffs = [0u8; MAX_STRIPE];
        TinyMt32::fill_nonzero_coeffs(u32::from(seed), &mut coeffs[..n]);
        let mut payload = vec![0u8; s.symbols.iter().map(Bytes::len).max().unwrap_or(0)];
        for (sym, c) in s.symbols.iter().zip(coeffs) {
            mul_add(&mut payload[..sym.len()], sym, c);
        }
        self.repairs_sent += 1;
        Some(Frame::CodedRepair {
            stripe: id,
            sources: n as u8,
            closed: s.closed,
            seed,
            payload: Bytes::from(payload),
        })
    }
}

/// Recent packet loss of the path itself. Loss next to a queue is the sender's own doing:
/// repairs would add to the overload.
#[derive(Debug, Default)]
pub struct LossMeter {
    seen: f64,
    lost: f64,
}

impl LossMeter {
    pub fn record(&mut self, acked: u64, lost: u64, spurious: u64, queued: bool) {
        let lost = if queued { 0 } else { lost };
        self.seen += (acked + lost) as f64;
        self.lost = (self.lost + lost as f64 - spurious as f64).max(0.0);
        if self.seen > 1024.0 {
            self.seen /= 2.0;
            self.lost /= 2.0;
        }
    }

    pub fn rate(&self) -> f64 {
        // One lost packet in a short history says little about the rate.
        (self.lost / self.seen.max(64.0)).min(0.4)
    }
}

/// What repairs sent ahead at the tail may use: capacity the data leaves free.
#[derive(Debug)]
pub struct SpareCapacity {
    last: Instant,
    /// Recent sending rate in bytes per second.
    rate: f64,
    credit: f64,
}

impl SpareCapacity {
    const MEMORY: f64 = 0.5;
    const MAX_CREDIT: f64 = 32_000.0;
    /// Never less than this, so a few packets a second are protected on any path.
    const MIN_REFILL: f64 = 4_000.0;

    fn new(now: Instant) -> Self {
        Self { last: now, rate: 0.0, credit: Self::MAX_CREDIT }
    }

    pub fn on_sent(&mut self, bytes: usize, capacity: u64, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        let free = (0.85 * capacity as f64 - self.rate).max(Self::MIN_REFILL);
        self.credit = (self.credit + free * dt).min(Self::MAX_CREDIT);
        self.rate = self.rate * (-dt / Self::MEMORY).exp() + bytes as f64 / Self::MEMORY;
    }

    pub fn packets(&self, size: usize) -> usize {
        (self.credit / size.max(1) as f64) as usize
    }

    pub fn spend(&mut self, bytes: usize) {
        self.credit = (self.credit - bytes as f64).max(0.0);
    }
}

/// Coded streams of one connection, both directions.
pub struct CodedStreams {
    pub spare: SpareCapacity,
    pub tx: CodedSender,
    pub rx: CodedReceiver,
    pub loss: LossMeter,
}

impl CodedStreams {
    /// Unfinished stripes are bounded by twice the connection window of the receiving end.
    /// The receiver allows as much again, so its limit only stops a misbehaving peer.
    pub fn new(k: usize, peer_window: u64, local_window: u64, simd: SimdMode) -> Self {
        let limit = |window: u64| (window as usize).saturating_mul(2).clamp(4 << 20, 64 << 20);
        Self {
            spare: SpareCapacity::new(Instant::now()),
            tx: CodedSender::new(k, limit(peer_window), simd),
            rx: CodedReceiver::new(limit(local_window).saturating_mul(2), simd),
            loss: LossMeter::default(),
        }
    }
}

/// Repairs sent behind a full stripe while more data is waiting. Any repair that turns out
/// unnecessary is lost throughput, so send what the loss rate takes on average and leave the
/// rest to the top-up.
fn bulk_repairs(sources: usize, loss: f64) -> f64 {
    if loss < 0.002 { 0.0 } else { sources as f64 * loss / (1.0 - loss) }
}

/// Repairs behind the last stripe of a burst: enough that a further round trip is needed in
/// less than one case out of a hundred.
fn tail_repairs(sources: usize, loss: f64) -> usize {
    if loss < 0.002 || sources == 0 {
        return 0;
    }
    let mut repairs = 0;
    while repairs < sources.max(3) && more_lost_than(sources + repairs, repairs, loss) > 0.01 {
        repairs += 1;
    }
    repairs
}

/// `P(more than r of n packets are lost)` for independent loss.
fn more_lost_than(n: usize, r: usize, p: f64) -> f64 {
    let mut term = (1.0 - p).powi(n as i32);
    let mut sum = term;
    for i in 0..r.min(n) {
        term *= (n - i) as f64 / (i + 1) as f64 * p / (1.0 - p);
        sum += term;
    }
    1.0 - sum
}

struct Row {
    coeffs: [u8; MAX_STRIPE],
    rhs: Vec<u8>,
}

impl Row {
    fn pivot(&self) -> Option<usize> {
        self.coeffs.iter().position(|c| *c != 0)
    }

    fn add(&mut self, coeffs: &[u8; MAX_STRIPE], rhs: &[u8], factor: u8, mul_add: MulAddFn) {
        mul_add(&mut self.coeffs, coeffs, factor);
        if self.rhs.len() < rhs.len() {
            self.rhs.resize(rhs.len(), 0);
        }
        mul_add(&mut self.rhs[..rhs.len()], rhs, factor);
    }
}

struct RxStripe {
    /// Source count, once the last source or a repair of the closed stripe told it.
    sources: Option<usize>,
    known: Vec<Option<Bytes>>,
    held: usize,
    /// Independent equations over the missing sources, in reduced row echelon form.
    rows: Vec<Row>,
    bytes: usize,
}

impl RxStripe {
    fn rank(&self) -> usize {
        self.held + self.rows.len()
    }

    fn complete(&self) -> bool {
        self.sources == Some(self.held)
    }

    fn insert_known(&mut self, index: usize, symbol: Bytes, mul_add: MulAddFn) {
        let mut stale = None;
        for (i, row) in self.rows.iter_mut().enumerate() {
            let c = row.coeffs[index];
            if c != 0 {
                if row.pivot() == Some(index) {
                    stale = Some(i);
                }
                if row.rhs.len() < symbol.len() {
                    row.rhs.resize(symbol.len(), 0);
                }
                mul_add(&mut row.rhs[..symbol.len()], &symbol, c);
                row.coeffs[index] = 0;
            }
        }
        self.bytes += symbol.len();
        self.known[index] = Some(symbol);
        self.held += 1;
        if let Some(i) = stale {
            let row = self.rows.swap_remove(i);
            self.insert_row(row, mul_add);
        }
    }

    fn insert_row(&mut self, mut row: Row, mul_add: MulAddFn) {
        for r in &self.rows {
            let c = row.coeffs[r.pivot().expect("stored rows are not empty")];
            if c != 0 {
                row.add(&r.coeffs, &r.rhs, c, mul_add);
            }
        }
        let Some(p) = row.pivot() else { return };
        let inv = gf_inv(row.coeffs[p]);
        mul_slice_in_place(&mut row.coeffs, inv);
        mul_slice_in_place(&mut row.rhs, inv);
        for r in &mut self.rows {
            let c = r.coeffs[p];
            if c != 0 {
                r.add(&row.coeffs, &row.rhs, c, mul_add);
            }
        }
        self.rows.push(row);
    }

    /// Move every source the equations now determine to `known`.
    fn solve(&mut self, mul_add: MulAddFn, out: &mut Vec<Bytes>) {
        while let Some(i) = self
            .rows
            .iter()
            .position(|r| r.coeffs.iter().filter(|c| **c != 0).count() == 1)
        {
            let row = self.rows.swap_remove(i);
            let index = row.pivot().expect("one coefficient is set");
            let symbol = Bytes::from(row.rhs);
            if let Some(plain) = unframe_source_symbol(&symbol) {
                out.push(Bytes::from(plain));
            }
            self.insert_known(index, symbol, mul_add);
        }
    }
}

/// Receiving half: decodes stripes and reports what they still lack.
pub struct CodedReceiver {
    mul_add: MulAddFn,
    /// Every stripe below is complete.
    base: u64,
    /// One past the newest stripe seen.
    end: u64,
    stripes: BTreeMap<u64, RxStripe>,
    done: BTreeSet<u64>,
    bytes: usize,
    max_bytes: usize,
    report_due: bool,
    pub recovered: u64,
}

impl CodedReceiver {
    pub fn new(max_bytes: usize, simd: SimdMode) -> Self {
        Self {
            mul_add: select_mul_add_fn(simd),
            base: 0,
            end: 0,
            stripes: BTreeMap::new(),
            done: BTreeSet::new(),
            bytes: 0,
            max_bytes,
            report_due: false,
            recovered: 0,
        }
    }

    /// Take a source symbol. Returns its bytes and any others it helped recover.
    pub fn on_source(&mut self, stripe: u64, index: u8, last: bool, payload: Bytes) -> Vec<Bytes> {
        let index = usize::from(index);
        if index >= MAX_STRIPE {
            return Vec::new();
        }
        let mul_add = self.mul_add;
        let mut out = Vec::new();
        self.with_stripe(stripe, payload.len(), |s| {
            if last && s.sources.is_none() {
                s.sources = Some(index + 1);
            }
            if s.known[index].is_none() {
                s.insert_known(index, Bytes::from(frame_source_symbol(&payload)), mul_add);
                out.push(payload);
                s.solve(mul_add, &mut out);
            }
        });
        self.recovered += out.len().saturating_sub(1) as u64;
        out
    }

    pub fn on_repair(&mut self, stripe: u64, sources: u8, closed: bool, seed: u16, payload: &[u8]) -> Vec<Bytes> {
        let n = usize::from(sources);
        if n == 0 || n > MAX_STRIPE || payload.is_empty() {
            return Vec::new();
        }
        let mul_add = self.mul_add;
        let mut out = Vec::new();
        self.with_stripe(stripe, payload.len(), |s| {
            if closed && s.sources.is_none() {
                s.sources = Some(n);
            }
            let mut row = Row { coeffs: [0; MAX_STRIPE], rhs: payload.to_vec() };
            TinyMt32::fill_nonzero_coeffs(u32::from(seed), &mut row.coeffs[..n]);
            for (c, known) in row.coeffs.iter_mut().zip(&s.known) {
                if let Some(sym) = known {
                    if row.rhs.len() < sym.len() {
                        row.rhs.resize(sym.len(), 0);
                    }
                    mul_add(&mut row.rhs[..sym.len()], sym, *c);
                    *c = 0;
                }
            }
            s.insert_row(row, mul_add);
            s.solve(mul_add, &mut out);
        });
        self.recovered += out.len() as u64;
        out
    }

    fn with_stripe(&mut self, id: u64, len: usize, f: impl FnOnce(&mut RxStripe)) {
        // Also for a finished stripe: its sender missed the report.
        self.report_due = true;
        if id < self.base
            || self.done.contains(&id)
            || id - self.base >= MAX_RX_SPAN
            || (self.bytes + len > self.max_bytes && id != self.base)
        {
            return;
        }
        self.end = self.end.max(id + 1);
        let s = self.stripes.entry(id).or_insert_with(|| RxStripe {
            sources: None,
            known: vec![None; MAX_STRIPE],
            held: 0,
            rows: Vec::new(),
            bytes: 0,
        });
        let size = |s: &RxStripe| s.bytes + s.rows.iter().map(|r| r.rhs.len()).sum::<usize>();
        let before = size(s);
        f(s);
        if s.complete() {
            self.bytes -= before;
            self.stripes.remove(&id);
            self.done.insert(id);
            while self.done.remove(&self.base) {
                self.base += 1;
            }
        } else {
            self.bytes = self.bytes + size(s) - before;
        }
    }

    /// The report due with the next ACK, if symbols arrived since the last one.
    pub fn take_report(&mut self) -> Option<Frame> {
        if !std::mem::take(&mut self.report_due) {
            return None;
        }
        let mut ranks = Vec::new();
        let mut end = self.end.max(self.base);
        for id in self.base..self.end {
            if self.done.contains(&id) {
                continue;
            }
            if ranks.len() == MAX_REPORT {
                end = id;
                break;
            }
            ranks.push((id, self.stripes.get(&id).map_or(0, |s| s.rank() as u8)));
        }
        Some(Frame::StripeReport { base: self.base, end, ranks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lossy {
        rng: TinyMt32,
        loss: f64,
    }

    impl Lossy {
        fn drops(&mut self) -> bool {
            f64::from(self.rng.next_u32()) / f64::from(u32::MAX) < self.loss
        }
    }

    fn deliver(rx: &mut CodedReceiver, frame: Frame) -> (u64, Vec<Bytes>) {
        // Through the wire, as a peer would see it.
        let mut wire = Vec::new();
        frame.encode(&mut wire);
        match Frame::decode_one(&wire, &mut 0).unwrap() {
            Frame::Coded { stripe, index, last, payload } => {
                (stripe, rx.on_source(stripe, index, last, payload))
            }
            Frame::CodedRepair { stripe, sources, closed, seed, payload } => {
                (stripe, rx.on_repair(stripe, sources, closed, seed, &payload))
            }
            f => panic!("not a symbol: {f:?}"),
        }
    }

    fn report(tx: &mut CodedSender, rx: &mut CodedReceiver) {
        if let Some(Frame::StripeReport { base, end, ranks }) = rx.take_report() {
            let mut wire = Vec::new();
            Frame::StripeReport { base, end, ranks: ranks.clone() }.encode(&mut wire);
            assert_eq!(
                Frame::decode_one(&wire, &mut 0).unwrap(),
                Frame::StripeReport { base, end, ranks: ranks.clone() }
            );
            tx.on_report(base, end, &ranks);
        }
    }

    fn packet(i: usize) -> Vec<u8> {
        (0..40 + i * 37 % 1200).map(|b| (b * 7 + i) as u8).collect()
    }

    /// Everything arrives exactly once whatever is lost, reports included, and nothing is
    /// left behind on either side.
    #[test]
    fn stripes_survive_any_loss_and_free_their_memory() {
        for (seed, loss) in [(1, 0.0), (2, 0.05), (3, 0.3), (4, 0.6)] {
            let mut link = Lossy { rng: TinyMt32::new(seed), loss };
            let mut tx = CodedSender::new(16, 1 << 24, SimdMode::Auto);
            let mut rx = CodedReceiver::new(1 << 25, SimdMode::Auto);
            let mut got: Vec<Bytes> = Vec::new();
            let total = 500;
            for round in 0..200 {
                let mut flight = Vec::new();
                for i in (round * 25..(round + 1) * 25).filter(|i| *i < total) {
                    flight.push(tx.push_source(&packet(i), loss));
                }
                if round % 3 == 2 {
                    tx.on_idle(loss, 99);
                }
                while let Some(f) = tx.next_repair() {
                    let Frame::CodedRepair { stripe, .. } = &f else { unreachable!() };
                    tx.on_sent(*stripe);
                    flight.push(f);
                }
                let mut fate = Vec::new();
                for f in flight {
                    let id = match &f {
                        Frame::Coded { stripe, .. } => {
                            tx.on_sent(*stripe);
                            *stripe
                        }
                        Frame::CodedRepair { stripe, .. } => *stripe,
                        _ => unreachable!(),
                    };
                    let lost = link.drops();
                    if !lost {
                        got.extend(deliver(&mut rx, f).1);
                    }
                    fate.push((id, lost));
                }
                for (id, lost) in fate {
                    if lost { tx.on_lost(id) } else { tx.on_acked(id) }
                }
                report(&mut tx, &mut rx);
            }
            let mut want: Vec<Vec<u8>> = (0..total).map(packet).collect();
            let mut got: Vec<Vec<u8>> = got.iter().map(|b| b.to_vec()).collect();
            want.sort();
            got.sort();
            assert!(got == want, "loss {loss}: {} of {total}", got.len());
            assert!(tx.stripes.len() <= 1, "loss {loss}: {}", tx.stripes.len());
            assert_eq!(rx.stripes.values().map(|s| s.bytes).sum::<usize>(), rx.bytes);
            assert!(rx.stripes.len() <= 1);
            assert!(tx.next_repair().is_none());
        }
    }

    /// A repair is only sent for what is missing, not once per lost packet and round.
    #[test]
    fn top_up_counts_symbols_in_flight() {
        let mut tx = CodedSender::new(4, 1 << 20, SimdMode::Auto);
        let mut rx = CodedReceiver::new(1 << 20, SimdMode::Auto);
        for i in 0..4 {
            let f = tx.push_source(&packet(i), 0.0);
            tx.on_sent(0);
            if i % 2 == 0 {
                deliver(&mut rx, f);
                tx.on_acked(0);
            }
        }
        report(&mut tx, &mut rx);
        assert!(tx.next_repair().is_none(), "the others may still arrive");
        tx.on_lost(0);
        tx.on_lost(0);
        let a = tx.next_repair().unwrap();
        tx.on_sent(0);
        let b = tx.next_repair().unwrap();
        tx.on_sent(0);
        assert!(tx.next_repair().is_none());
        assert!(deliver(&mut rx, a).1.is_empty());
        assert_eq!(deliver(&mut rx, b).1.len(), 2);
        report(&mut tx, &mut rx);
        assert!(tx.stripes.is_empty() && tx.buffered == 0);
    }

    #[test]
    fn clean_path_sends_no_repairs_and_bulk_overhead_follows_loss() {
        for (loss, max) in [(0.0, 0), (0.05, 60), (0.2, 260)] {
            let mut tx = CodedSender::new(32, 1 << 26, SimdMode::Auto);
            let mut repairs = 0;
            for i in 0..1000 {
                let Frame::Coded { stripe, .. } = tx.push_source(&packet(i), loss) else {
                    unreachable!()
                };
                tx.on_sent(stripe);
                while tx.next_repair().is_some() {
                    repairs += 1;
                }
            }
            tx.on_idle(loss, 99);
            assert!(repairs <= max && (loss == 0.0 || repairs >= max / 2), "{loss}: {repairs}");
        }
        assert_eq!(tail_repairs(1, 0.05), 1);
        assert_eq!(tail_repairs(5, 0.0), 0);
    }

    /// Hostile input: huge ids, absurd reports and floods stay within the bounds.
    #[test]
    fn hostile_symbols_and_reports_are_bounded() {
        let mut rx = CodedReceiver::new(64 * 1024, SimdMode::Auto);
        for i in 1..20_000u64 {
            rx.on_repair(i * 977, 64, false, 9, &[5; 1200]);
            rx.on_source(i, 63, false, Bytes::from_static(&[1; 1200]));
        }
        rx.on_source(crate::wire::MAX_VARINT, 0, true, Bytes::from_static(b"x"));
        assert!(rx.bytes <= 64 * 1024 + 4096, "{}", rx.bytes);
        assert!(rx.stripes.len() < 200);
        let Some(Frame::StripeReport { ranks, .. }) = rx.take_report() else { panic!() };
        assert!(ranks.len() <= MAX_REPORT);

        let mut tx = CodedSender::new(8, 1 << 20, SimdMode::Auto);
        tx.on_report(0, u64::MAX >> 2, &[(5, 200)]);
        for i in 0..8 {
            tx.push_source(&packet(i), 0.0);
            tx.on_sent(0);
        }
        tx.on_report(0, 1, &[(0, 255)]);
        assert!(tx.stripes.contains_key(&0), "incomplete until the receiver says otherwise");
        assert!(tx.next_repair().is_none());
    }
}
