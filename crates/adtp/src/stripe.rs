//! Coded stripes, which carry the reliable data of FEC mode.
//!
//! Packets are grouped into stripes in the order they are sent. The receiver has a stripe once it
//! holds as many of its pieces as it has packets: the packets themselves, or repairs, which are
//! random combinations over GF(2^8) of all of them. For a lost packet the sender sends repairs until
//! enough pieces have arrived, and any of them will do. Only of many that are lost at once some are
//! sent again, as it takes long to rebuild them.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use crate::config::SimdMode;
use crate::fec::TinyMt32;
use crate::gf256::{MulAddFn, gf_inv, mul_slice_in_place, select_mul_add_fn};
use crate::rate::Loss;

/// Most packets in a stripe. Their number has to fit a byte on the wire.
pub const MAX_STRIPE: usize = 255;
/// Stripes the receiver keeps open, so that a peer cannot make it hold more.
const MAX_OPEN: u64 = 1024;

/// Most lost packets of a stripe that repairs make up for. To rebuild one costs the receiver work
/// on as many bytes as the stripe has, so what is lost beyond that is sent again as it was.
const MAX_REBUILT: usize = 16;

/// What a sent packet carries of a stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub stripe: u64,
    /// Which packet of the stripe. None for a repair.
    pub index: Option<u8>,
}

/// What a stripe that is short of pieces needs next.
pub enum Owed {
    Repair(StripeRepair),
    /// A packet that got lost, as it was sent before.
    Packet {
        stripe: u64,
        index: u8,
        length_before: u8,
        data: Bytes,
    },
}

impl Owed {
    pub fn piece(&self) -> Piece {
        match *self {
            Self::Repair(StripeRepair { stripe, .. }) => Piece {
                stripe,
                index: None,
            },
            Self::Packet { stripe, index, .. } => Piece {
                stripe,
                index: Some(index),
            },
        }
    }
}

/// A combination of all `len` packets of `stripe`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeRepair {
    pub stripe: u64,
    pub len: u8,
    /// Length of the stripe before, as with every packet.
    pub length_before: u8,
    pub seed: u16,
    pub payload: Bytes,
}

/// What the receiver holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripeReport {
    /// All stripes before this one are complete.
    pub complete_before: u64,
    /// Useful pieces of the ones after it that are not, oldest first.
    pub held: Vec<(u64, u8)>,
    /// Complete ones after `complete_before`.
    pub complete: Vec<u64>,
}

fn coefficients(seed: u16, len: usize) -> [u8; MAX_STRIPE] {
    let mut out = [0; MAX_STRIPE];
    TinyMt32::fill_nonzero_coeffs(u32::from(seed), &mut out[..len]);
    out
}

/// `sum += coefficient * packet`, where a packet counts as its length, itself, and zeros.
fn add_packet(sum: &mut [u8], packet: &[u8], coefficient: u8, mul_add: MulAddFn) {
    mul_add(
        &mut sum[..2],
        &(packet.len() as u16).to_be_bytes(),
        coefficient,
    );
    mul_add(&mut sum[2..2 + packet.len()], packet, coefficient);
}

/// How many more pieces to send so that `needed` arrive, with `in_flight` on their way already and
/// each lost with probability `loss`. The chance that they do not suffice is at most `risk`, which
/// is at most one half.
pub fn pieces_to_send(needed: usize, in_flight: usize, loss: f64, risk: f64) -> usize {
    if needed == 0 {
        return 0;
    }
    if loss <= 0.0 {
        return needed.saturating_sub(in_flight);
    }
    // Beyond this a path is as good as dead, and the number would grow without bound.
    let loss = loss.min(0.9);
    // Fewer than on average are never enough, with a risk of at most one half.
    let average = (needed as f64 / (1.0 - loss)) as usize;
    let mut sent = in_flight.max(average);
    while short_of(needed, sent, loss) > risk {
        sent += 1;
    }
    sent - in_flight
}

/// Chance that fewer than `needed` of `sent` pieces arrive.
fn short_of(needed: usize, sent: usize, loss: f64) -> f64 {
    // Terms of the binomial distribution, from logarithms because `loss^sent` may underflow.
    let ratio = ((1.0 - loss) / loss).ln();
    let mut term = sent as f64 * loss.ln();
    let mut sum = 0.0;
    for arrived in 0..needed {
        sum += term.exp();
        term += ((sent - arrived) as f64 / (arrived + 1) as f64).ln() + ratio;
    }
    sum
}

struct Sending {
    packets: Vec<Bytes>,
    length_before: u8,
    closed: bool,
    in_flight: usize,
    held: usize,
    /// Packets that got lost and were not sent again.
    lost: Vec<u8>,
    /// Pieces to send, for the risk this was worked out for. None if that has to be done again.
    owed: Option<(usize, f64)>,
}

impl Sending {
    fn owed(&mut self, loss: f64, risk: f64) -> usize {
        if !self.closed {
            return 0;
        }
        if let Some((owed, for_risk)) = self.owed
            && for_risk == risk
        {
            return owed;
        }
        let missing = self.packets.len().saturating_sub(self.held);
        let owed = pieces_to_send(missing, self.in_flight, loss, risk);
        self.owed = Some((owed, risk));
        owed
    }
}

pub struct StripeSender {
    mul_add: MulAddFn,
    /// Number of the first stripe in `stripes`.
    first: u64,
    /// `None` once complete.
    stripes: VecDeque<Option<Sending>>,
    seed: u16,
    /// Packets after which a stripe is closed.
    size: usize,
    last_length: u8,
    loss: Loss,
    /// Bound for `loss`, in which a queue that ran over counts as if the path were that bad.
    path_loss: f64,
    /// Stripes before this one were given up.
    skipped: u64,
    largest: usize,
}

impl StripeSender {
    pub fn new(simd: SimdMode) -> Self {
        Self {
            mul_add: select_mul_add_fn(simd),
            first: 0,
            stripes: VecDeque::new(),
            seed: 0,
            size: MAX_STRIPE,
            last_length: 0,
            loss: Loss::default(),
            path_loss: 1.0,
            skipped: 0,
            largest: 0,
        }
    }

    pub fn set_size(&mut self, packets: usize) {
        self.size = packets.clamp(1, MAX_STRIPE);
    }

    /// Share of the packets that the path loses however little is sent.
    pub fn set_path_loss(&mut self, loss: f64) {
        self.path_loss = loss;
    }

    /// Forget the loss and stripe size learned on a route that died. Stripe numbers go on.
    pub fn reset_route(&mut self) {
        self.size = MAX_STRIPE;
        self.loss = Loss::default();
        self.path_loss = 1.0;
        for stripe in self.stripes.iter_mut().flatten() {
            stripe.owed = None;
        }
    }

    fn get(&mut self, stripe: u64) -> Option<&mut Sending> {
        let index = usize::try_from(stripe.checked_sub(self.first)?).ok()?;
        self.stripes.get_mut(index)?.as_mut()
    }

    fn open(&self) -> Option<&Sending> {
        self.stripes.back()?.as_ref().filter(|s| !s.closed)
    }

    /// Stripe and index of the next packet, and the length of the stripe before, which the
    /// receiver needs to know that it is complete.
    pub fn next(&self) -> (u64, u8, u8) {
        let end = self.first + self.stripes.len() as u64;
        match self.open() {
            Some(s) => (end - 1, s.packets.len() as u8, s.length_before),
            None => (end, 0, self.last_length),
        }
    }

    /// A packet was sent as `next()` said.
    pub fn push(&mut self, packet: Bytes) {
        if self.open().is_none() {
            self.stripes.push_back(Some(Sending {
                packets: Vec::new(),
                length_before: self.last_length,
                closed: false,
                in_flight: 0,
                held: 0,
                lost: Vec::new(),
                owed: None,
            }));
        }
        let size = self.size;
        self.largest = self.largest.max(packet.len());
        if let Some(Some(stripe)) = self.stripes.back_mut() {
            stripe.packets.push(packet);
            stripe.in_flight += 1;
            stripe.closed = stripe.packets.len() >= size;
            self.last_length = stripe.packets.len() as u8;
        }
    }

    /// Nothing more to send for now: what was sent last must not wait for more.
    pub fn close(&mut self) {
        if let Some(Some(stripe)) = self.stripes.back_mut() {
            stripe.closed = true;
        }
    }

    /// A piece arrived or was lost, as far as the acknowledgements tell.
    pub fn on_piece_settled(&mut self, piece: Piece, arrived: bool) {
        self.loss.add(!arrived);
        self.settle(piece, arrived);
    }

    /// A piece did not get onto the wire. A repair will do instead.
    pub fn on_piece_unsent(&mut self, piece: Piece) {
        self.settle(piece, false);
    }

    fn settle(&mut self, piece: Piece, arrived: bool) {
        if let Some(stripe) = self.get(piece.stripe) {
            stripe.in_flight = stripe.in_flight.saturating_sub(1);
            stripe.owed = None;
            if arrived {
                stripe.held += 1;
            } else {
                stripe.lost.extend(piece.index);
            }
        }
    }

    /// Call after `on_piece_settled` for what the same acknowledgement settled.
    pub fn on_report(&mut self, report: &StripeReport) {
        for &(stripe, held) in &report.held {
            let Some(s) = self.get(stripe) else {
                continue;
            };
            s.held = usize::from(held);
            s.owed = None;
            // The receiver cannot tell that the last one is complete.
            if s.held >= s.packets.len() {
                self.finish(stripe);
            }
        }
        for &stripe in &report.complete {
            self.finish(stripe);
        }
        let end = self.first + self.stripes.len() as u64;
        for stripe in self.first..report.complete_before.min(end) {
            self.finish(stripe);
        }
        while matches!(self.stripes.front(), Some(None)) {
            self.stripes.pop_front();
            self.first += 1;
        }
    }

    /// One that is still open has not been sent in full, whatever the peer says.
    fn finish(&mut self, stripe: u64) {
        if self.get(stripe).is_some_and(|s| s.closed) {
            self.stripes[(stripe - self.first) as usize] = None;
        }
    }

    pub fn owes_piece(&mut self, risk: f64) -> bool {
        self.owing(risk).is_some()
    }

    /// The oldest stripe that is short of pieces.
    fn owing(&mut self, risk: f64) -> Option<usize> {
        let loss = self.loss.rate().min(self.path_loss);
        self.stripes
            .iter_mut()
            .position(|s| s.as_mut().is_some_and(|s| s.owed(loss, risk) > 0))
    }

    /// A piece that is owed.
    pub fn next_owed(&mut self, risk: f64) -> Option<Owed> {
        let index = self.owing(risk)?;
        let stripe = self.stripes[index].as_mut()?;
        stripe.in_flight += 1;
        if let Some((owed, _)) = &mut stripe.owed {
            *owed -= 1;
        }
        if stripe.lost.len() > MAX_REBUILT
            && let Some(lost) = stripe.lost.pop()
            && let Some(data) = stripe.packets.get(usize::from(lost))
        {
            return Some(Owed::Packet {
                stripe: self.first + index as u64,
                index: lost,
                length_before: stripe.length_before,
                data: data.clone(),
            });
        }
        self.seed = self.seed.wrapping_add(1);
        let len = stripe.packets.len();
        let coefficients = coefficients(self.seed, len);
        let size = stripe.packets.iter().map(Bytes::len).max()?;
        let mut payload = vec![0; 2 + size];
        for (packet, &c) in stripe.packets.iter().zip(&coefficients) {
            add_packet(&mut payload, packet, c, self.mul_add);
        }
        Some(Owed::Repair(StripeRepair {
            stripe: self.first + index as u64,
            len: len as u8,
            length_before: stripe.length_before,
            seed: self.seed,
            payload: payload.into(),
        }))
    }

    /// Whether the last packets still wait for more to share their stripe with.
    pub fn is_open(&self) -> bool {
        self.open().is_some()
    }

    /// The receiver keeps no more stripes than this.
    pub fn is_full(&self) -> bool {
        self.stripes.len() as u64 >= MAX_OPEN && !self.is_open()
    }

    /// Size of the largest packet. Repairs are as large.
    pub fn largest(&self) -> usize {
        self.largest
    }

    /// What to tell a receiver that still waits for stripes that were given up.
    pub fn skip_for(&self, report: &StripeReport) -> Option<u64> {
        (report.complete_before < self.skipped).then_some(self.skipped)
    }

    pub fn is_empty(&self) -> bool {
        self.stripes.is_empty()
    }

    /// Everything not known to have arrived, to be sent another way.
    pub fn take_unfinished(&mut self) -> Vec<Bytes> {
        self.first += self.stripes.len() as u64;
        self.skipped = self.first;
        self.largest = 0;
        self.stripes
            .drain(..)
            .flatten()
            .flat_map(|s| s.packets)
            .collect()
    }
}

#[derive(Default)]
struct Receiving {
    packets: BTreeMap<u8, Bytes>,
    repairs: Vec<StripeRepair>,
    /// Known from a repair or from the next stripe.
    len: Option<u8>,
    complete: bool,
}

pub struct StripeReceiver {
    mul_add: MulAddFn,
    complete_before: u64,
    stripes: BTreeMap<u64, Receiving>,
    bytes: usize,
    max_bytes: usize,
}

impl Receiving {
    fn bytes(&self) -> usize {
        let packets = self.packets.values().map(Bytes::len);
        packets
            .chain(self.repairs.iter().map(|r| r.payload.len()))
            .sum()
    }
}

impl StripeReceiver {
    /// `max_bytes` bounds what is kept to work out repairs.
    pub fn new(simd: SimdMode, max_bytes: usize) -> Self {
        Self {
            mul_add: select_mul_add_fn(simd),
            complete_before: 0,
            stripes: BTreeMap::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// The stripe, if there is room for another piece. The oldest must always be able to finish.
    fn get(&mut self, stripe: u64) -> Option<&mut Receiving> {
        let ahead = stripe.checked_sub(self.complete_before)?;
        if ahead >= MAX_OPEN || (ahead > 0 && self.bytes >= self.max_bytes) {
            return None;
        }
        Some(self.stripes.entry(stripe).or_default()).filter(|s| !s.complete)
    }

    /// A packet arrived, with the length of the stripe before its own. It is the caller's to
    /// deliver if this says it is new. The rest are packets that could be rebuilt with it.
    pub fn on_packet(
        &mut self,
        stripe: u64,
        index: u8,
        length_before: u8,
        packet: Bytes,
    ) -> (bool, Vec<Bytes>) {
        let Some(s) = self.get(stripe) else {
            return (false, Vec::new());
        };
        if s.len.is_some_and(|len| index >= len) || s.packets.contains_key(&index) {
            return (false, Vec::new());
        }
        let bytes = packet.len();
        s.packets.insert(index, packet);
        self.bytes += bytes;
        let mut rebuilt = self.on_length_before(stripe, length_before);
        rebuilt.extend(self.solve(stripe));
        (true, rebuilt)
    }

    fn on_length_before(&mut self, stripe: u64, length: u8) -> Vec<Bytes> {
        let before = stripe.wrapping_sub(1);
        // Even if nothing of it has arrived: it cannot be left out of the report.
        let Some(s) = self.get(before) else {
            return Vec::new();
        };
        if length == 0
            || s.len.is_some()
            || s.packets
                .last_key_value()
                .is_some_and(|(&i, _)| i >= length)
        {
            return Vec::new();
        }
        s.len = Some(length);
        self.solve(before)
    }

    /// The sender gave up the stripes before this one, and sent their packets another way.
    pub fn skip_to(&mut self, stripe: u64) {
        if stripe > self.complete_before {
            self.stripes = self.stripes.split_off(&stripe);
            self.bytes = self.stripes.values().map(Receiving::bytes).sum();
            self.complete_before = stripe;
            self.pop_complete();
        }
    }

    fn pop_complete(&mut self) {
        while self
            .stripes
            .first_key_value()
            .is_some_and(|(&first, s)| first == self.complete_before && s.complete)
        {
            self.stripes.pop_first();
            self.complete_before += 1;
        }
    }

    /// A repair arrived. Returns the packets that could be rebuilt.
    pub fn on_repair(&mut self, repair: StripeRepair) -> Vec<Bytes> {
        let stripe = repair.stripe;
        let Some(s) = self.get(stripe) else {
            return Vec::new();
        };
        let longest = s.packets.values().map(Bytes::len).max().unwrap_or(0);
        let fits = repair.len > 0
            && repair.payload.len() >= 2 + longest
            && s.len.is_none_or(|len| len == repair.len)
            && s.packets
                .last_key_value()
                .is_none_or(|(&i, _)| i < repair.len)
            && s.repairs
                .iter()
                .all(|r| r.payload.len() == repair.payload.len())
            && s.repairs.iter().all(|r| r.seed != repair.seed);
        if !fits {
            return Vec::new();
        }
        s.len = Some(repair.len);
        let length_before = repair.length_before;
        let bytes = repair.payload.len();
        s.repairs.push(repair);
        self.bytes += bytes;
        let mut rebuilt = self.on_length_before(stripe, length_before);
        rebuilt.extend(self.solve(stripe));
        rebuilt
    }

    /// Rebuild what is missing if there are enough pieces.
    fn solve(&mut self, stripe: u64) -> Vec<Bytes> {
        let mul_add = self.mul_add;
        let Some(s) = self.stripes.get_mut(&stripe) else {
            return Vec::new();
        };
        let Some(len) = s.len.map(usize::from) else {
            return Vec::new();
        };
        if s.packets.len() + s.repairs.len() < len {
            return Vec::new();
        }
        let missing: Vec<usize> = (0..len)
            .filter(|&i| !s.packets.contains_key(&(i as u8)))
            .collect();
        // Gauss-Jordan elimination. Each row is a repair without the packets that are here, and
        // has a 1 for one missing packet that no other row has.
        let mut rows: Vec<Row> = Vec::with_capacity(missing.len());
        let mut useful = Vec::with_capacity(missing.len());
        for repair in std::mem::take(&mut s.repairs) {
            if rows.len() == missing.len() {
                break;
            }
            let all = coefficients(repair.seed, len);
            let mut row = Row {
                packet: 0,
                coefficients: missing.iter().map(|&i| all[i]).collect(),
                sum: Vec::new(),
            };
            let factors: Vec<u8> = rows.iter().map(|r| row.coefficients[r.packet]).collect();
            for (other, &c) in rows.iter().zip(&factors) {
                mul_add(&mut row.coefficients, &other.coefficients, c);
            }
            // None if the others say the same already.
            let Some(packet) = row.coefficients.iter().position(|&c| c != 0) else {
                self.bytes -= repair.payload.len();
                continue;
            };
            row.packet = packet;
            row.sum = repair.payload.to_vec();
            for (&index, here) in &s.packets {
                add_packet(&mut row.sum, here, all[usize::from(index)], mul_add);
            }
            for (other, &c) in rows.iter().zip(&factors) {
                mul_add(&mut row.sum, &other.sum, c);
            }
            let inverse = gf_inv(row.coefficients[packet]);
            mul_slice_in_place(&mut row.coefficients, inverse);
            mul_slice_in_place(&mut row.sum, inverse);
            for other in &mut rows {
                let c = other.coefficients[packet];
                mul_add(&mut other.coefficients, &row.coefficients, c);
                mul_add(&mut other.sum, &row.sum, c);
            }
            rows.push(row);
            useful.push(repair);
        }
        if rows.len() < missing.len() {
            s.repairs = useful;
            return Vec::new();
        }
        let kept = s.bytes() + useful.iter().map(|r| r.payload.len()).sum::<usize>();
        *s = Receiving {
            complete: true,
            ..Receiving::default()
        };
        self.bytes = self.bytes.saturating_sub(kept);
        self.pop_complete();
        rows.sort_unstable_by_key(|row| row.packet);
        rows.into_iter()
            .filter_map(|row| unframe(row.sum))
            .collect()
    }

    /// `limit` bounds the stripes that are listed.
    pub fn report(&self, limit: usize) -> StripeReport {
        let open = self.stripes.iter().take(limit);
        StripeReport {
            complete_before: self.complete_before,
            complete: open
                .clone()
                .filter(|(_, s)| s.complete)
                .map(|(&n, _)| n)
                .collect(),
            held: open
                .filter(|(_, s)| !s.complete)
                .map(|(&n, s)| (n, (s.packets.len() + s.repairs.len()).min(MAX_STRIPE) as u8))
                .collect(),
        }
    }
}

struct Row {
    /// Which of the missing packets it has the 1 for.
    packet: usize,
    coefficients: Vec<u8>,
    sum: Vec<u8>,
}

fn unframe(sum: Vec<u8>) -> Option<Bytes> {
    let len = usize::from(u16::from_be_bytes([sum[0], sum[1]]));
    (2 + len <= sum.len()).then(|| Bytes::from(sum).slice(2..2 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = self.0;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^ (x >> 31)
        }

        fn chance(&mut self, p: f64) -> bool {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64 <= p
        }
    }

    fn packet(n: usize) -> Bytes {
        let len = 1 + n * 7 % 90;
        (0..len).map(|i| (n * 31 + i * 17) as u8).collect()
    }

    /// Send `count` packets with every piece lost at `loss`, acknowledging once per flight.
    /// Returns the pieces sent, and the flights it took.
    fn transfer(count: usize, size: usize, loss: f64, tail_risk: f64) -> (usize, usize) {
        let mut random = Random(count as u64 ^ loss.to_bits());
        let mut tx = StripeSender::new(SimdMode::Auto);
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1 << 20);
        tx.set_size(size);
        for n in 0..Loss::PACKETS {
            let lost = |n: usize| (n as f64 * loss) as usize;
            tx.loss.add(lost(n + 1) > lost(n));
        }
        let mut got = Vec::new();
        let mut sent = 0;
        let mut settled = Vec::new();
        for n in 0..count {
            let (stripe, index, before) = tx.next();
            tx.push(packet(n));
            sent += 1;
            let arrived = !random.chance(loss);
            let piece = Piece {
                stripe,
                index: Some(index),
            };
            settled.push((piece, arrived));
            if arrived {
                let (new, rebuilt) = rx.on_packet(stripe, index, before, packet(n));
                assert!(new);
                got.push(packet(n));
                got.extend(rebuilt);
            }
        }
        tx.close();
        let mut flights = 1;
        loop {
            while let Some(owed) = tx.next_owed(tail_risk) {
                sent += 1;
                let arrived = !random.chance(loss);
                settled.push((owed.piece(), arrived));
                match owed {
                    _ if !arrived => {}
                    Owed::Repair(repair) => got.extend(rx.on_repair(repair)),
                    Owed::Packet {
                        stripe,
                        index,
                        length_before,
                        data,
                    } => {
                        let (new, rebuilt) =
                            rx.on_packet(stripe, index, length_before, data.clone());
                        got.extend(new.then_some(data));
                        got.extend(rebuilt);
                    }
                }
            }
            for (piece, arrived) in settled.drain(..) {
                tx.on_piece_settled(piece, arrived);
            }
            tx.on_report(&rx.report(32));
            if tx.is_empty() {
                break;
            }
            flights += 1;
            assert!(flights < 200, "does not finish");
        }
        let mut want: Vec<Bytes> = (0..count).map(packet).collect();
        want.sort_unstable();
        got.sort_unstable();
        assert!(want == got, "delivered other packets than were sent");
        (sent, flights)
    }

    #[test]
    fn everything_arrives_once_whatever_is_lost() {
        for loss in [0.0, 0.01, 0.1, 0.3, 0.6] {
            for (count, size) in [(1, 255), (3, 255), (64, 64), (600, 100), (600, 255)] {
                transfer(count, size, loss, 0.01);
            }
        }
    }

    #[test]
    fn nothing_is_added_to_a_path_that_loses_nothing() {
        assert_eq!(transfer(1000, 100, 0.0, 0.5), (1000, 1));
    }

    #[test]
    fn a_bulk_transfer_needs_little_more_than_what_gets_lost() {
        for loss in [0.05, 0.2, 0.4] {
            let (sent, _) = transfer(4_000, 200, loss, 0.5);
            let overhead = sent as f64 * (1.0 - loss) / 4_000.0;
            assert!(overhead < 1.08, "loss {loss}: {overhead}");
        }
    }

    #[test]
    fn the_end_of_a_transfer_rarely_needs_a_second_flight() {
        let late = (0..400)
            .filter(|n| transfer(40 + n, 255, 0.2, 0.01).1 > 1)
            .count();
        assert!(late <= 12, "{late} of 400");
    }

    #[test]
    fn pieces_to_send_keeps_the_risk() {
        assert_eq!(pieces_to_send(5, 2, 0.0, 0.01), 3);
        assert_eq!(pieces_to_send(0, 0, 0.5, 0.01), 0);
        // One piece at 10 % loss: 1 - 0.1^2 = 99 %.
        assert_eq!(pieces_to_send(1, 0, 0.1, 0.0101), 2);
        assert_eq!(pieces_to_send(1, 2, 0.1, 0.0101), 0);
        let sent = pieces_to_send(200, 0, 0.2, 0.01);
        assert!((260..=275).contains(&sent), "{sent}");
    }

    /// To rebuild a whole stripe takes a slow receiver longer than to receive it.
    #[test]
    fn little_has_to_be_rebuilt_after_a_burst_of_losses() {
        let mut tx = StripeSender::new(SimdMode::Auto);
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1 << 20);
        let mut pieces = Vec::new();
        for n in 0..MAX_STRIPE {
            let (stripe, index, before) = tx.next();
            tx.push(packet(n));
            let arrived = !(20..220).contains(&n);
            if arrived {
                rx.on_packet(stripe, index, before, packet(n));
            }
            let index = Some(index);
            pieces.push((Piece { stripe, index }, arrived));
        }
        for (piece, arrived) in pieces {
            tx.on_piece_settled(piece, arrived);
        }
        tx.loss = Loss::default();
        (0..Loss::PACKETS).for_each(|_| tx.loss.add(false));
        let (mut again, mut rebuilt) = (0, 0);
        while let Some(owed) = tx.next_owed(0.5) {
            match owed {
                Owed::Repair(repair) => rebuilt += rx.on_repair(repair).len(),
                Owed::Packet {
                    stripe,
                    index,
                    length_before,
                    data,
                } => {
                    again += 1;
                    rebuilt += rx.on_packet(stripe, index, length_before, data).1.len();
                }
            }
        }
        assert_eq!((again, rebuilt), (200 - MAX_REBUILT, MAX_REBUILT));
        assert_eq!(rx.report(8).complete_before, 1);
    }

    #[test]
    fn a_dependent_repair_is_not_counted() {
        let mut tx = StripeSender::new(SimdMode::Auto);
        for n in 0..3 {
            tx.push(packet(n));
        }
        tx.close();
        let Some(Owed::Repair(first)) = tx.next_owed(0.01) else {
            panic!("nothing is owed");
        };
        let mut same = first.clone();
        same.seed ^= 1;
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1 << 20);
        rx.on_repair(first.clone());
        rx.on_repair(first);
        assert_eq!(rx.report(8).held, [(0, 1)]);
        let short = StripeRepair { len: 2, ..same };
        rx.on_repair(short);
        assert_eq!(rx.report(8).held, [(0, 1)]);
    }

    #[test]
    fn a_peer_cannot_make_the_receiver_keep_any_number_of_stripes() {
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1 << 20);
        assert!(!rx.on_packet(MAX_OPEN, 0, 1, packet(1)).0);
        assert!(!rx.on_packet(u64::MAX, 0, 1, packet(1)).0);
        assert!(rx.stripes.is_empty());
    }

    #[test]
    fn a_report_of_stripes_never_sent_is_ignored() {
        let mut tx = StripeSender::new(SimdMode::Auto);
        tx.push(packet(1));
        tx.on_report(&StripeReport {
            complete_before: 9,
            held: vec![(7, 1)],
            complete: vec![8],
        });
        assert_eq!(tx.next(), (0, 1, 0));
        assert_eq!(tx.skip_for(&StripeReport::default()), None);
    }

    #[test]
    fn unfinished_packets_can_go_another_way() {
        let mut tx = StripeSender::new(SimdMode::Auto);
        tx.set_size(2);
        for n in 0..5 {
            tx.push(packet(n));
        }
        tx.on_report(&StripeReport {
            complete_before: 1,
            ..StripeReport::default()
        });
        assert_eq!(tx.take_unfinished(), [packet(2), packet(3), packet(4)]);
        assert!(tx.is_empty());
        assert_eq!(tx.next(), (3, 0, 1));
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1 << 20);
        rx.on_packet(1, 0, 2, packet(2));
        rx.skip_to(tx.skip_for(&rx.report(8)).unwrap());
        assert_eq!(
            rx.report(8),
            StripeReport {
                complete_before: 3,
                ..StripeReport::default()
            }
        );
        assert_eq!(rx.bytes, 0);
    }

    #[test]
    fn a_full_receiver_still_finishes_its_oldest_stripe() {
        let mut rx = StripeReceiver::new(SimdMode::Auto, 1);
        assert!(rx.on_packet(1, 0, 1, packet(1)).0);
        assert!(!rx.on_packet(2, 0, 1, packet(1)).0);
        assert!(rx.on_packet(0, 0, 0, packet(0)).0);
        assert_eq!(rx.report(8).complete_before, 1);
    }
}
