//! Sliding-window FEC. Every protected packet of a direction has its own sequence number `sn`,
//! counted from 0 without gaps and apart from the packet number. A repair packet is a random
//! combination over GF(2^8) of the packets `first_sn .. first_sn + len`, and says so in full:
//! the receiver never derives the head of a window from what arrived, or in which order.
//! Successive repairs overlap, so losses that one cannot cover are recovered by the next.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use bytes::Bytes;

use crate::clock::Instant;
use crate::config::SimdMode;
use crate::gf256::{MulAddFn, gf_inv, gf_mul, mul_slice_in_place, select_mul_add_fn};

/// Most packets one repair may cover.
pub const MAX_FEC_WINDOW: usize = 64;
/// A window keeps this many packets even when they are older than its time span.
const MIN_FEC_WINDOW: usize = 8;

/// Deterministic TinyMT32 PRNG per ADTP v1 §7.1.
/// Fixed parameters: `mat1 = 0x8F7011EE`, `mat2 = 0xFC78FF1F`, `tmat = 0x3793FDFF`.
#[derive(Clone, Debug)]
pub struct TinyMt32 {
    status: [u32; 4],
}

impl TinyMt32 {
    const MAT1: u32 = 0x8F70_11EE;
    const MAT2: u32 = 0xFC78_FF1F;
    const TMAT: u32 = 0x3793_FDFF;
    const MASK: u32 = 0x7FFF_FFFF;
    const SH0: u32 = 1;
    const SH1: u32 = 10;
    const SH8: u32 = 8;

    pub fn new(seed: u32) -> Self {
        let mut s = [seed, Self::MAT1, Self::MAT2, Self::TMAT];
        for i in 1u32..8 {
            let idx = (i as usize) & 3;
            let prev = ((i - 1) as usize) & 3;
            s[idx] ^= i.wrapping_add(1_812_433_253u32.wrapping_mul(s[prev] ^ (s[prev] >> 30)));
        }
        if (s[0] & Self::MASK) == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
            s = [b'T' as u32, b'I' as u32, b'N' as u32, b'Y' as u32];
        }
        let mut rng = Self { status: s };
        for _ in 0..8 {
            rng.next_state();
        }
        rng
    }

    #[inline]
    fn next_state(&mut self) {
        let mut y = self.status[3];
        let mut x = (self.status[0] & Self::MASK) ^ self.status[1] ^ self.status[2];
        x ^= x << Self::SH0;
        y ^= (y >> Self::SH0) ^ x;
        self.status[0] = self.status[1];
        self.status[1] = self.status[2];
        self.status[2] = x ^ (y << Self::SH1);
        self.status[3] = y;
        if (y & 1) != 0 {
            self.status[1] ^= Self::MAT1;
            self.status[2] ^= Self::MAT2;
        }
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.next_state();
        let mut t0 = self.status[3];
        let t1 = self.status[0].wrapping_add(self.status[2] >> Self::SH8);
        t0 ^= t1;
        if (t1 & 1) != 0 {
            t0 ^= Self::TMAT;
        }
        t0
    }

    /// Fill `out` in-place with deterministic non-zero GF(2^8) coefficients in `1..=255` (zero heap alloc).
    #[inline]
    pub fn fill_nonzero_coeffs(seed: u32, out: &mut [u8]) {
        let mut rng = Self::new(seed);
        for slot in out.iter_mut() {
            let mut b = (rng.next_u32() & 0xFF) as u8;
            if b == 0 {
                b = 1;
            }
            *slot = b;
        }
    }

    /// Generate `count` deterministic non-zero GF(2^8) coefficients in `1..=255`.
    pub fn generate_nonzero_coeffs(seed: u32, count: usize) -> Vec<u8> {
        let mut out = vec![0u8; count];
        Self::fill_nonzero_coeffs(seed, &mut out);
        out
    }
}

/// Frame a source packet payload into an existing `Vec<u8>` buffer without reallocating.
#[inline]
fn frame_source_symbol_into(plain: &[u8], out: &mut Vec<u8>) {
    assert!(
        plain.len() <= usize::from(u16::MAX),
        "FEC source symbol length exceeds u16::MAX"
    );
    out.clear();
    out.reserve(2 + plain.len());
    out.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    out.extend_from_slice(plain);
}

/// Frame a source packet payload with 2-byte big-endian `plain_len` prefix per ADTP v1 §6.2.3.
#[inline]
pub fn frame_source_symbol(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + plain.len());
    frame_source_symbol_into(plain, &mut out);
    out
}

/// Unframe a recovered FEC symbol back to its exact original plaintext length.
#[inline]
pub fn unframe_source_symbol(sym: &[u8]) -> Option<Vec<u8>> {
    if sym.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
    if 2 + len > sym.len() {
        return None;
    }
    Some(sym[2..2 + len].to_vec())
}

/// A repair packet: covers `first_sn .. first_sn + len`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecRepair {
    pub first_sn: u64,
    pub len: u8,
    pub seed: u16,
    pub payload: Bytes,
}

/// A source packet rebuilt from repairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredPacket {
    pub sn: u64,
    /// Low half of the packet number.
    pub pn: u32,
    pub plaintext: Vec<u8>,
}

impl RecoveredPacket {
    fn from_symbol(sn: u64, symbol: &[u8]) -> Option<Self> {
        let mut plaintext = unframe_source_symbol(symbol)?;
        if plaintext.len() < 4 {
            return None;
        }
        let pn = plaintext.split_off(plaintext.len() - 4);
        Some(Self { sn, pn: u32::from_be_bytes(pn.try_into().ok()?), plaintext })
    }

    /// The full packet number, given one that is less than 2^31 away.
    pub fn full_pn(&self, near: u64) -> u64 {
        let ahead = self.pn.wrapping_sub(near as u32) as i32;
        near.saturating_add_signed(i64::from(ahead))
    }
}

/// What repairs are computed over: length, packet, low half of its packet number.
fn write_symbol(pn: u64, plain: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&(plain.len() as u16 + 4).to_be_bytes());
    out.extend_from_slice(plain);
    out.extend_from_slice(&(pn as u32).to_be_bytes());
}

struct Source {
    sent: Instant,
    symbol: Vec<u8>,
}

/// Sender side: the most recent protected packets and the budget for repairs.
pub struct FecEncoder {
    mul_add: MulAddFn,
    window: VecDeque<Source>,
    pool: Vec<Vec<u8>>,
    next_sn: u64,
    next_seed: u16,
    max_window: usize,
    span: Duration,
    /// Repairs per 10000 packets.
    redundancy_bps: u16,
    /// Repairs owed, in 1/10000. The tail may borrow one ahead, so the share holds over time.
    credit: i32,
    /// Packets sent after the last repair.
    fresh: u32,
    /// Smoothed time between packets.
    gap: Duration,
}

impl FecEncoder {
    const REPAIR: i32 = 10_000;

    pub fn new(max_window: u8, redundancy_bps: u16, simd: SimdMode) -> Self {
        Self {
            mul_add: select_mul_add_fn(simd),
            window: VecDeque::with_capacity(MAX_FEC_WINDOW),
            pool: Vec::new(),
            next_sn: 0,
            next_seed: 1,
            max_window: usize::from(max_window).clamp(1, MAX_FEC_WINDOW),
            span: Duration::from_millis(60),
            redundancy_bps,
            credit: 0,
            fresh: 0,
            gap: Duration::ZERO,
        }
    }

    pub fn active(&self) -> bool {
        self.redundancy_bps != 0
    }

    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    pub fn set_redundancy(&mut self, bps: u16) {
        if bps == 0 {
            self.credit = 0;
            self.fresh = 0;
        }
        self.redundancy_bps = bps;
    }

    /// How long a packet stays covered: repairs help only while the loss is not resent yet.
    pub fn set_span(&mut self, span: Duration) {
        self.span = span;
    }

    /// Number the next protected packet will have. It is used up by `push`.
    pub fn next_sn(&self) -> u64 {
        self.next_sn
    }

    /// Record a protected packet that was sent.
    pub fn push(&mut self, pn: u64, plain: &[u8], now: Instant) {
        if let Some(last) = self.window.back() {
            let gap = now.saturating_duration_since(last.sent).min(self.span);
            self.gap = (self.gap * 3 + gap) / 4;
        }
        let mut symbol = self.pool.pop().unwrap_or_default();
        write_symbol(pn, plain, &mut symbol);
        self.window.push_back(Source { sent: now, symbol });
        self.next_sn += 1;
        self.fresh += 1;
        self.credit += i32::from(self.redundancy_bps);
        self.advance_head(now);
    }

    fn advance_head(&mut self, now: Instant) {
        while let Some(head) = self.window.front() {
            let age = now.saturating_duration_since(head.sent);
            let len = self.window.len();
            if len <= self.max_window
                && (age <= self.span || (len <= MIN_FEC_WINDOW && age <= self.span * 2))
            {
                break;
            }
            self.pool.extend(self.window.pop_front().map(|s| s.symbol));
        }
    }

    /// A repair that the packets sent so far have paid for.
    pub fn next_repair(&mut self) -> Option<FecRepair> {
        if !self.active() || self.credit < Self::REPAIR {
            return None;
        }
        self.credit -= Self::REPAIR;
        self.repair()
    }

    /// When to call `tail_repair`: once the flow has paused after its last packets.
    pub fn tail_at(&self) -> Option<Instant> {
        let last = self.window.back()?;
        let wait = (self.gap * 2).clamp(Duration::from_millis(2), Duration::from_millis(20));
        (self.active() && self.fresh > 0 && self.credit >= 0).then(|| last.sent + wait)
    }

    /// A repair for the last packets of a flow that paused.
    pub fn tail_repair(&mut self, now: Instant) -> Option<FecRepair> {
        if self.tail_at()? > now {
            return None;
        }
        self.advance_head(now);
        self.credit -= Self::REPAIR;
        self.repair()
    }

    /// A repair over the current window, whatever the budget.
    pub fn repair(&mut self) -> Option<FecRepair> {
        self.fresh = 0;
        let size = self.window.iter().map(|s| s.symbol.len()).max()?;
        let seed = self.next_seed;
        self.next_seed = seed.wrapping_add(1).max(1);
        let len = self.window.len();
        let mut coeffs = [0u8; MAX_FEC_WINDOW];
        TinyMt32::fill_nonzero_coeffs(u32::from(seed), &mut coeffs[..len]);
        let mut payload = vec![0u8; size];
        for (source, &coeff) in self.window.iter().zip(&coeffs) {
            (self.mul_add)(&mut payload[..source.symbol.len()], &source.symbol, coeff);
        }
        Some(FecRepair {
            first_sn: self.next_sn - len as u64,
            len: len as u8,
            seed,
            payload: Bytes::from(payload),
        })
    }
}

const KNOWN_RING_LEN: usize = 256;
/// Received packets kept to work out repairs.
const HISTORY: u64 = KNOWN_RING_LEN as u64 - 1;

#[derive(Clone, Debug, Default)]
struct KnownSlot {
    sn: Option<u64>,
    framed: Vec<u8>,
}

/// Linear equation row: `sum(coeff * S_sn) = rhs` over the packets still missing.
#[derive(Clone, Debug)]
struct Equation {
    coeffs: BTreeMap<u64, u8>,
    rhs: Vec<u8>,
}

/// Receiver side: solves for missing packets as sources and repairs arrive, in any order.
pub struct FecDecoder {
    mul_add: MulAddFn,
    known_ring: Vec<KnownSlot>,
    /// Active rows keyed by their smallest missing `sn`.
    pivots: BTreeMap<u64, Equation>,
    /// Reusable iterative cascade-substitution worklist.
    worklist: VecDeque<u64>,
    highest_sn: u64,
    pub recovered_count: u64,
    pub unrecoverable_count: u64,
}

impl FecDecoder {
    pub fn new(simd: SimdMode) -> Self {
        Self {
            mul_add: select_mul_add_fn(simd),
            known_ring: vec![KnownSlot::default(); KNOWN_RING_LEN],
            pivots: BTreeMap::new(),
            worklist: VecDeque::new(),
            highest_sn: 0,
            recovered_count: 0,
            unrecoverable_count: 0,
        }
    }

    #[inline]
    fn cutoff_sn(&self) -> u64 {
        self.highest_sn.saturating_sub(HISTORY)
    }

    #[inline]
    fn get_known(&self, sn: u64) -> Option<&[u8]> {
        let slot = &self.known_ring[(sn as usize) & (KNOWN_RING_LEN - 1)];
        (sn >= self.cutoff_sn() && slot.sn == Some(sn)).then_some(slot.framed.as_slice())
    }

    #[inline]
    fn has_known(&self, sn: u64) -> bool {
        self.get_known(sn).is_some()
    }

    /// The slot for a packet that is recent and not known yet.
    fn free_slot(&mut self, sn: u64) -> Option<&mut Vec<u8>> {
        let cutoff = self.cutoff_sn();
        let slot = &mut self.known_ring[(sn as usize) & (KNOWN_RING_LEN - 1)];
        if sn < cutoff || slot.sn.is_some_and(|old| old >= sn) {
            return None;
        }
        slot.sn = Some(sn);
        Some(&mut slot.framed)
    }

    fn store_known_framed(&mut self, sn: u64, framed: &[u8]) {
        if let Some(slot) = self.free_slot(sn) {
            slot.clear();
            slot.extend_from_slice(framed);
        }
    }

    /// A protected packet arrived. Returns the packets this makes solvable.
    pub fn on_source(&mut self, sn: u64, pn: u64, plain: &[u8]) -> Vec<RecoveredPacket> {
        let mut recovered = Vec::new();
        let Some(slot) = self.free_slot(sn) else {
            return recovered;
        };
        write_symbol(pn, plain, slot);
        if !self.pivots.is_empty() {
            self.worklist.push_back(sn);
            self.drain_worklist(&mut recovered);
        }
        self.advance(sn);
        recovered
    }

    /// A repair arrived. Returns the packets this makes solvable.
    pub fn on_repair(&mut self, repair: &FecRepair) -> Vec<RecoveredPacket> {
        let len = usize::from(repair.len);
        let newest = self.highest_sn.saturating_add(KNOWN_RING_LEN as u64);
        let last_sn = match repair.first_sn.checked_add(len.saturating_sub(1) as u64) {
            Some(last) if last <= newest => last,
            _ => return Vec::new(),
        };
        if len == 0
            || len > MAX_FEC_WINDOW
            || repair.payload.is_empty()
            || repair.first_sn < last_sn.max(self.highest_sn).saturating_sub(HISTORY)
        {
            return Vec::new();
        }
        let mut coeffs = [0u8; MAX_FEC_WINDOW];
        TinyMt32::fill_nonzero_coeffs(u32::from(repair.seed), &mut coeffs[..len]);
        let mut eq = Equation {
            coeffs: BTreeMap::new(),
            rhs: repair.payload.to_vec(),
        };
        for (sn, &coeff) in (repair.first_sn..=last_sn).zip(&coeffs) {
            if let Some(sym) = self.get_known(sn) {
                if eq.rhs.len() < sym.len() {
                    eq.rhs.resize(sym.len(), 0);
                }
                (self.mul_add)(&mut eq.rhs[..sym.len()], sym, coeff);
            } else {
                eq.coeffs.insert(sn, coeff);
            }
        }
        let mut recovered = Vec::new();
        self.advance(last_sn);
        self.reduce_and_insert_pivot(eq);
        self.drain_worklist(&mut recovered);
        recovered
    }

    fn reduce_and_insert_pivot(&mut self, mut eq: Equation) {
        let mul_add = self.mul_add;
        loop {
            let Some((&lead_sn, &lead_coeff)) = eq.coeffs.iter().next() else {
                return;
            };

            if let Some(pivot) = self.pivots.get(&lead_sn) {
                let factor = lead_coeff;
                if eq.rhs.len() < pivot.rhs.len() {
                    eq.rhs.resize(pivot.rhs.len(), 0);
                }
                (mul_add)(&mut eq.rhs[..pivot.rhs.len()], &pivot.rhs, factor);

                for (&col, &p_coeff) in &pivot.coeffs {
                    let prod = gf_mul(p_coeff, factor);
                    let entry = eq.coeffs.entry(col).or_insert(0);
                    *entry ^= prod;
                    if *entry == 0 {
                        eq.coeffs.remove(&col);
                    }
                }
            } else {
                if lead_coeff != 1 {
                    let inv = gf_inv(lead_coeff);
                    mul_slice_in_place(&mut eq.rhs, inv);
                    for c in eq.coeffs.values_mut() {
                        *c = gf_mul(*c, inv);
                    }
                }

                // Back-substitute into existing pivots; only pivots with `pk < lead_sn` can
                // contain `lead_sn` because `pk` is the minimum unknown in each pivot row.
                for (_, p) in self.pivots.range_mut(..lead_sn) {
                    let Some(&factor) = p.coeffs.get(&lead_sn) else {
                        continue;
                    };
                    if factor != 0 {
                        if p.rhs.len() < eq.rhs.len() {
                            p.rhs.resize(eq.rhs.len(), 0);
                        }
                        (mul_add)(&mut p.rhs[..eq.rhs.len()], &eq.rhs, factor);
                        for (&col, &e_coeff) in &eq.coeffs {
                            let prod = gf_mul(e_coeff, factor);
                            let entry = p.coeffs.entry(col).or_insert(0);
                            *entry ^= prod;
                            if *entry == 0 {
                                p.coeffs.remove(&col);
                            }
                        }
                    }
                }

                self.pivots.insert(lead_sn, eq);
                break;
            }
        }
    }

    fn substitute_one_known(&mut self, known_sn: u64, to_reinsert: &mut Vec<Equation>) {
        if self.pivots.is_empty() || known_sn < self.cutoff_sn() {
            return;
        }
        let slot = &self.known_ring[(known_sn as usize) & (KNOWN_RING_LEN - 1)];
        if slot.sn != Some(known_sn) {
            return;
        }
        let sym = slot.framed.as_slice();
        let mul_add = self.mul_add;

        if let Some(mut eq) = self.pivots.remove(&known_sn) {
            if let Some(coeff) = eq.coeffs.remove(&known_sn) {
                if eq.rhs.len() < sym.len() {
                    eq.rhs.resize(sym.len(), 0);
                }
                (mul_add)(&mut eq.rhs[..sym.len()], sym, coeff);
            }
            if !eq.coeffs.is_empty() {
                to_reinsert.push(eq);
            }
        }

        for (_, p) in self.pivots.range_mut(..known_sn) {
            if let Some(coeff) = p.coeffs.remove(&known_sn) {
                if p.rhs.len() < sym.len() {
                    p.rhs.resize(sym.len(), 0);
                }
                (mul_add)(&mut p.rhs[..sym.len()], sym, coeff);
            }
        }
    }

    fn drain_worklist(&mut self, recovered: &mut Vec<RecoveredPacket>) {
        let mut to_reinsert = Vec::new();
        loop {
            while let Some(known_sn) = self.worklist.pop_front() {
                self.substitute_one_known(known_sn, &mut to_reinsert);
                while let Some(eq) = to_reinsert.pop() {
                    self.reduce_and_insert_pivot(eq);
                }
            }

            let solved_sn = self
                .pivots
                .iter()
                .find(|(_, eq)| eq.coeffs.len() == 1)
                .map(|(&pk, _)| pk);
            let Some(pk) = solved_sn else {
                break;
            };
            let eq = self.pivots.remove(&pk).unwrap();
            let (&var_sn, &coeff) = eq.coeffs.iter().next().unwrap();
            let mut framed = eq.rhs;
            if coeff != 1 {
                mul_slice_in_place(&mut framed, gf_inv(coeff));
            }
            if !self.has_known(var_sn) {
                if let Some(packet) = RecoveredPacket::from_symbol(var_sn, &framed) {
                    self.recovered_count += 1;
                    recovered.push(packet);
                }
                self.store_known_framed(var_sn, &framed);
                if !self.pivots.is_empty() {
                    self.worklist.push_back(var_sn);
                }
            }
        }
    }

    /// Forget what is too old to be covered by a repair still on its way.
    fn advance(&mut self, latest_sn: u64) {
        self.highest_sn = self.highest_sn.max(latest_sn);
        let cutoff = self.cutoff_sn();
        while let Some(row) = self.pivots.first_entry()
            && *row.key() < cutoff
        {
            row.remove();
            self.unrecoverable_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(sn: u64) -> Vec<u8> {
        (0..20 + sn * 7 % 90).map(|i| (i * 31 + sn * 17) as u8).collect()
    }

    /// Packet numbers have gaps where repairs and other packets went out.
    fn pn(sn: u64) -> u64 {
        1_000 + sn + sn / 3
    }

    /// Sends `count` packets, 5 ms apart, and returns the repairs with the `sn` they follow.
    fn send(enc: &mut FecEncoder, count: u64, start: Instant) -> Vec<(u64, FecRepair)> {
        let mut repairs = Vec::new();
        for i in 0..count {
            let sn = enc.next_sn();
            enc.push(pn(sn), &packet(sn), start + Duration::from_millis(5 * i));
            while let Some(r) = enc.next_repair() {
                repairs.push((sn, r));
            }
        }
        repairs
    }

    fn check(recovered: &[RecoveredPacket]) -> Vec<u64> {
        for r in recovered {
            assert_eq!(r.plaintext, packet(r.sn));
            assert_eq!(r.full_pn(pn(r.sn) + 40), pn(r.sn));
        }
        recovered.iter().map(|r| r.sn).collect()
    }

    #[test]
    fn repairs_name_their_window_and_do_not_reset_it() {
        let mut enc = FecEncoder::new(64, 2_000, SimdMode::Auto);
        let repairs = send(&mut enc, 100, Instant::now());
        assert_eq!(repairs.len(), 20);
        for (sn, r) in &repairs {
            assert_eq!(r.first_sn + u64::from(r.len) - 1, *sn);
        }
        // 60 ms at 5 ms a packet, both ends included.
        assert!(repairs[5..].iter().all(|(_, r)| r.len == 13), "{:?}", repairs[9].1.len);

        // A slow flow keeps eight packets while they are younger than two spans, a fast one 64.
        let mut slow = FecEncoder::new(64, 10_000, SimdMode::Auto);
        let start = Instant::now();
        for i in 0..20u64 {
            slow.push(pn(i), &packet(i), start + Duration::from_millis(15 * i));
        }
        assert_eq!(slow.window_len(), 8);
        for i in 0..100 {
            slow.push(pn(i), &packet(i), start + Duration::from_millis(300));
        }
        assert_eq!(slow.window_len(), 64);
    }

    #[test]
    fn head_is_right_under_loss_reordering_and_duplicates() {
        let mut enc = FecEncoder::new(32, 3_400, SimdMode::Auto);
        let repairs = send(&mut enc, 60, Instant::now());
        let lost = [4, 5, 17, 30, 31, 44];
        let mut dec = FecDecoder::new(SimdMode::Auto);
        let mut found = Vec::new();
        // All repairs first and in reverse, then the packets in reverse, each twice.
        for (_, r) in repairs.iter().rev().filter(|(sn, _)| sn % 5 != 0) {
            found.extend(dec.on_repair(r));
            found.extend(dec.on_repair(r));
        }
        for sn in (0..60).rev().filter(|sn| !lost.contains(sn)) {
            for _ in 0..2 {
                found.extend(dec.on_source(sn, pn(sn), &packet(sn)));
            }
        }
        let mut found = check(&found);
        found.sort_unstable();
        found.retain(|sn| lost.contains(sn));
        assert_eq!(found, lost);
        assert!(dec.pivots.is_empty());
    }

    #[test]
    fn overlapping_repairs_recover_two_losses_together() {
        let mut enc = FecEncoder::new(32, 2_000, SimdMode::Auto);
        let repairs = send(&mut enc, 10, Instant::now());
        let [(_, a), (_, b)] = &repairs[..] else { panic!("{}", repairs.len()) };
        let mut dec = FecDecoder::new(SimdMode::Auto);
        for sn in [0, 1, 4] {
            assert!(dec.on_source(sn, pn(sn), &packet(sn)).is_empty());
        }
        assert!(dec.on_repair(a).is_empty());
        for sn in 5..10 {
            assert!(dec.on_source(sn, pn(sn), &packet(sn)).is_empty());
        }
        let mut both = check(&dec.on_repair(b));
        both.sort_unstable();
        assert_eq!(both, [2, 3]);
    }

    #[test]
    fn paused_flow_gets_its_tail_repaired_within_the_budget() {
        let start = Instant::now();
        let mut enc = FecEncoder::new(32, 2_500, SimdMode::Auto);
        let mut repairs = 0;
        // One packet every 100 ms: each is a tail, but only one in four may be repaired.
        for i in 0..40u64 {
            let now = start + Duration::from_millis(100 * i);
            enc.push(pn(i), &packet(i), now);
            assert!(enc.tail_repair(now).is_none());
            if let Some(at) = enc.tail_at() {
                let r = enc.tail_repair(at).unwrap();
                assert_eq!(r.first_sn + u64::from(r.len) - 1, i);
                assert!(enc.tail_at().is_none());
                repairs += 1;
            }
            assert!(enc.next_repair().is_none());
        }
        assert!((10..=11).contains(&repairs), "{repairs}");
    }

    #[test]
    fn malformed_ranges_are_ignored() {
        let mut dec = FecDecoder::new(SimdMode::Auto);
        for sn in 1_000..1_010 {
            dec.on_source(sn, pn(sn), &packet(sn));
        }
        let repair = |first_sn, len| FecRepair {
            first_sn,
            len,
            seed: 7,
            payload: Bytes::from_static(&[1; 40]),
        };
        for r in [
            repair(1_000, 0),
            repair(1_000, 65),
            repair(u64::MAX, 2),
            repair(u64::MAX - 1, 2),
            repair(5_000, 4),
            repair(10, 4),
            FecRepair { payload: Bytes::new(), ..repair(1_010, 2) },
        ] {
            assert!(dec.on_repair(&r).is_empty());
            assert!(dec.pivots.is_empty());
            assert_eq!(dec.highest_sn, 1_009);
        }
        dec.on_repair(&repair(1_010, 2));
        assert_eq!(dec.pivots.len(), 1);
    }
}
