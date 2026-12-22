//! ADTP v1 FEC subsystem:
//! - `XorTail`: low-overhead XOR tail protection
//! - `RlcGf256`: Tetrys elastic sliding window + TinyMT32 deterministic coefficients +
//!   on-the-fly GF(2^8) Gaussian elimination recovery
//! - `RsBlock`: systematic Cauchy Reed-Solomon block code (K + M <= 64)
//! - Three-state Gilbert-Elliott hysteresis adaptive controller (`Idle` -> `Reactive` -> `BurstGuard`)
//! - Dual-epoch (`[E, E+1]`) smooth switching decoder manager

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use crate::config::{FecCodec, FecPolicy, SimdMode};
use crate::gf256::{MulAddFn, gf_div, gf_inv, gf_mul, mul_slice_in_place, select_mul_add_fn};

/// Maximum FEC window size permitted by ADTP v1.
pub const MAX_FEC_WINDOW: usize = 64;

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

/// Generated repair symbol ready to emit as a `Frame::FecRepair`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecRepairOutput {
    pub fec_epoch: u16,
    pub codec: FecCodec,
    pub base_pn: u64,
    pub window_len: u8,
    pub repair_meta: u32,
    pub repair_payload: Bytes,
}

/// Recovered source packet produced by an FEC decoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredPacket {
    pub pn: u64,
    pub plaintext: Vec<u8>,
}

/// Cauchy matrix coefficient `1 / (x_i ^ y_j)` for systematic RS(K, M), `K + M <= 64`.
#[inline]
fn cauchy_coeff(parity_idx: usize, data_idx: usize) -> u8 {
    // Disjoint domain sets in GF(2^8): x_i = parity_idx, y_j = 128 + data_idx.
    let x = parity_idx as u8;
    let y = 128u8.wrapping_add(data_idx as u8);
    gf_inv(x ^ y)
}

/// Unified FEC encoder supporting `None`, `XorTail`, `RlcGf256`, and `RsBlock`.
pub struct FecEncoder {
    epoch: u16,
    codec: FecCodec,
    max_window: usize,
    redundancy_bps: u16,
    rs_k: usize,
    rs_m: usize,
    mul_add: MulAddFn,
    /// Sliding window of recent framed source symbols `(pn, framed_bytes)`.
    window: VecDeque<(u64, Vec<u8>)>,
    /// Snapshot of the most recently flushed window for HARQ incremental repair.
    last_block_window: Vec<(u64, Vec<u8>)>,
    /// Optional dynamic target block length override (e.g. widening K: 16 -> 32 on severe bursts).
    block_k_override: Option<usize>,
    /// Next TinyMT32 seed for `RlcGf256`.
    next_seed: u32,
    /// Credit accumulator (in basis points) for proportional redundancy pacing.
    repair_credit_bps: u32,
    /// Counter of source packets added in current RS block.
    rs_block_buf: Vec<(u64, Vec<u8>)>,
    /// Pool of recycled framed symbol buffers avoiding per-packet heap allocations.
    buf_pool: Vec<Vec<u8>>,
}

impl FecEncoder {
    pub fn new(
        epoch: u16,
        codec: FecCodec,
        max_window: u8,
        redundancy_bps: u16,
        simd: SimdMode,
    ) -> Self {
        let max_w = usize::from(max_window).clamp(1, MAX_FEC_WINDOW);
        let rs_k = max_w.clamp(2, 16);
        let rs_m = (((rs_k as u32) * u32::from(redundancy_bps)).div_ceil(10_000) as usize)
            .clamp(1, MAX_FEC_WINDOW - rs_k);
        Self {
            epoch,
            codec,
            max_window: max_w,
            redundancy_bps,
            rs_k,
            rs_m,
            mul_add: select_mul_add_fn(simd),
            window: VecDeque::with_capacity(max_w + 1),
            last_block_window: Vec::with_capacity(max_w),
            block_k_override: None,
            next_seed: 0x1337,
            repair_credit_bps: 0,
            rs_block_buf: Vec::with_capacity(rs_k),
            buf_pool: Vec::with_capacity(max_w * 2 + 4),
        }
    }

    #[inline]
    fn alloc_framed(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut buf = self
            .buf_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(2 + plain.len()));
        frame_source_symbol_into(plain, &mut buf);
        buf
    }

    #[inline]
    fn recycle_buf(&mut self, mut buf: Vec<u8>) {
        if self.buf_pool.len() < 128 && buf.capacity() <= 65_536 {
            buf.clear();
            self.buf_pool.push(buf);
        }
    }

    #[inline]
    fn clear_window_to_pool(&mut self) {
        while let Some((_, buf)) = self.window.pop_front() {
            self.recycle_buf(buf);
        }
    }

    #[inline]
    fn clear_last_block_to_pool(&mut self) {
        while let Some((_, buf)) = self.last_block_window.pop() {
            self.recycle_buf(buf);
        }
    }

    #[inline]
    fn clear_rs_block_to_pool(&mut self) {
        while let Some((_, buf)) = self.rs_block_buf.pop() {
            self.recycle_buf(buf);
        }
    }

    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    pub fn codec(&self) -> FecCodec {
        self.codec
    }

    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    /// Hot-switch encoder parameters. Preserves in-progress window & accumulated credit when
    /// only `redundancy_bps` (> 0) changes on the same `(epoch, codec, max_window)` so low-rate
    /// FEC (e.g. ~3% at `dial = 50`) is never starved by dynamic fine-tuning.
    pub fn reconfigure(&mut self, epoch: u16, codec: FecCodec, max_window: u8, redundancy_bps: u16) {
        let old_bps = self.redundancy_bps;
        let new_max_w = usize::from(max_window).clamp(1, MAX_FEC_WINDOW);
        let new_bps = redundancy_bps.min(10_000);
        let structural_change =
            self.epoch != epoch || self.codec != codec || self.max_window != new_max_w;
        self.epoch = epoch;
        self.codec = codec;
        self.max_window = new_max_w;
        self.redundancy_bps = new_bps;
        self.rs_k = self.max_window.clamp(2, 16);
        self.rs_m = if new_bps == 0 {
            0
        } else {
            (((self.rs_k as u32) * u32::from(self.redundancy_bps)).div_ceil(10_000) as usize)
                .clamp(1, (MAX_FEC_WINDOW - self.rs_k).max(1))
        };
        if structural_change || new_bps == 0 {
            self.clear_window_to_pool();
            self.clear_last_block_to_pool();
            self.clear_rs_block_to_pool();
            self.repair_credit_bps = 0;
        } else if new_bps < old_bps && old_bps > 0 {
            // Scale down accumulated credit proportionally when redundancy drops so high-rate
            // credit (e.g. 4000 -> 300 bps) cannot fire an immediate stale repair burst, while
            // preserving fractional credit continuity across fine dynamic tuning (e.g. 315 -> 305 bps).
            self.repair_credit_bps = ((u64::from(self.repair_credit_bps) * u64::from(new_bps))
                / u64::from(old_bps)) as u32;
        }
    }

    /// Dynamically adjust the RLC target block length `K` (e.g. `16 -> 32` under heavy GE burst loss)
    /// without discarding in-progress source symbols.
    pub fn set_target_block_k(&mut self, k: usize) {
        let clamped = k.clamp(2, self.max_window.clamp(8, 32));
        self.block_k_override = Some(clamped);
    }

    /// Configure explicit `(K, M)` for `RsBlock`.
    pub fn set_rs_params(&mut self, k: u8, m: u8) {
        let k = usize::from(k).clamp(1, MAX_FEC_WINDOW - 1);
        let m = usize::from(m).clamp(1, MAX_FEC_WINDOW - k);
        self.rs_k = k;
        self.rs_m = m;
    }

    /// Slide the left edge of the Tetrys window past `decoded_upto_pn`.
    pub fn ack_decoded_upto(&mut self, decoded_upto_pn: u64) {
        while let Some((pn, _)) = self.window.front() {
            if *pn <= decoded_upto_pn {
                if let Some((_, buf)) = self.window.pop_front() {
                    self.recycle_buf(buf);
                }
            } else {
                break;
            }
        }
    }

    /// Target contiguous block length before flushing a batch of window repairs.
    /// Batching repairs at block boundaries keeps source PNs contiguous (avoiding
    /// self-inflicted window clears from repair PNs) so RLC-GF256 can recover multi-packet bursts.
    #[inline]
    fn target_block_len(&self) -> usize {
        match self.codec {
            FecCodec::XorTail => self.max_window.clamp(4, 8),
            FecCodec::RlcGf256 => {
                let target = self.block_k_override.unwrap_or(16);
                target.clamp(2, self.max_window.clamp(8, 32))
            }
            FecCodec::RsBlock => self.rs_k,
            FecCodec::None => 0,
        }
    }

    pub(crate) fn active(&self) -> bool {
        self.codec != FecCodec::None && self.redundancy_bps != 0
    }

    /// Record a transmitted source packet and emit any scheduled repair packets.
    pub fn on_source_packet(&mut self, pn: u64, plain: &[u8]) -> Vec<FecRepairOutput> {
        if self.codec == FecCodec::None || self.redundancy_bps == 0 {
            return Vec::new();
        }

        match self.codec {
            FecCodec::None => Vec::new(),
            FecCodec::XorTail | FecCodec::RlcGf256 => {
                // Keep window contiguous; if PN jumped (e.g. after a previous repair batch),
                // start a fresh contiguous window so `base_pn + i` stays exact.
                if let Some((last_pn, _)) = self.window.back()
                    && pn != *last_pn + 1
                {
                    self.clear_window_to_pool();
                    self.repair_credit_bps = self.repair_credit_bps.min(10_000);
                }
                let framed = self.alloc_framed(plain);
                self.window.push_back((pn, framed));
                while self.window.len() > self.max_window {
                    if let Some((_, old)) = self.window.pop_front() {
                        self.recycle_buf(old);
                    }
                }

                self.repair_credit_bps = self
                    .repair_credit_bps
                    .saturating_add(u32::from(self.redundancy_bps));

                let block_k = self.target_block_len();
                if self.window.len() < block_k || self.repair_credit_bps < 10_000 {
                    return Vec::new();
                }

                let mut out = Vec::new();
                while self.repair_credit_bps >= 10_000 {
                    self.repair_credit_bps -= 10_000;
                    if let Some(rep) = self.emit_window_repair() {
                        out.push(rep);
                    }
                }
                // Save snapshot for HARQ incremental repair, recycling old snapshot buffers first.
                if !out.is_empty() {
                    self.clear_last_block_to_pool();
                    self.last_block_window.extend(self.window.drain(..));
                }
                out
            }
            FecCodec::RsBlock => {
                if let Some((last_pn, _)) = self.rs_block_buf.last()
                    && pn != *last_pn + 1
                {
                    self.clear_rs_block_to_pool();
                }
                let framed = self.alloc_framed(plain);
                self.rs_block_buf.push((pn, framed));
                if self.rs_block_buf.len() >= self.rs_k {
                    let repairs = self.emit_rs_block_repairs();
                    self.clear_rs_block_to_pool();
                    repairs
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// Flush pending repair packets for a partial tail block when the TX burst drains.
    pub fn flush_tail_repairs(&mut self) -> Vec<FecRepairOutput> {
        if self.codec == FecCodec::None || self.redundancy_bps == 0 {
            return Vec::new();
        }
        match self.codec {
            FecCodec::XorTail | FecCodec::RlcGf256 => {
                if self.window.is_empty() || self.repair_credit_bps < 10_000 {
                    return Vec::new();
                }
                let mut out = Vec::new();
                while self.repair_credit_bps >= 10_000 {
                    self.repair_credit_bps -= 10_000;
                    if let Some(rep) = self.emit_window_repair() {
                        out.push(rep);
                    }
                }
                if !out.is_empty() {
                    self.clear_window_to_pool();
                }
                out
            }
            _ => Vec::new(),
        }
    }

    /// Emit a single-packet (`window_len = 1`) selective repair without mutating the active
    /// coding window or repair credit accumulator. Used to protect short/interactive packets
    /// while bulk traffic on the same connection runs ARQ-only.
    pub fn emit_single_packet_repair(&mut self, pn: u64, plain: &[u8]) -> Option<FecRepairOutput> {
        if !matches!(self.codec, FecCodec::XorTail | FecCodec::RlcGf256) || plain.is_empty() {
            return None;
        }
        let framed = frame_source_symbol(plain);
        self.next_seed = self.next_seed.wrapping_add(1).max(1);
        let (repair_meta, repair_payload) = match self.codec {
            FecCodec::XorTail => (0u32, framed),
            FecCodec::RlcGf256 => {
                let seed = self.next_seed;
                let mut coeff = [0u8; 1];
                TinyMt32::fill_nonzero_coeffs(seed, &mut coeff);
                let mut repair = vec![0u8; framed.len()];
                (self.mul_add)(&mut repair, &framed, coeff[0]);
                (seed, repair)
            }
            _ => unreachable!(),
        };
        Some(FecRepairOutput {
            fec_epoch: self.epoch,
            codec: self.codec,
            base_pn: pn,
            window_len: 1,
            repair_meta,
            repair_payload: Bytes::from(repair_payload),
        })
    }

    /// Emit an immediate incremental repair packet for the current sliding window
    /// (or the most recently flushed block if the current window is empty — HARQ Type-II).
    pub fn emit_incremental_repair(&mut self) -> Option<FecRepairOutput> {
        if self.codec == FecCodec::None {
            return None;
        }
        match self.codec {
            FecCodec::XorTail | FecCodec::RlcGf256 => {
                if !self.window.is_empty() {
                    self.emit_window_repair()
                } else {
                    self.emit_last_block_repair()
                }
            }
            FecCodec::RsBlock => {
                if self.rs_block_buf.is_empty() {
                    return None;
                }
                let repairs = self.emit_rs_block_repairs();
                repairs.into_iter().next()
            }
            FecCodec::None => None,
        }
    }

    fn emit_last_block_repair(&mut self) -> Option<FecRepairOutput> {
        let syms = &self.last_block_window;
        if syms.is_empty() {
            return None;
        }
        let base_pn = syms.first()?.0;
        let win_len = syms.len();
        let max_len = syms.iter().map(|(_, b)| b.len()).max().unwrap_or(0);
        if max_len == 0 {
            return None;
        }
        let mul_add = self.mul_add;
        let mut repair = vec![0u8; max_len];
        match self.codec {
            FecCodec::XorTail => {
                for (_, sym) in syms {
                    (mul_add)(&mut repair[..sym.len()], sym, 1);
                }
                Some(FecRepairOutput {
                    fec_epoch: self.epoch,
                    codec: FecCodec::XorTail,
                    base_pn,
                    window_len: win_len as u8,
                    repair_meta: 0,
                    repair_payload: Bytes::from(repair),
                })
            }
            FecCodec::RlcGf256 => {
                let seed = self.next_seed & 0xFFFF;
                self.next_seed = (self.next_seed.wrapping_add(1) & 0xFFFF).max(1);
                let mut coeffs = [0u8; MAX_FEC_WINDOW];
                TinyMt32::fill_nonzero_coeffs(seed, &mut coeffs[..win_len]);
                for ((_, sym), &coeff) in syms.iter().zip(&coeffs[..win_len]) {
                    (mul_add)(&mut repair[..sym.len()], sym, coeff);
                }
                Some(FecRepairOutput {
                    fec_epoch: self.epoch,
                    codec: FecCodec::RlcGf256,
                    base_pn,
                    window_len: win_len as u8,
                    repair_meta: seed,
                    repair_payload: Bytes::from(repair),
                })
            }
            _ => None,
        }
    }

    fn emit_window_repair(&mut self) -> Option<FecRepairOutput> {
        if self.window.is_empty() {
            return None;
        }
        let base_pn = self.window.front()?.0;
        let win_len = self.window.len();
        let max_len = self.window.iter().map(|(_, b)| b.len()).max().unwrap_or(0);
        if max_len == 0 {
            return None;
        }

        let mul_add = self.mul_add;
        let mut repair = vec![0u8; max_len];
        match self.codec {
            FecCodec::XorTail => {
                for (_, sym) in &self.window {
                    (mul_add)(&mut repair[..sym.len()], sym, 1);
                }
                Some(FecRepairOutput {
                    fec_epoch: self.epoch,
                    codec: FecCodec::XorTail,
                    base_pn,
                    window_len: win_len as u8,
                    repair_meta: 0,
                    repair_payload: Bytes::from(repair),
                })
            }
            FecCodec::RlcGf256 => {
                let seed = self.next_seed & 0xFFFF;
                self.next_seed = (self.next_seed.wrapping_add(1) & 0xFFFF).max(1);
                let mut coeffs = [0u8; MAX_FEC_WINDOW];
                TinyMt32::fill_nonzero_coeffs(seed, &mut coeffs[..win_len]);
                for ((_, sym), &coeff) in self.window.iter().zip(&coeffs[..win_len]) {
                    (mul_add)(&mut repair[..sym.len()], sym, coeff);
                }
                Some(FecRepairOutput {
                    fec_epoch: self.epoch,
                    codec: FecCodec::RlcGf256,
                    base_pn,
                    window_len: win_len as u8,
                    repair_meta: seed,
                    repair_payload: Bytes::from(repair),
                })
            }
            _ => None,
        }
    }

    fn emit_rs_block_repairs(&self) -> Vec<FecRepairOutput> {
        if self.rs_block_buf.is_empty() {
            return Vec::new();
        }
        let base_pn = self.rs_block_buf[0].0;
        let k = self.rs_block_buf.len();
        let max_len = self
            .rs_block_buf
            .iter()
            .map(|(_, b)| b.len())
            .max()
            .unwrap_or(0);
        if max_len == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.rs_m);
        for p_idx in 0..self.rs_m {
            let mut repair = vec![0u8; max_len];
            for (d_idx, (_, sym)) in self.rs_block_buf.iter().enumerate() {
                let c = cauchy_coeff(p_idx, d_idx);
                (self.mul_add)(&mut repair[..sym.len()], sym, c);
            }
            out.push(FecRepairOutput {
                fec_epoch: self.epoch,
                codec: FecCodec::RsBlock,
                base_pn,
                window_len: k as u8,
                repair_meta: p_idx as u32,
                repair_payload: Bytes::from(repair),
            });
        }
        out
    }
}

const KNOWN_RING_LEN: usize = 256;

#[derive(Clone, Debug)]
struct KnownSlot {
    pn: Option<u64>,
    framed: Vec<u8>,
}

/// Linear equation row in sparse GF(2^8) Gaussian elimination:
/// `sum_{(pn, coeff)} coeff * S_pn = rhs`.
#[derive(Clone, Debug)]
struct Equation {
    coeffs: BTreeMap<u64, u8>,
    rhs: Vec<u8>,
}

/// On-the-fly GF(2^8) FEC decoder for a single `fec_epoch`.
/// Handles `XorTail`, `RlcGf256`, and `RsBlock` uniformly via incremental Gaussian elimination,
/// backed by an `O(1)` zero-alloc 256-slot direct-mapped symbol ring buffer.
pub struct FecDecoder {
    epoch: u16,
    mul_add: MulAddFn,
    known_ring: Vec<KnownSlot>,
    /// Active pivot rows keyed by their leading (smallest) unknown `pn`.
    pivots: BTreeMap<u64, Equation>,
    /// Reusable iterative cascade-substitution worklist.
    worklist: VecDeque<u64>,
    max_history: usize,
    highest_pn: u64,
    has_any_known: bool,
    contig_frontier: u64,
    pub recovered_count: u64,
    pub unrecoverable_count: u64,
}

impl FecDecoder {
    pub fn new(epoch: u16, simd: SimdMode, max_history: usize) -> Self {
        let eff_hist = max_history.clamp(128, KNOWN_RING_LEN - 1);
        let mut known_ring = Vec::with_capacity(KNOWN_RING_LEN);
        for _ in 0..KNOWN_RING_LEN {
            known_ring.push(KnownSlot {
                pn: None,
                framed: Vec::new(),
            });
        }
        Self {
            epoch,
            mul_add: select_mul_add_fn(simd),
            known_ring,
            pivots: BTreeMap::new(),
            worklist: VecDeque::with_capacity(16),
            max_history: eff_hist,
            highest_pn: 0,
            has_any_known: false,
            contig_frontier: 0,
            recovered_count: 0,
            unrecoverable_count: 0,
        }
    }

    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    #[inline]
    fn cutoff_pn(&self) -> u64 {
        self.highest_pn.saturating_sub(self.max_history as u64)
    }

    #[inline]
    fn has_known(&self, pn: u64) -> bool {
        pn >= self.cutoff_pn()
            && self.known_ring[(pn as usize) & (KNOWN_RING_LEN - 1)].pn == Some(pn)
    }

    #[inline]
    fn get_known(&self, pn: u64) -> Option<&[u8]> {
        if pn < self.cutoff_pn() {
            return None;
        }
        let slot = &self.known_ring[(pn as usize) & (KNOWN_RING_LEN - 1)];
        if slot.pn == Some(pn) {
            Some(slot.framed.as_slice())
        } else {
            None
        }
    }

    #[inline]
    fn advance_frontier_on_insert(&mut self, pn: u64) {
        if !self.has_any_known {
            self.has_any_known = true;
            self.contig_frontier = pn;
        } else if pn < self.contig_frontier {
            self.contig_frontier = pn;
        }
        while self.contig_frontier < u64::MAX && self.has_known(self.contig_frontier + 1) {
            self.contig_frontier += 1;
        }
    }

    #[inline]
    fn store_known_plain(&mut self, pn: u64, plain: &[u8]) -> bool {
        if pn < self.cutoff_pn() {
            return false;
        }
        let idx = (pn as usize) & (KNOWN_RING_LEN - 1);
        if let Some(existing_pn) = self.known_ring[idx].pn
            && existing_pn >= pn
        {
            return false;
        }
        frame_source_symbol_into(plain, &mut self.known_ring[idx].framed);
        self.known_ring[idx].pn = Some(pn);
        self.advance_frontier_on_insert(pn);
        true
    }

    #[inline]
    fn store_known_framed(&mut self, pn: u64, framed: &[u8]) -> bool {
        if pn < self.cutoff_pn() {
            return false;
        }
        let idx = (pn as usize) & (KNOWN_RING_LEN - 1);
        if let Some(existing_pn) = self.known_ring[idx].pn
            && existing_pn >= pn
        {
            return false;
        }
        let slot = &mut self.known_ring[idx];
        slot.framed.clear();
        slot.framed.extend_from_slice(framed);
        slot.pn = Some(pn);
        self.advance_frontier_on_insert(pn);
        true
    }

    /// Highest contiguous known PN (decoded frontier).
    pub fn decoded_upto_pn(&self) -> u64 {
        if self.has_any_known {
            self.contig_frontier
        } else {
            0
        }
    }

    /// Feed a physically received source packet. May trigger cascade recovery of queued equations.
    pub fn on_source_packet(&mut self, pn: u64, plain: &[u8]) -> Vec<RecoveredPacket> {
        if !self.store_known_plain(pn, plain) {
            return Vec::new();
        }
        let mut recovered = Vec::new();
        if !self.pivots.is_empty() {
            self.worklist.push_back(pn);
            self.drain_worklist(&mut recovered);
        }
        self.prune_old(pn);
        recovered
    }

    /// Feed a received `FEC_REPAIR` frame. Returns any newly recovered source packets.
    pub fn on_repair_packet(
        &mut self,
        codec: FecCodec,
        base_pn: u64,
        window_len: u8,
        repair_meta: u32,
        repair_payload: &[u8],
    ) -> Vec<RecoveredPacket> {
        let w = usize::from(window_len);
        if w == 0 || w > MAX_FEC_WINDOW || repair_payload.is_empty() {
            return Vec::new();
        }

        let mut coeffs_buf = [0u8; MAX_FEC_WINDOW];
        match codec {
            FecCodec::None => return Vec::new(),
            FecCodec::XorTail => coeffs_buf[..w].fill(1),
            FecCodec::RlcGf256 => TinyMt32::fill_nonzero_coeffs(repair_meta, &mut coeffs_buf[..w]),
            FecCodec::RsBlock => {
                let p_idx = repair_meta as usize;
                if p_idx >= MAX_FEC_WINDOW {
                    return Vec::new();
                }
                for (d_idx, slot) in coeffs_buf[..w].iter_mut().enumerate() {
                    *slot = cauchy_coeff(p_idx, d_idx);
                }
            }
        }

        let Some(end_pn) = base_pn.checked_add(w as u64) else {
            return Vec::new();
        };

        let mut eq = Equation {
            coeffs: BTreeMap::new(),
            rhs: repair_payload.to_vec(),
        };

        for (i, &coeff) in coeffs_buf[..w].iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            let Some(pn) = base_pn.checked_add(i as u64) else {
                return Vec::new();
            };
            if let Some(sym) = self.get_known(pn) {
                if eq.rhs.len() < sym.len() {
                    eq.rhs.resize(sym.len(), 0);
                }
                (self.mul_add)(&mut eq.rhs[..sym.len()], sym, coeff);
            } else {
                eq.coeffs.insert(pn, coeff);
            }
        }

        let mut recovered = Vec::new();
        self.reduce_and_insert_pivot(eq);
        self.drain_worklist(&mut recovered);
        self.prune_old(end_pn);
        recovered
    }

    fn reduce_and_insert_pivot(&mut self, mut eq: Equation) {
        let mul_add = self.mul_add;
        loop {
            let Some((&lead_pn, &lead_coeff)) = eq.coeffs.iter().next() else {
                return;
            };

            if let Some(pivot) = self.pivots.get(&lead_pn) {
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

                // Back-substitute into existing pivots; only pivots with `pk < lead_pn` can
                // contain `lead_pn` because `pk` is the minimum unknown in each pivot row.
                for (_, p) in self.pivots.range_mut(..lead_pn) {
                    let Some(&factor) = p.coeffs.get(&lead_pn) else {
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

                self.pivots.insert(lead_pn, eq);
                break;
            }
        }
    }

    fn substitute_one_known(&mut self, known_pn: u64, to_reinsert: &mut Vec<Equation>) {
        if self.pivots.is_empty() || known_pn < self.cutoff_pn() {
            return;
        }
        let slot = &self.known_ring[(known_pn as usize) & (KNOWN_RING_LEN - 1)];
        if slot.pn != Some(known_pn) {
            return;
        }
        let sym = slot.framed.as_slice();
        let mul_add = self.mul_add;

        if let Some(mut eq) = self.pivots.remove(&known_pn) {
            if let Some(coeff) = eq.coeffs.remove(&known_pn) {
                if eq.rhs.len() < sym.len() {
                    eq.rhs.resize(sym.len(), 0);
                }
                (mul_add)(&mut eq.rhs[..sym.len()], sym, coeff);
            }
            if !eq.coeffs.is_empty() {
                to_reinsert.push(eq);
            }
        }

        for (_, p) in self.pivots.range_mut(..known_pn) {
            if let Some(coeff) = p.coeffs.remove(&known_pn) {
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
            while let Some(known_pn) = self.worklist.pop_front() {
                self.substitute_one_known(known_pn, &mut to_reinsert);
                while let Some(eq) = to_reinsert.pop() {
                    self.reduce_and_insert_pivot(eq);
                }
            }

            let solved_pn = self
                .pivots
                .iter()
                .find(|(_, eq)| eq.coeffs.len() == 1)
                .map(|(&pk, _)| pk);
            let Some(pk) = solved_pn else {
                break;
            };
            let eq = self.pivots.remove(&pk).unwrap();
            let (&var_pn, &coeff) = eq.coeffs.iter().next().unwrap();
            let mut framed = eq.rhs;
            if coeff != 1 {
                mul_slice_in_place(&mut framed, gf_div(1, coeff));
            }
            if !self.has_known(var_pn) {
                if let Some(plain) = unframe_source_symbol(&framed) {
                    self.recovered_count += 1;
                    recovered.push(RecoveredPacket {
                        pn: var_pn,
                        plaintext: plain,
                    });
                }
                self.store_known_framed(var_pn, &framed);
                if !self.pivots.is_empty() {
                    self.worklist.push_back(var_pn);
                }
            }
        }
    }

    fn prune_old(&mut self, latest_pn: u64) {
        self.highest_pn = self.highest_pn.max(latest_pn);
        let cutoff = self.cutoff_pn();
        if cutoff == 0 {
            return;
        }
        if self.has_any_known && self.contig_frontier < cutoff {
            if let Some(min_valid) = self
                .known_ring
                .iter()
                .filter_map(|s| s.pn)
                .filter(|&p| p >= cutoff)
                .min()
            {
                self.contig_frontier = min_valid;
                while self.contig_frontier < u64::MAX && self.has_known(self.contig_frontier + 1) {
                    self.contig_frontier += 1;
                }
            } else {
                self.has_any_known = false;
                self.contig_frontier = 0;
            }
        }
        while let Some(entry) = self.pivots.first_entry() {
            if *entry.key() < cutoff {
                entry.remove();
                self.unrecoverable_count += 1;
            } else {
                break;
            }
        }
    }
}

#[inline]
fn is_newer_epoch(candidate: u16, current: u16) -> bool {
    (candidate.wrapping_sub(current) as i16) > 0
}

/// Dual-epoch FEC decoder manager retaining `[E, E+1]` contexts for lossless epoch transitions.
pub struct FecDecoderManager {
    simd: SimdMode,
    max_history: usize,
    active_epoch: u16,
    decoders: BTreeMap<u16, FecDecoder>,
}

impl FecDecoderManager {
    pub fn new(initial_epoch: u16, simd: SimdMode, max_history: usize) -> Self {
        let mut decoders = BTreeMap::new();
        decoders.insert(initial_epoch, FecDecoder::new(initial_epoch, simd, max_history));
        Self {
            simd,
            max_history,
            active_epoch: initial_epoch,
            decoders,
        }
    }

    pub fn active_epoch(&self) -> u16 {
        self.active_epoch
    }

    /// Advance to a new epoch while keeping the previous epoch alive for in-flight packets.
    /// Uses RFC 1982 serial arithmetic to handle `u16` wraparound (`65535 -> 1`).
    pub fn advance_epoch(&mut self, new_epoch: u16) {
        if !is_newer_epoch(new_epoch, self.active_epoch) {
            return;
        }
        let prev_epoch = self.active_epoch;
        self.active_epoch = new_epoch;
        self.decoders
            .entry(new_epoch)
            .or_insert_with(|| FecDecoder::new(new_epoch, self.simd, self.max_history));
        // Keep only [prev_epoch, new_epoch]
        self.decoders.retain(|&e, _| e == prev_epoch || e == new_epoch);
    }

    /// Feed a source packet to all retained epoch decoders (up to 2), deduplicating any
    /// source packet recovered simultaneously by both retained epochs.
    pub fn on_source_packet(&mut self, pn: u64, plain: &[u8]) -> Vec<RecoveredPacket> {
        let mut recovered = Vec::new();
        for dec in self.decoders.values_mut() {
            for pkt in dec.on_source_packet(pn, plain) {
                if !recovered.iter().any(|r: &RecoveredPacket| r.pn == pkt.pn) {
                    recovered.push(pkt);
                }
            }
        }
        recovered
    }

    /// Feed a repair packet to its matching `fec_epoch` decoder.
    pub fn on_repair_packet(
        &mut self,
        fec_epoch: u16,
        codec: FecCodec,
        base_pn: u64,
        window_len: u8,
        repair_meta: u32,
        repair_payload: &[u8],
    ) -> Vec<RecoveredPacket> {
        if is_newer_epoch(fec_epoch, self.active_epoch) {
            self.advance_epoch(fec_epoch);
        }
        if let Some(dec) = self.decoders.get_mut(&fec_epoch) {
            dec.on_repair_packet(codec, base_pn, window_len, repair_meta, repair_payload)
        } else {
            Vec::new()
        }
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        if let Some(dec) = self.decoders.get(&self.active_epoch) {
            (
                dec.decoded_upto_pn(),
                dec.recovered_count,
                dec.unrecoverable_count,
            )
        } else {
            (0, 0, 0)
        }
    }
}

/// Three-state Gilbert-Elliott hysteresis adaptive FEC controller (ADTP v1 §7.2).
/// `Idle` (S0: CLEAN) <-> `Reactive` (S1: LIGHT) <-> `BurstGuard` (S2: BURST).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FecState {
    Idle,
    Reactive,
    BurstGuard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecDecision {
    pub state: FecState,
    pub codec: FecCodec,
    pub window: u8,
    pub redundancy_bps: u16,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct AdaptiveFecController {
    state: FecState,
    max_window: u8,
    policy: FecPolicy,
    fixed_codec: FecCodec,
    fixed_redundancy_bps: u16,
    upgrade_streak: u8,
    downgrade_streak: u8,
    last_codec: FecCodec,
    last_window: u8,
    last_redundancy_bps: u16,
}

impl AdaptiveFecController {
    pub fn new(policy: FecPolicy, codec: FecCodec, max_window: u8, fixed_redundancy_bps: u16) -> Self {
        let initial_state = match policy {
            FecPolicy::Off => FecState::Idle,
            FecPolicy::Auto => FecState::Idle,
            FecPolicy::Fixed => match codec {
                FecCodec::None => FecState::Idle,
                FecCodec::XorTail => FecState::Reactive,
                FecCodec::RlcGf256 | FecCodec::RsBlock => FecState::BurstGuard,
            },
        };
        let (last_codec, last_window, last_redundancy_bps) = match policy {
            FecPolicy::Off => (FecCodec::None, 0, 0),
            FecPolicy::Auto => (FecCodec::None, 0, 0),
            FecPolicy::Fixed => (codec, max_window.clamp(1, 64), fixed_redundancy_bps),
        };
        Self {
            state: initial_state,
            max_window: max_window.clamp(1, 64),
            policy,
            fixed_codec: codec,
            fixed_redundancy_bps,
            upgrade_streak: 0,
            downgrade_streak: 0,
            last_codec,
            last_window,
            last_redundancy_bps,
        }
    }

    pub fn state(&self) -> FecState {
        self.state
    }

    /// Update controller on each telemetry interval.
    ///
    /// - `raw_loss_ppm`: physical link loss rate (parts per million, e.g. `10_000` = 1.0%)
    /// - `res_loss_ppm`: residual loss after FEC recovery (ppm)
    /// - `burst_len`: estimated average burst loss length $\hat{L}_b$
    /// - `queueing_delay_us`: current queueing delay $d_q$
    /// - `min_rtt_us`: minimum observed RTT
    pub fn on_telemetry(
        &mut self,
        raw_loss_ppm: u32,
        res_loss_ppm: u32,
        burst_len: f64,
        queueing_delay_us: u64,
        min_rtt_us: u64,
    ) -> FecDecision {
        if self.policy == FecPolicy::Off {
            return FecDecision {
                state: FecState::Idle,
                codec: FecCodec::None,
                window: 0,
                redundancy_bps: 0,
                changed: false,
            };
        }
        if self.policy == FecPolicy::Fixed {
            return FecDecision {
                state: self.state,
                codec: self.fixed_codec,
                window: self.max_window,
                redundancy_bps: self.fixed_redundancy_bps,
                changed: false,
            };
        }

        // Congestion guardrail (§7.2): if queueing delay > max(0.5 * min_rtt, 40ms),
        // forbid increasing FEC redundancy so we don't amplify bufferbloat congestion.
        let congest_thresh_us = (min_rtt_us / 2).max(40_000);
        let congestion_guard = queueing_delay_us > congest_thresh_us && raw_loss_ppm > 0;

        let p_raw = (raw_loss_ppm as f64) / 1_000_000.0;
        let p_res = (res_loss_ppm as f64) / 1_000_000.0;

        match self.state {
            FecState::Idle => {
                if !congestion_guard && (p_raw >= 0.04 || burst_len >= 2.5) {
                    self.upgrade_streak = self.upgrade_streak.saturating_add(1);
                    if self.upgrade_streak >= 2 {
                        self.state = FecState::BurstGuard;
                        self.upgrade_streak = 0;
                        self.downgrade_streak = 0;
                    }
                } else if !congestion_guard && (p_raw >= 0.008 || burst_len >= 1.5) {
                    self.upgrade_streak = self.upgrade_streak.saturating_add(1);
                    if self.upgrade_streak >= 2 {
                        self.state = FecState::Reactive;
                        self.upgrade_streak = 0;
                        self.downgrade_streak = 0;
                    }
                } else {
                    self.upgrade_streak = 0;
                }
            }
            FecState::Reactive => {
                if !congestion_guard && (p_raw >= 0.035 || burst_len >= 2.2 || p_res >= 0.005) {
                    self.upgrade_streak = self.upgrade_streak.saturating_add(1);
                    self.downgrade_streak = 0;
                    if self.upgrade_streak >= 2 {
                        self.state = FecState::BurstGuard;
                        self.upgrade_streak = 0;
                    }
                } else if p_raw <= 0.003 && burst_len < 1.2 {
                    self.downgrade_streak = self.downgrade_streak.saturating_add(1);
                    self.upgrade_streak = 0;
                    if self.downgrade_streak >= 6 {
                        self.state = FecState::Idle;
                        self.downgrade_streak = 0;
                    }
                } else {
                    self.upgrade_streak = 0;
                    self.downgrade_streak = 0;
                }
            }
            FecState::BurstGuard => {
                if p_raw <= 0.015 && burst_len <= 1.5 {
                    self.downgrade_streak = self.downgrade_streak.saturating_add(1);
                    if self.downgrade_streak >= 6 {
                        self.state = FecState::Reactive;
                        self.downgrade_streak = 0;
                    }
                } else {
                    self.downgrade_streak = 0;
                }
            }
        }

        let (codec, window, mut redundancy_bps) = match self.state {
            FecState::Idle => (FecCodec::None, 0u8, 0u16),
            FecState::Reactive => {
                let w = self.max_window.clamp(4, 8);
                let rho = ((p_raw * 1.5).clamp(0.10, 0.20) * 10_000.0).round() as u16;
                (FecCodec::XorTail, w, rho)
            }
            FecState::BurstGuard => {
                let w = ((4.0 * burst_len).ceil() as u8).clamp(8, self.max_window.max(8));
                let rho_f = (1.35 * p_raw + burst_len / f64::from(w)).clamp(0.15, 0.60);
                let rho = (rho_f * 10_000.0).round() as u16;
                (FecCodec::RlcGf256, w, rho)
            }
        };

        if congestion_guard && redundancy_bps > self.last_redundancy_bps {
            redundancy_bps = self.last_redundancy_bps;
        }

        let changed = codec != self.last_codec
            || window != self.last_window
            || redundancy_bps.abs_diff(self.last_redundancy_bps) >= 250;

        if changed {
            self.last_codec = codec;
            self.last_window = window;
            self.last_redundancy_bps = redundancy_bps;
        }

        FecDecision {
            state: self.state,
            codec: self.last_codec,
            window: self.last_window,
            redundancy_bps: self.last_redundancy_bps,
            changed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_tail_recovers_single_loss() {
        let mut enc = FecEncoder::new(1, FecCodec::XorTail, 4, 2500, SimdMode::Auto);
        let mut dec = FecDecoder::new(1, SimdMode::Auto, 256);

        let pkts: Vec<Vec<u8>> = (0..4)
            .map(|i| format!("packet-{i}-payload-xyz").into_bytes())
            .collect();
        let mut repairs = Vec::new();
        for (i, p) in pkts.iter().enumerate() {
            repairs.extend(enc.on_source_packet(i as u64, p));
        }
        assert!(!repairs.is_empty());

        // Drop packet 2, deliver 0, 1, 3 + repair.
        for i in [0usize, 1, 3] {
            assert!(dec.on_source_packet(i as u64, &pkts[i]).is_empty());
        }
        let r = &repairs[0];
        let rec = dec.on_repair_packet(
            r.codec,
            r.base_pn,
            r.window_len,
            r.repair_meta,
            &r.repair_payload,
        );
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].pn, 2);
        assert_eq!(rec[0].plaintext, pkts[2]);
    }

    #[test]
    fn rlc_gf256_recovers_burst_loss_variable_lengths() {
        let mut enc = FecEncoder::new(1, FecCodec::RlcGf256, 12, 5000, SimdMode::Auto);
        let mut dec = FecDecoder::new(1, SimdMode::Auto, 256);

        let pkts: Vec<Vec<u8>> = (0..8)
            .map(|i| vec![(i * 37 + 11) as u8; 50 + i * 29])
            .collect();
        let mut repairs = Vec::new();
        for (i, p) in pkts.iter().enumerate() {
            repairs.extend(enc.on_source_packet(10 + i as u64, p));
        }
        // Emit extra incremental repairs to cover a 3-packet burst loss.
        for _ in 0..3 {
            if let Some(r) = enc.emit_incremental_repair() {
                repairs.push(r);
            }
        }

        // Drop burst: PN 12, 13, 14
        let mut recovered = Vec::new();
        for (i, p) in pkts.iter().enumerate() {
            let pn = 10 + i as u64;
            if !(12..=14).contains(&pn) {
                recovered.extend(dec.on_source_packet(pn, p));
            }
        }
        for r in &repairs {
            recovered.extend(dec.on_repair_packet(
                r.codec,
                r.base_pn,
                r.window_len,
                r.repair_meta,
                &r.repair_payload,
            ));
        }

        recovered.sort_by_key(|r| r.pn);
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered[0].pn, 12);
        assert_eq!(recovered[0].plaintext, pkts[2]);
        assert_eq!(recovered[1].pn, 13);
        assert_eq!(recovered[1].plaintext, pkts[3]);
        assert_eq!(recovered[2].pn, 14);
        assert_eq!(recovered[2].plaintext, pkts[4]);
    }

    #[test]
    fn rs_block_cauchy_recovers_m_erasures() {
        let mut enc = FecEncoder::new(1, FecCodec::RsBlock, 16, 3000, SimdMode::Auto);
        enc.set_rs_params(6, 3);
        let mut dec = FecDecoder::new(1, SimdMode::Auto, 256);

        let pkts: Vec<Vec<u8>> = (0..6)
            .map(|i| vec![(i * 19 + 3) as u8; 100 + i * 17])
            .collect();
        let mut repairs = Vec::new();
        for (i, p) in pkts.iter().enumerate() {
            repairs.extend(enc.on_source_packet(i as u64, p));
        }
        assert_eq!(repairs.len(), 3);

        // Drop 3 packets (0, 2, 5) and recover all 3 from the 3 Cauchy parity shards.
        let mut recovered = Vec::new();
        for i in [1usize, 3, 4] {
            recovered.extend(dec.on_source_packet(i as u64, &pkts[i]));
        }
        for r in &repairs {
            recovered.extend(dec.on_repair_packet(
                r.codec,
                r.base_pn,
                r.window_len,
                r.repair_meta,
                &r.repair_payload,
            ));
        }
        recovered.sort_by_key(|r| r.pn);
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered[0].plaintext, pkts[0]);
        assert_eq!(recovered[1].plaintext, pkts[2]);
        assert_eq!(recovered[2].plaintext, pkts[5]);
    }

    #[test]
    fn adaptive_ge_hysteresis_and_congestion_guardrail() {
        let mut ctrl = AdaptiveFecController::new(FecPolicy::Auto, FecCodec::RlcGf256, 32, 0);
        assert_eq!(ctrl.state(), FecState::Idle);

        // High queueing delay -> congestion guardrail prevents upgrading FEC.
        for _ in 0..4 {
            let d = ctrl.on_telemetry(50_000, 0, 2.0, 100_000, 30_000);
            assert_eq!(d.state, FecState::Idle);
        }

        // Low queueing delay + 1.5% loss for 2 cycles -> Reactive (XorTail)
        ctrl.on_telemetry(15_000, 0, 1.1, 5_000, 30_000);
        let d = ctrl.on_telemetry(15_000, 0, 1.1, 5_000, 30_000);
        assert_eq!(d.state, FecState::Reactive);
        assert_eq!(d.codec, FecCodec::XorTail);

        // 5% bursty loss for 2 cycles -> BurstGuard (RlcGf256)
        ctrl.on_telemetry(50_000, 0, 3.0, 5_000, 30_000);
        let d = ctrl.on_telemetry(50_000, 0, 3.0, 5_000, 30_000);
        assert_eq!(d.state, FecState::BurstGuard);
        assert_eq!(d.codec, FecCodec::RlcGf256);

        // Clean channel for 6 cycles -> downgrade to Reactive
        for _ in 0..5 {
            let d = ctrl.on_telemetry(1_000, 0, 1.0, 2_000, 30_000);
            assert_eq!(d.state, FecState::BurstGuard);
        }
        let d = ctrl.on_telemetry(1_000, 0, 1.0, 2_000, 30_000);
        assert_eq!(d.state, FecState::Reactive);
    }

    #[test]
    fn fec_singular_duplicate_rs_bounds_and_epoch_wraparound() {
        let mut dec = FecDecoder::new(1, SimdMode::Auto, 128);
        let p0 = b"packet-zero-payload".to_vec();
        let p1 = b"packet-one-payload!".to_vec();

        // Build one valid XOR repair over [0..4]
        let mut enc = FecEncoder::new(1, FecCodec::XorTail, 4, 2500, SimdMode::Auto);
        let p2 = b"packet-two-payload!".to_vec();
        let p3 = b"packet-three-payld!".to_vec();
        let mut repairs = Vec::new();
        for (i, p) in [&p0, &p1, &p2, &p3].into_iter().enumerate() {
            repairs.extend(enc.on_source_packet(i as u64, p));
        }
        assert!(!repairs.is_empty());
        let rep = &repairs[0];

        // Duplicate identical repair equations (singular system) must not panic or corrupt state
        assert!(dec.on_repair_packet(rep.codec, rep.base_pn, rep.window_len, rep.repair_meta, &rep.repair_payload).is_empty());
        assert!(dec.on_repair_packet(rep.codec, rep.base_pn, rep.window_len, rep.repair_meta, &rep.repair_payload).is_empty());

        // Out-of-bounds RsBlock parity index (>= MAX_FEC_WINDOW) must be safely ignored
        assert!(dec.on_repair_packet(FecCodec::RsBlock, 0, 4, MAX_FEC_WINDOW as u32, &[1, 2, 3, 4]).is_empty());
        // u64::MAX overflow in base_pn + window_len must be safely ignored
        assert!(dec.on_repair_packet(FecCodec::XorTail, u64::MAX - 1, 4, 0, &[1, 2, 3, 4]).is_empty());

        // Delivering p0, p2, p3 now solves p1 cleanly
        assert!(dec.on_source_packet(0, &p0).is_empty());
        assert!(dec.on_source_packet(2, &p2).is_empty());
        let rec = dec.on_source_packet(3, &p3);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].pn, 1);
        assert_eq!(rec[0].plaintext, p1);

        // Epoch wraparound: 65535 -> 1 -> 2 must advance cleanly and drop expired epoch 65535
        let mut mgr = FecDecoderManager::new(65535, SimdMode::Auto, 128);
        mgr.advance_epoch(1);
        assert_eq!(mgr.active_epoch(), 1);
        assert_eq!(mgr.decoders.len(), 2); // retains 65535 and 1
        mgr.advance_epoch(2);
        assert_eq!(mgr.active_epoch(), 2);
        assert!(!mgr.decoders.contains_key(&65535));
        assert!(mgr.decoders.contains_key(&1));
        assert!(mgr.decoders.contains_key(&2));
        // Late repair for expired epoch 65535 must be ignored without cross-epoch residue
        assert!(mgr.on_repair_packet(65535, FecCodec::XorTail, 0, 2, 0, &rep.repair_payload).is_empty());
        assert_eq!(mgr.decoders.len(), 2);
    }

    #[test]
    fn fec_decoder_ring_wraparound_frontier_and_u64_max_safety() {
        let mut dec = FecDecoder::new(1, SimdMode::Auto, 128);
        assert_eq!(dec.decoded_upto_pn(), 0);

        // Non-zero start with out-of-order early PN: 12 arrives before 10 (11 missing)
        dec.on_source_packet(12, b"p12");
        assert_eq!(dec.decoded_upto_pn(), 12);
        dec.on_source_packet(10, b"p10");
        assert_eq!(dec.decoded_upto_pn(), 10);
        dec.on_source_packet(11, b"p11");
        assert_eq!(dec.decoded_upto_pn(), 12);

        // Stream > 400 packets across ring wraparound + stale duplicate check
        let mut enc = FecEncoder::new(1, FecCodec::RlcGf256, 16, 1500, SimdMode::Auto);
        for pn in 13..=420u64 {
            let payload = vec![(pn & 0xFF) as u8; 256];
            let reps = enc.on_source_packet(pn, &payload);
            if pn % 19 == 0 {
                // Drop every 19th packet and let RLC repair recover it
                for r in reps {
                    let _ = dec.on_repair_packet(
                        r.codec,
                        r.base_pn,
                        r.window_len,
                        r.repair_meta,
                        &r.repair_payload,
                    );
                }
            } else {
                let _ = dec.on_source_packet(pn, &payload);
                for r in reps {
                    let _ = dec.on_repair_packet(
                        r.codec,
                        r.base_pn,
                        r.window_len,
                        r.repair_meta,
                        &r.repair_payload,
                    );
                }
            }
        }
        assert!(dec.recovered_count >= 15, "recovered={}", dec.recovered_count);
        // Stale packet older than cutoff must not corrupt ring or regress frontier
        let frontier_before = dec.decoded_upto_pn();
        assert!(dec.on_source_packet(15, b"stale").is_empty());
        assert_eq!(dec.decoded_upto_pn(), frontier_before);

        // Near u64::MAX must never overflow contig_frontier + 1
        let mut hi_dec = FecDecoder::new(2, SimdMode::Auto, 128);
        hi_dec.on_source_packet(u64::MAX - 1, b"max-1");
        hi_dec.on_source_packet(u64::MAX, b"max");
        assert_eq!(hi_dec.decoded_upto_pn(), u64::MAX);
    }

    #[test]
    fn single_packet_repair_recovers_without_disturbing_window() {
        let mut enc = FecEncoder::new(7, FecCodec::RlcGf256, 32, 2000, SimdMode::Auto);
        let mut dec = FecDecoder::new(7, SimdMode::Auto, 512);
        let mut payloads = Vec::new();
        for pn in 1u64..=10 {
            let p = vec![(pn * 13) as u8; 180];
            payloads.push((pn, p.clone()));
            let _ = enc.on_source_packet(pn, &p);
            if pn == 4 {
                // Drop pn=4 and protect it selectively with window_len=1.
                let rep = enc.emit_single_packet_repair(pn, &p).expect("single repair");
                assert_eq!(rep.window_len, 1);
                let rec = dec.on_repair_packet(
                    rep.codec,
                    rep.base_pn,
                    rep.window_len,
                    rep.repair_meta,
                    &rep.repair_payload,
                );
                assert_eq!(rec.len(), 1);
                assert_eq!(rec[0].pn, 4);
                assert_eq!(rec[0].plaintext, p);
            } else {
                dec.on_source_packet(pn, &p);
            }
        }
        assert_eq!(enc.window_len(), 10);
        // Continue feeding up to block boundary and verify normal window repair still works.
        for pn in 11u64..=16 {
            let p = vec![(pn * 13) as u8; 180];
            let reps = enc.on_source_packet(pn, &p);
            if pn != 12 {
                dec.on_source_packet(pn, &p);
            }
            for r in reps {
                dec.on_repair_packet(r.codec, r.base_pn, r.window_len, r.repair_meta, &r.repair_payload);
            }
        }
        assert!(dec.recovered_count >= 2, "recovered={}", dec.recovered_count);
    }

    #[test]
    fn rlc_dynamic_k_down_to_2_and_midstream_switch() {
        let mut enc = FecEncoder::new(3, FecCodec::RlcGf256, 32, 5000, SimdMode::Auto);
        let mut dec = FecDecoder::new(3, SimdMode::Auto, 512);
        enc.set_target_block_k(2);
        let mut recovered_total = 0usize;
        for pn in 1u64..=60 {
            if pn == 20 {
                enc.set_target_block_k(16);
            } else if pn == 36 {
                enc.set_target_block_k(2);
            } else if pn == 48 {
                enc.set_target_block_k(8);
            }
            let p = vec![(pn & 0xFF) as u8; 200];
            let reps = enc.on_source_packet(pn, &p);
            if pn % 11 != 0 {
                dec.on_source_packet(pn, &p);
            }
            for r in reps {
                recovered_total += dec
                    .on_repair_packet(r.codec, r.base_pn, r.window_len, r.repair_meta, &r.repair_payload)
                    .len();
            }
        }
        assert!(recovered_total >= 4, "recovered_total={recovered_total}");
    }
}
