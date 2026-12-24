// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Random linear network coding (RLNC) over GF(2^8) with primitive polynomial `0x11D`.
//!
//! Direct translation of `internal/fec/gf.go`, `internal/fec/fec.go`, and
//! `internal/fec/block.go`.

use std::sync::OnceLock;

/// Per-symbol big-endian length prefix size inside coded symbols.
pub const SYM_LEN_HDR: usize = 2;
/// Maximum source symbol count accepted by `rebuild`.
pub const MAX_GEN_K: usize = 1024;
/// Maximum coded symbol length in bytes accepted by `rebuild`.
pub const MAX_SYM_E: usize = 65535;

/// Number of repair symbols computed together per pass over source symbols.
pub fn together() -> usize {
    4
}

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: Box<[[u8; 256]; 256]>,
}

fn gf_tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        let mut mul = Box::new([[0u8; 256]; 256]);
        for c in 1..256 {
            let lc = log[c] as usize;
            for y in 1..256 {
                mul[c][y] = exp[lc + log[y] as usize];
            }
        }
        GfTables { exp, log, mul }
    })
}

/// Multiplies two elements in GF(2^8) (`0x11D`).
#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf_tables();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

/// Returns the multiplicative inverse of a nonzero element in GF(2^8).
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "gf_inv(0) is undefined");
    let t = gf_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

/// Computes `dst[i] ^= src[i] * c` over GF(2^8) for `i` in `0..dst.len()`.
pub fn add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let src = &src[..dst.len()];
    if c == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &gf_tables().mul[c as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

/// Scales `v[i] *= c` in place over GF(2^8).
fn scale(v: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        v.fill(0);
        return;
    }
    let row = &gf_tables().mul[c as usize];
    for b in v.iter_mut() {
        *b = row[*b as usize];
    }
}

/// Computes `dsts[j] ^= coeffs[j][i] * srcs[i]` over GF(2^8), updating up to 4
/// destinations per pass over `srcs` for cache locality.
pub fn add_sum(dsts: &mut [&mut [u8]], srcs: &[&[u8]], coeffs: &[&[u8]]) {
    if dsts.is_empty() || srcs.is_empty() {
        return;
    }
    let mul = &gf_tables().mul;
    let mut base = 0usize;
    while base < dsts.len() {
        let count = (dsts.len() - base).min(4);
        match count {
            4 => {
                let (d0, rest) = dsts[base..base + 4].split_first_mut().unwrap();
                let (d1, rest) = rest.split_first_mut().unwrap();
                let (d2, rest) = rest.split_first_mut().unwrap();
                let d3 = &mut rest[0];
                let (c0, c1, c2, c3) = (
                    coeffs[base],
                    coeffs[base + 1],
                    coeffs[base + 2],
                    coeffs[base + 3],
                );
                let len = d0.len();
                for (i, &src) in srcs.iter().enumerate() {
                    let s = &src[..len];
                    let (r0, r1, r2, r3) = (
                        &mul[c0[i] as usize],
                        &mul[c1[i] as usize],
                        &mul[c2[i] as usize],
                        &mul[c3[i] as usize],
                    );
                    for p in 0..len {
                        let b = s[p] as usize;
                        d0[p] ^= r0[b];
                        d1[p] ^= r1[b];
                        d2[p] ^= r2[b];
                        d3[p] ^= r3[b];
                    }
                }
            }
            3 => {
                let (d0, rest) = dsts[base..base + 3].split_first_mut().unwrap();
                let (d1, rest) = rest.split_first_mut().unwrap();
                let d2 = &mut rest[0];
                let (c0, c1, c2) = (coeffs[base], coeffs[base + 1], coeffs[base + 2]);
                let len = d0.len();
                for (i, &src) in srcs.iter().enumerate() {
                    let s = &src[..len];
                    let (r0, r1, r2) = (
                        &mul[c0[i] as usize],
                        &mul[c1[i] as usize],
                        &mul[c2[i] as usize],
                    );
                    for p in 0..len {
                        let b = s[p] as usize;
                        d0[p] ^= r0[b];
                        d1[p] ^= r1[b];
                        d2[p] ^= r2[b];
                    }
                }
            }
            2 => {
                let (d0, rest) = dsts[base..base + 2].split_first_mut().unwrap();
                let d1 = &mut rest[0];
                let (c0, c1) = (coeffs[base], coeffs[base + 1]);
                let len = d0.len();
                for (i, &src) in srcs.iter().enumerate() {
                    let s = &src[..len];
                    let (r0, r1) = (&mul[c0[i] as usize], &mul[c1[i] as usize]);
                    for p in 0..len {
                        let b = s[p] as usize;
                        d0[p] ^= r0[b];
                        d1[p] ^= r1[b];
                    }
                }
            }
            _ => {
                let d0 = &mut dsts[base];
                let c0 = coeffs[base];
                for (i, &src) in srcs.iter().enumerate() {
                    add_mul(d0, src, c0[i]);
                }
            }
        }
        base += count;
    }
}

/// Derives the deterministic coefficient seed for repair index `r` of generation `gen_id`.
/// Matches `repairSeed` in `internal/fec/fec.go`.
pub fn repair_seed(gen_id: u32, r: usize) -> u32 {
    let mut z = ((gen_id as u64) << 32) | (r as u32 as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    z ^= z >> 33;
    z as u32
}

/// Fills `out` with nonzero GF(2^8) coefficients using splitmix64.
/// Matches `fillCoeffsMixed` in `internal/fec/gf.go`.
pub fn fill_coeffs_mixed(out: &mut [u8], seed: u32) {
    const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    let mut x = (seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut i = 0usize;
    while i < out.len() {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        // Set LSB of any zero byte to 1 (matching Go's branchless zero-byte fixup).
        let zero = !(((z & LO7).wrapping_add(LO7)) | z | LO7);
        let v = z | (zero >> 7);
        let bytes = v.to_le_bytes();
        let take = (out.len() - i).min(8);
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += 8;
    }
}

/// Fills `out` with nonzero GF(2^8) coefficients using the xorshift generator from `PROTOCOL.md` §5.5.
pub fn fill_coeffs_xorshift(out: &mut [u8], seed: u32) {
    let mut s = ((seed as u64) << 1) | 1;
    for b in out.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = s as u8;
        *b = if c == 0 { 1 } else { c };
    }
}

/// A coded repair symbol and the seed used to generate its coefficient row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

/// Computes the coded symbol size `e` for a set of source slices (longest + `SYM_LEN_HDR`).
pub fn symbol_size(src: &[&[u8]]) -> usize {
    src.iter().map(|s| s.len() + SYM_LEN_HDR).max().unwrap_or(0)
}

/// Fixed set of length-prefixed source symbols from which rateless repairs are generated.
pub struct Block {
    k: usize,
    e: usize,
    /// Flat contiguous `k * e` array of `[len u16 BE | payload | zero pad]` symbols.
    syms: Vec<u8>,
}

impl Block {
    /// Copies `src` into an owned, length-prefixed, zero-padded symbol block.
    pub fn new(src: Vec<Vec<u8>>) -> Self {
        let k = src.len();
        let e = src.iter().map(|s| s.len() + SYM_LEN_HDR).max().unwrap_or(0);
        assert!(
            e <= MAX_SYM_E,
            "fec::Block source exceeds maximum symbol size ({MAX_SYM_E})"
        );
        let mut syms = vec![0u8; k * e];
        for (i, s) in src.iter().enumerate() {
            let off = i * e;
            syms[off..off + SYM_LEN_HDR].copy_from_slice(&(s.len() as u16).to_be_bytes());
            syms[off + SYM_LEN_HDR..off + SYM_LEN_HDR + s.len()].copy_from_slice(s);
        }
        Self { k, e, syms }
    }

    /// Returns the number of source symbols.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Returns the coded symbol length in bytes (`max_len + SYM_LEN_HDR`).
    pub fn e(&self) -> usize {
        self.e
    }

    /// Always `true`: this block owns a copy of all padded source symbols.
    pub fn copied(&self) -> bool {
        true
    }

    /// Generates repair symbol `r`.
    pub fn repair(&self, r: usize) -> Repair {
        self.repairs(r, 1).pop().unwrap()
    }

    /// Generates repairs `r0 .. r0 + n`, reading each source once per group of 4 repairs.
    pub fn repairs(&self, r0: usize, n: usize) -> Vec<Repair> {
        let mut out = Vec::with_capacity(n);
        if n == 0 {
            return out;
        }
        if self.k == 0 || self.e == 0 {
            for i in 0..n {
                out.push(Repair {
                    seed: repair_seed(0, r0 + i),
                    coded: vec![0u8; self.e],
                });
            }
            return out;
        }

        let src_slices: Vec<&[u8]> = (0..self.k)
            .map(|i| &self.syms[i * self.e..(i + 1) * self.e])
            .collect();

        let mut coded_bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; self.e]).collect();
        let mut seeds = Vec::with_capacity(n);
        let mut coeffs_bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; self.k]).collect();
        for (i, coeff_buf) in coeffs_bufs.iter_mut().enumerate().take(n) {
            let seed = repair_seed(0, r0 + i);
            fill_coeffs_mixed(coeff_buf, seed);
            seeds.push(seed);
        }

        let coeff_refs: Vec<&[u8]> = coeffs_bufs.iter().map(|c| c.as_slice()).collect();
        let mut dst_refs: Vec<&mut [u8]> = coded_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
        add_sum(&mut dst_refs, &src_slices, &coeff_refs);

        for (seed, coded) in seeds.into_iter().zip(coded_bufs) {
            out.push(Repair { seed, coded });
        }
        out
    }
}

/// Finishes Gauss-Jordan back-substitution on row-echelon `basis` and accumulated
/// row-operation matrix `ops`, returning the inverse in missing-column order.
fn invert_basis(basis: &[Vec<u8>], mut ops: Vec<Vec<u8>>, lead: &[usize]) -> Vec<Vec<u8>> {
    let m = lead.len();
    for i in (0..m).rev() {
        for j in (i + 1)..m {
            let v = basis[i][lead[j]];
            if v != 0 {
                // Borrow distinct rows ops[i] and ops[j] safely via split_at_mut.
                let (lo, hi) = ops.split_at_mut(j);
                add_mul(&mut lo[i], &hi[0], v);
            }
        }
    }
    let mut inv = vec![Vec::new(); m];
    for (i, &col) in lead.iter().enumerate() {
        inv[col] = std::mem::take(&mut ops[i]);
    }
    inv
}

/// Reconstructs all missing (`None`) source payloads in `have` from `repairs` of
/// coded symbol length `e`.
///
/// Returns `None` if there are no missing slots, if dimensions are invalid, or if
/// `repairs` does not yet contain `missing.len()` linearly independent equations.
pub fn rebuild(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let k = have.len();
    if k == 0 || k > MAX_GEN_K || !(SYM_LEN_HDR..=MAX_SYM_E).contains(&e) {
        return None;
    }

    let missing: Vec<usize> = have
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.is_none().then_some(i))
        .collect();
    let m = missing.len();
    if m == 0 || repairs.len() < m {
        return None;
    }

    // Reject arrived sources longer than the coded symbol payload capacity.
    let max_payload = e - SYM_LEN_HDR;
    for p in have.iter().flatten() {
        if p.len() > max_payload {
            return None;
        }
    }

    let mut picked: Vec<&Repair> = Vec::with_capacity(m);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut basis: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut ops: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);

    for rp in repairs {
        if rp.coded.len() != e {
            continue;
        }
        let mut c = vec![0u8; k];
        fill_coeffs_mixed(&mut c, rp.seed);

        let mut red = vec![0u8; m];
        for (t, &idx) in missing.iter().enumerate() {
            red[t] = c[idx];
        }
        let mut op = vec![0u8; m];
        let cur = basis.len();
        op[cur] = 1;

        for j in 0..cur {
            let f = red[lead[j]];
            if f != 0 {
                add_mul(&mut red, &basis[j], f);
                add_mul(&mut op[..=j], &ops[j][..=j], f);
            }
        }

        let Some(col) = red.iter().position(|&v| v != 0) else {
            continue; // linearly dependent on already picked repairs
        };
        let inv = gf_inv(red[col]);
        scale(&mut red, inv);
        scale(&mut op[..=cur], inv);

        basis.push(red);
        ops.push(op);
        lead.push(col);
        rows.push(c);
        picked.push(rp);

        if picked.len() == m {
            break;
        }
    }

    if picked.len() < m {
        return None;
    }

    let inv = invert_basis(&basis, ops, &lead);

    // Subtract all arrived sources from the picked repair symbols.
    let mut rhs_bufs: Vec<Vec<u8>> = picked.iter().map(|rp| rp.coded.clone()).collect();
    let mut arrived_syms = Vec::new();
    let mut arrived_indices = Vec::new();
    for (i, slot) in have.iter().enumerate() {
        if let Some(p) = slot {
            let mut sym = vec![0u8; e];
            sym[..SYM_LEN_HDR].copy_from_slice(&(p.len() as u16).to_be_bytes());
            sym[SYM_LEN_HDR..SYM_LEN_HDR + p.len()].copy_from_slice(p);
            arrived_syms.push(sym);
            arrived_indices.push(i);
        }
    }
    if !arrived_syms.is_empty() {
        let compact_rows: Vec<Vec<u8>> = rows
            .iter()
            .map(|r| arrived_indices.iter().map(|&i| r[i]).collect())
            .collect();
        let src_refs: Vec<&[u8]> = arrived_syms.iter().map(|s| s.as_slice()).collect();
        let coeff_refs: Vec<&[u8]> = compact_rows.iter().map(|r| r.as_slice()).collect();
        let mut dst_refs: Vec<&mut [u8]> = rhs_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
        add_sum(&mut dst_refs, &src_refs, &coeff_refs);
    }

    // Solve missing symbols: out_syms = inv * rhs.
    let mut out_syms: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; e]).collect();
    let rhs_refs: Vec<&[u8]> = rhs_bufs.iter().map(|r| r.as_slice()).collect();
    let inv_refs: Vec<&[u8]> = inv.iter().map(|r| r.as_slice()).collect();
    let mut out_refs: Vec<&mut [u8]> = out_syms.iter_mut().map(|b| b.as_mut_slice()).collect();
    add_sum(&mut out_refs, &rhs_refs, &inv_refs);

    let mut out = Vec::with_capacity(m);
    for (t, &idx) in missing.iter().enumerate() {
        let sym = &out_syms[t];
        let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
        if SYM_LEN_HDR + len > e {
            return None;
        }
        out.push((idx, sym[SYM_LEN_HDR..SYM_LEN_HDR + len].to_vec()));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_payload(i: usize, len: usize) -> Vec<u8> {
        let mut x = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn gf_field_identities() {
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(a, 1), a);
        }
    }

    #[test]
    fn recover_k128_various_loss_rates() {
        let k = 128usize;
        let src: Vec<Vec<u8>> = (0..k).map(|i| make_payload(i, 1200)).collect();
        let refs: Vec<&[u8]> = src.iter().map(|s| s.as_slice()).collect();
        let e = symbol_size(&refs);
        let blk = Block::new(src.clone());
        assert_eq!(blk.k(), k);
        assert_eq!(blk.e(), e);
        assert!(blk.copied());
        assert_eq!(together(), 4);

        for loss_pct in [10usize, 25, 45] {
            let missing_count = (k * loss_pct) / 100;
            let mut have: Vec<Option<&[u8]>> = src.iter().map(|s| Some(s.as_slice())).collect();
            for i in 0..missing_count {
                have[(i * 7 + 3) % k] = None;
            }
            let actual_missing = have.iter().filter(|s| s.is_none()).count();
            let repairs = blk.repairs(0, actual_missing + 4);
            let recovered = rebuild(&have, &repairs, e).expect("should decode");
            assert_eq!(recovered.len(), actual_missing);
            for (idx, payload) in recovered {
                assert_eq!(payload, src[idx], "mismatch at idx {idx} (loss {loss_pct}%)");
            }
        }
    }

    #[test]
    fn recover_k256_two_half_stripe() {
        let packets = 128usize;
        let mut src = Vec::with_capacity(packets * 2);
        for i in 0..packets {
            let pkt = make_payload(i, 1101 + (i % 7));
            let h = pkt.len().div_ceil(2);
            src.push(pkt[..h].to_vec());
            src.push(pkt[h..].to_vec());
        }
        assert_eq!(src.len(), 256);
        let blk = Block::new(src.clone());
        let e = blk.e();

        // Drop 35% of symbols across both halves.
        let mut have: Vec<Option<&[u8]>> = src.iter().map(|s| Some(s.as_slice())).collect();
        for (i, slot) in have.iter_mut().enumerate().take(src.len()) {
            if (i * 13 + 5) % 100 < 35 {
                *slot = None;
            }
        }
        let missing = have.iter().filter(|s| s.is_none()).count();
        let repairs = blk.repairs(0, missing + 6);
        let recovered = rebuild(&have, &repairs, e).expect("k=256 decode");
        assert_eq!(recovered.len(), missing);
        for (idx, payload) in recovered {
            assert_eq!(payload, src[idx]);
        }
    }

    #[test]
    fn odd_and_variable_length_including_empty() {
        let lengths = [0usize, 1, 2, 3, 7, 15, 16, 17, 63, 128, 333, 1201];
        let src: Vec<Vec<u8>> = lengths
            .iter()
            .enumerate()
            .map(|(i, &l)| make_payload(i, l))
            .collect();
        let blk = Block::new(src.clone());
        let e = blk.e();
        assert_eq!(e, 1201 + SYM_LEN_HDR);

        let mut have: Vec<Option<&[u8]>> = src.iter().map(|s| Some(s.as_slice())).collect();
        have[0] = None; // empty
        have[1] = None; // 1 byte
        have[5] = None; // 15 bytes
        have[11] = None; // longest odd length

        let repairs = blk.repairs(0, 6);
        let recovered = rebuild(&have, &repairs, e).expect("variable-length decode");
        assert_eq!(recovered.len(), 4);
        for (idx, payload) in recovered {
            assert_eq!(payload, src[idx]);
        }
    }

    #[test]
    fn dependent_repair_rejected_until_independent_arrives() {
        let src: Vec<Vec<u8>> = (0..8).map(|i| make_payload(i, 64)).collect();
        let blk = Block::new(src.clone());
        let e = blk.e();

        let mut have: Vec<Option<&[u8]>> = src.iter().map(|s| Some(s.as_slice())).collect();
        have[2] = None;
        have[5] = None;

        let r0 = blk.repair(0);
        // Duplicate repair is linearly dependent: cannot solve 2 missing symbols.
        assert!(rebuild(&have, &[r0.clone(), r0.clone()], e).is_none());

        // Adding a fresh independent repair completes recovery.
        let r1 = blk.repair(1);
        let recovered = rebuild(&have, &[r0.clone(), r0, r1], e).expect("should recover");
        assert_eq!(recovered.len(), 2);
        for (idx, payload) in recovered {
            assert_eq!(payload, src[idx]);
        }
    }

    #[test]
    fn single_repair_matches_batched_repairs() {
        let src: Vec<Vec<u8>> = (0..16).map(|i| make_payload(i, 200 + i)).collect();
        let blk = Block::new(src);
        let batch = blk.repairs(5, 7);
        assert_eq!(batch.len(), 7);
        for (i, rep) in batch.iter().enumerate() {
            assert_eq!(rep, &blk.repair(5 + i));
        }
    }
}
