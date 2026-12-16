//! Pure-Rust FIPS 203 ML-KEM-768 seed expansion (`ML-KEM.KeyGen_internal`).
//!
//! Xray's `mlkem768x25519plus` decryption config stores the 64-byte FIPS 203
//! seed `d || z`, whereas `aws-lc-rs` accepts the 2400-byte expanded
//! decapsulation key. This module deterministically derives `(dk, ek)` from
//! `seed` with zero unsafe code and zero additional crate dependencies.

const N: usize = 256;
const K: usize = 3;
const Q: i32 = 3329;

/// `17^{BitRev7(i)} mod 3329` for `i = 0..128` (FIPS 203 Appendix A).
const ZETAS: [i16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// `17^{2*BitRev7(i) + 1} mod 3329` for `i = 0..128` (FIPS 203 Algorithm 11).
const GAMMAS: [i16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

// --- Keccak-f[1600] / SHA-3 / SHAKE ---

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in (0..25).step_by(5) {
            let t = [
                state[y],
                state[y + 1],
                state[y + 2],
                state[y + 3],
                state[y + 4],
            ];
            for x in 0..5 {
                state[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

impl Sponge {
    fn new(rate: usize) -> Self {
        Self {
            state: [0; 25],
            rate,
            pos: 0,
        }
    }

    fn xor_byte(&mut self, idx: usize, val: u8) {
        self.state[idx / 8] ^= (val as u64) << ((idx % 8) * 8);
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self, domain: u8) {
        self.xor_byte(self.pos, domain);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *b = ((self.state[self.pos / 8] >> ((self.pos % 8) * 8)) & 0xff) as u8;
            self.pos += 1;
        }
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::new(136);
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = Sponge::new(72);
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

fn shake256_128(sigma: &[u8; 32], nonce: u8) -> [u8; 128] {
    let mut s = Sponge::new(136);
    s.absorb(sigma);
    s.absorb(&[nonce]);
    s.finalize(0x1f);
    let mut out = [0u8; 128];
    s.squeeze(&mut out);
    out
}

// --- ML-KEM-768 Polynomial & KeyGen_internal ---

type Poly = [i16; N];

#[inline]
fn mod_q(x: i32) -> i16 {
    let r = x % Q;
    if r < 0 { (r + Q) as i16 } else { r as i16 }
}

/// FIPS 203 Algorithm 7: SampleNTT(B = rho || j || i).
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Sponge::new(168);
    xof.absorb(rho);
    xof.absorb(&[j, i]);
    xof.finalize(0x1f);

    let mut a = [0i16; N];
    let mut count = 0;
    let mut buf = [0u8; 3];
    while count < N {
        xof.squeeze(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0f) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if (d1 as i32) < Q {
            a[count] = d1 as i16;
            count += 1;
        }
        if (d2 as i32) < Q && count < N {
            a[count] = d2 as i16;
            count += 1;
        }
    }
    a
}

/// FIPS 203 Algorithm 8: SamplePolyCBD_2(B).
fn sample_poly_cbd2(bytes: &[u8; 128]) -> Poly {
    let mut f = [0i16; N];
    for (idx, &b) in bytes.iter().enumerate() {
        let lo = b & 0x0f;
        let x0 = (lo & 1) + ((lo >> 1) & 1);
        let y0 = ((lo >> 2) & 1) + ((lo >> 3) & 1);
        f[2 * idx] = mod_q(x0 as i32 - y0 as i32);

        let hi = b >> 4;
        let x1 = (hi & 1) + ((hi >> 1) & 1);
        let y1 = ((hi >> 2) & 1) + ((hi >> 3) & 1);
        f[2 * idx + 1] = mod_q(x1 as i32 - y1 as i32);
    }
    f
}

/// FIPS 203 Algorithm 9: NTT(f).
fn ntt(mut f: Poly) -> Poly {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i] as i32;
            i += 1;
            for j in start..start + len {
                let t = (zeta * (f[j + len] as i32)) % Q;
                f[j + len] = mod_q(f[j] as i32 - t);
                f[j] = mod_q(f[j] as i32 + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    f
}

/// FIPS 203 Algorithm 11 & 12: MultiplyNTTs(f, g).
fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0i16; N];
    for i in 0..128 {
        let a0 = f[2 * i] as i32;
        let a1 = f[2 * i + 1] as i32;
        let b0 = g[2 * i] as i32;
        let b1 = g[2 * i + 1] as i32;
        let gamma = GAMMAS[i] as i32;
        h[2 * i] = mod_q(a0 * b0 + ((a1 * b1) % Q) * gamma);
        h[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    h
}

fn add_poly(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = mod_q(a[i] as i32 + b[i] as i32);
    }
    out
}

/// FIPS 203 Algorithm 5: ByteEncode_12(F) -> 384 bytes.
fn byte_encode_12(f: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let t0 = f[2 * i] as u16;
        let t1 = f[2 * i + 1] as u16;
        out[3 * i] = (t0 & 0xff) as u8;
        out[3 * i + 1] = (((t0 >> 8) & 0x0f) | ((t1 & 0x0f) << 4)) as u8;
        out[3 * i + 2] = ((t1 >> 4) & 0xff) as u8;
    }
}

/// Expand a 64-byte FIPS 203 ML-KEM-768 seed `(d || z)` into:
/// - `dk`: 2400-byte expanded decapsulation key (for `aws_lc_rs::kem::DecapsulationKey::new`)
/// - `ek`: 1184-byte encapsulation key
pub(crate) fn expand_seed(seed: [u8; 64]) -> ([u8; 2400], [u8; 1184]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(&seed[..32]);
    g_in[32] = K as u8;
    let g_out = sha3_512(&g_in);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..64]);

    let mut a_hat = [[[0i16; N]; K]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut s_hat = [[0i16; N]; K];
    let mut e_hat = [[0i16; N]; K];
    for (i, slot) in s_hat.iter_mut().enumerate() {
        let s_poly = sample_poly_cbd2(&shake256_128(&sigma, i as u8));
        *slot = ntt(s_poly);
    }
    for (i, slot) in e_hat.iter_mut().enumerate() {
        let e_poly = sample_poly_cbd2(&shake256_128(&sigma, (K + i) as u8));
        *slot = ntt(e_poly);
    }

    let mut t_hat = [[0i16; N]; K];
    for i in 0..K {
        let mut acc = e_hat[i];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
            acc = add_poly(&acc, &prod);
        }
        t_hat[i] = acc;
    }

    let mut ek = [0u8; 1184];
    for i in 0..K {
        byte_encode_12(&t_hat[i], &mut ek[i * 384..(i + 1) * 384]);
    }
    ek[1152..1184].copy_from_slice(&rho);

    let mut dk = [0u8; 2400];
    for i in 0..K {
        byte_encode_12(&s_hat[i], &mut dk[i * 384..(i + 1) * 384]);
    }
    dk[1152..2336].copy_from_slice(&ek);
    let h_ek = sha3_256(&ek);
    dk[2336..2368].copy_from_slice(&h_ek);
    dk[2368..2400].copy_from_slice(&seed[32..64]);

    (dk, ek)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};

    #[test]
    fn expanded_seed_roundtrips_with_aws_lc_rs_and_matches_go_mlkem() {
        use sha2::{Digest, Sha256};
        let mut seed = [0u8; 64];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let (dk_bytes, ek_bytes) = expand_seed(seed);
        // Verified against Go stdlib crypto/mlkem.NewDecapsulationKey768(seed).
        let expected_ek_sha256: [u8; 32] = [
            0x35, 0x51, 0x83, 0x60, 0x42, 0x37, 0x8f, 0xc5, 0x11, 0x34, 0x43, 0x57, 0x24, 0xfc,
            0xf6, 0xd3, 0xac, 0x65, 0x31, 0xd5, 0xd2, 0x2a, 0x4d, 0x1f, 0xc7, 0x5c, 0x8f, 0xe2,
            0x6f, 0x3d, 0xfe, 0xa2,
        ];
        let actual_ek_sha256: [u8; 32] = Sha256::digest(ek_bytes).into();
        assert_eq!(actual_ek_sha256, expected_ek_sha256);

        let dk = DecapsulationKey::new(&ML_KEM_768, &dk_bytes).expect("valid ML-KEM-768 dk");
        let ek = EncapsulationKey::new(&ML_KEM_768, &ek_bytes).expect("valid ML-KEM-768 ek");
        let (ct, ss_enc) = ek.encapsulate().expect("encapsulate");
        let ss_dec = dk.decapsulate(ct).expect("decapsulate");
        assert_eq!(ss_enc.as_ref(), ss_dec.as_ref());
    }
}
