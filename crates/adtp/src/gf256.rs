//! GF(2^8) arithmetic over primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`),
//! with startup function-pointer dispatch across scalar, x86_64 SSSE3/AVX2 (`vpshufb`),
//! and aarch64 NEON (`vqtbl1q_u8`).

use std::sync::OnceLock;

use crate::config::SimdMode;

/// Primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (0x11D).
pub const GF256_POLY: u16 = 0x011D;

/// Function pointer type for `dst[i] ^= gf_mul(src[i], coeff)`.
pub type MulAddFn = fn(&mut [u8], &[u8], u8);

/// Function pointer type for `buf[i] = gf_mul(buf[i], coeff)`.
type MulInPlaceFn = fn(&mut [u8], u8);

struct GfTables {
    mul: [[u8; 256]; 256],
    inv: [u8; 256],
    lo_nib: [[u8; 16]; 256],
    hi_nib: [[u8; 16]; 256],
}

static TABLES: OnceLock<GfTables> = OnceLock::new();
static DISPATCH_AUTO: OnceLock<MulAddFn> = OnceLock::new();
static DISPATCH_IN_PLACE: OnceLock<MulInPlaceFn> = OnceLock::new();

#[inline]
const fn gf_mul_const(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= (GF256_POLY & 0xFF) as u8;
        }
        b >>= 1;
        i += 1;
    }
    acc
}

fn tables() -> &'static GfTables {
    TABLES.get_or_init(|| {
        let mut mul = [[0u8; 256]; 256];
        let mut inv = [0u8; 256];
        let mut lo_nib = [[0u8; 16]; 256];
        let mut hi_nib = [[0u8; 16]; 256];

        for c in 0..256usize {
            let coeff = c as u8;
            for (x, slot) in mul[c].iter_mut().enumerate() {
                let prod = gf_mul_const(x as u8, coeff);
                *slot = prod;
                if prod == 1 {
                    inv[c] = x as u8;
                }
            }
            for n in 0..16usize {
                lo_nib[c][n] = mul[c][n];
                hi_nib[c][n] = mul[c][n << 4];
            }
        }

        GfTables {
            mul,
            inv,
            lo_nib,
            hi_nib,
        }
    })
}

/// Multiply two elements in GF(2^8).
#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    tables().mul[usize::from(b)][usize::from(a)]
}

/// Multiplicative inverse in GF(2^8). Returns `0` for `0`.
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    tables().inv[usize::from(a)]
}

/// Divide `a / b` in GF(2^8). Panics if `b == 0`.
#[inline]
pub fn gf_div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "division by zero in GF(2^8)");
    gf_mul(a, gf_inv(b))
}

/// Multiply every byte of `buf` in-place by `coeff` (auto-dispatched via AVX2/SSSE3/NEON).
#[inline]
pub fn mul_slice_in_place(buf: &mut [u8], coeff: u8) {
    match coeff {
        0 => buf.fill(0),
        1 => {}
        _ => {
            if buf.is_empty() {
                return;
            }
            let f = *DISPATCH_IN_PLACE.get_or_init(detect_best_mul_in_place_fn);
            f(buf, coeff);
        }
    }
}

/// Scalar 4-way unrolled LUT implementation of `buf[i] = gf_mul(buf[i], coeff)`.
pub fn mul_slice_in_place_scalar(buf: &mut [u8], coeff: u8) {
    match coeff {
        0 => buf.fill(0),
        1 => {}
        _ => {
            let row = &tables().mul[usize::from(coeff)];
            let len = buf.len();
            let mut i = 0;
            while i + 4 <= len {
                buf[i] = row[usize::from(buf[i])];
                buf[i + 1] = row[usize::from(buf[i + 1])];
                buf[i + 2] = row[usize::from(buf[i + 2])];
                buf[i + 3] = row[usize::from(buf[i + 3])];
                i += 4;
            }
            while i < len {
                buf[i] = row[usize::from(buf[i])];
                i += 1;
            }
        }
    }
}

fn detect_best_mul_in_place_fn() -> MulInPlaceFn {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return mul_in_place_avx2_entry;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            return mul_in_place_ssse3_entry;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return mul_in_place_neon_entry;
        }
    }
    mul_slice_in_place_scalar
}

/// Resolve the `mul_add` function pointer for the requested SIMD mode.
pub fn select_mul_add_fn(mode: SimdMode) -> MulAddFn {
    match mode {
        SimdMode::Scalar => mul_add_scalar,
        SimdMode::Auto | SimdMode::Simd => *DISPATCH_AUTO.get_or_init(detect_best_mul_add_fn),
    }
}

/// Default auto-dispatched `mul_add` (`dst[i] ^= gf_mul(src[i], coeff)`).
#[inline]
pub fn mul_add(dst: &mut [u8], src: &[u8], coeff: u8) {
    let f = *DISPATCH_AUTO.get_or_init(detect_best_mul_add_fn);
    f(dst, src, coeff);
}

fn detect_best_mul_add_fn() -> MulAddFn {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return mul_add_avx2_entry;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            return mul_add_ssse3_entry;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return mul_add_neon_entry;
        }
    }
    mul_add_scalar
}

/// Scalar LUT implementation of `dst[i] ^= gf_mul(src[i], coeff)` with 4-way unrolling.
pub fn mul_add_scalar(dst: &mut [u8], src: &[u8], coeff: u8) {
    let len = dst.len().min(src.len());
    if coeff == 0 || len == 0 {
        return;
    }
    if coeff == 1 {
        let mut i = 0;
        while i + 8 <= len {
            let d = u64::from_ne_bytes(dst[i..i + 8].try_into().unwrap());
            let s = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap());
            dst[i..i + 8].copy_from_slice(&(d ^ s).to_ne_bytes());
            i += 8;
        }
        while i < len {
            dst[i] ^= src[i];
            i += 1;
        }
        return;
    }
    let row = &tables().mul[usize::from(coeff)];
    let mut i = 0;
    while i + 4 <= len {
        dst[i] ^= row[usize::from(src[i])];
        dst[i + 1] ^= row[usize::from(src[i + 1])];
        dst[i + 2] ^= row[usize::from(src[i + 2])];
        dst[i + 3] ^= row[usize::from(src[i + 3])];
        i += 4;
    }
    while i < len {
        dst[i] ^= row[usize::from(src[i])];
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
fn mul_add_ssse3_entry(dst: &mut [u8], src: &[u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `ssse3` is detected.
    unsafe { mul_add_ssse3(dst, src, coeff) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn mul_add_ssse3(dst: &mut [u8], src: &[u8], coeff: u8) {
    use std::arch::x86_64::*;

    let len = dst.len().min(src.len());
    if coeff == 0 || len == 0 {
        return;
    }
    if coeff == 1 {
        let mut i = 0;
        while i + 16 <= len {
            unsafe {
                let d = _mm_loadu_si128(dst.as_ptr().add(i).cast());
                let s = _mm_loadu_si128(src.as_ptr().add(i).cast());
                _mm_storeu_si128(dst.as_mut_ptr().add(i).cast(), _mm_xor_si128(d, s));
            }
            i += 16;
        }
        if i < len {
            mul_add_scalar(&mut dst[i..len], &src[i..len], 1);
        }
        return;
    }

    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        (
            _mm_loadu_si128(lo_tbl.as_ptr().cast()),
            _mm_loadu_si128(hi_tbl.as_ptr().cast()),
            _mm_set1_epi8(0x0F),
        )
    };

    let mut i = 0;
    while i + 16 <= len {
        unsafe {
            let v = _mm_loadu_si128(src.as_ptr().add(i).cast());
            let d = _mm_loadu_si128(dst.as_ptr().add(i).cast());
            let lo = _mm_and_si128(v, mask_0f);
            let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
            let prod = _mm_xor_si128(_mm_shuffle_epi8(lo_v, lo), _mm_shuffle_epi8(hi_v, hi));
            _mm_storeu_si128(dst.as_mut_ptr().add(i).cast(), _mm_xor_si128(d, prod));
        }
        i += 16;
    }
    if i < len {
        mul_add_scalar(&mut dst[i..len], &src[i..len], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
fn mul_add_avx2_entry(dst: &mut [u8], src: &[u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `avx2` is detected.
    unsafe { mul_add_avx2(dst, src, coeff) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_add_avx2(dst: &mut [u8], src: &[u8], coeff: u8) {
    use std::arch::x86_64::*;

    let len = dst.len().min(src.len());
    if coeff == 0 || len == 0 {
        return;
    }
    if coeff == 1 {
        let mut i = 0;
        while i + 32 <= len {
            unsafe {
                let d = _mm256_loadu_si256(dst.as_ptr().add(i).cast());
                let s = _mm256_loadu_si256(src.as_ptr().add(i).cast());
                _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), _mm256_xor_si256(d, s));
            }
            i += 32;
        }
        if i < len {
            unsafe { mul_add_ssse3(&mut dst[i..len], &src[i..len], 1) };
        }
        return;
    }

    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        let lo128 = _mm_loadu_si128(lo_tbl.as_ptr().cast());
        let hi128 = _mm_loadu_si128(hi_tbl.as_ptr().cast());
        (
            _mm256_broadcastsi128_si256(lo128),
            _mm256_broadcastsi128_si256(hi128),
            _mm256_set1_epi8(0x0F),
        )
    };

    let mut i = 0;
    while i + 32 <= len {
        unsafe {
            let v = _mm256_loadu_si256(src.as_ptr().add(i).cast());
            let d = _mm256_loadu_si256(dst.as_ptr().add(i).cast());
            let lo = _mm256_and_si256(v, mask_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask_0f);
            let prod =
                _mm256_xor_si256(_mm256_shuffle_epi8(lo_v, lo), _mm256_shuffle_epi8(hi_v, hi));
            _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), _mm256_xor_si256(d, prod));
        }
        i += 32;
    }
    if i < len {
        unsafe { mul_add_ssse3(&mut dst[i..len], &src[i..len], coeff) };
    }
}

#[cfg(target_arch = "aarch64")]
fn mul_add_neon_entry(dst: &mut [u8], src: &[u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `neon` is detected.
    unsafe { mul_add_neon(dst, src, coeff) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn mul_add_neon(dst: &mut [u8], src: &[u8], coeff: u8) {
    use std::arch::aarch64::*;

    let len = dst.len().min(src.len());
    if coeff == 0 || len == 0 {
        return;
    }
    if coeff == 1 {
        let mut i = 0;
        while i + 16 <= len {
            unsafe {
                let d = vld1q_u8(dst.as_ptr().add(i));
                let s = vld1q_u8(src.as_ptr().add(i));
                vst1q_u8(dst.as_mut_ptr().add(i), veorq_u8(d, s));
            }
            i += 16;
        }
        if i < len {
            mul_add_scalar(&mut dst[i..len], &src[i..len], 1);
        }
        return;
    }

    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        (
            vld1q_u8(lo_tbl.as_ptr()),
            vld1q_u8(hi_tbl.as_ptr()),
            vdupq_n_u8(0x0F),
        )
    };

    let mut i = 0;
    while i + 16 <= len {
        unsafe {
            let v = vld1q_u8(src.as_ptr().add(i));
            let d = vld1q_u8(dst.as_ptr().add(i));
            let lo = vandq_u8(v, mask_0f);
            let hi = vshrq_n_u8(v, 4);
            let prod = veorq_u8(vqtbl1q_u8(lo_v, lo), vqtbl1q_u8(hi_v, hi));
            vst1q_u8(dst.as_mut_ptr().add(i), veorq_u8(d, prod));
        }
        i += 16;
    }
    if i < len {
        mul_add_scalar(&mut dst[i..len], &src[i..len], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
fn mul_in_place_ssse3_entry(buf: &mut [u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `ssse3` is detected.
    unsafe { mul_in_place_ssse3(buf, coeff) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn mul_in_place_ssse3(buf: &mut [u8], coeff: u8) {
    use std::arch::x86_64::*;

    let len = buf.len();
    if len == 0 || coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        (
            _mm_loadu_si128(lo_tbl.as_ptr().cast()),
            _mm_loadu_si128(hi_tbl.as_ptr().cast()),
            _mm_set1_epi8(0x0F),
        )
    };
    let mut i = 0;
    while i + 16 <= len {
        unsafe {
            let v = _mm_loadu_si128(buf.as_ptr().add(i).cast());
            let lo = _mm_and_si128(v, mask_0f);
            let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
            let prod = _mm_xor_si128(_mm_shuffle_epi8(lo_v, lo), _mm_shuffle_epi8(hi_v, hi));
            _mm_storeu_si128(buf.as_mut_ptr().add(i).cast(), prod);
        }
        i += 16;
    }
    if i < len {
        mul_slice_in_place_scalar(&mut buf[i..len], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
fn mul_in_place_avx2_entry(buf: &mut [u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `avx2` is detected.
    unsafe { mul_in_place_avx2(buf, coeff) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_in_place_avx2(buf: &mut [u8], coeff: u8) {
    use std::arch::x86_64::*;

    let len = buf.len();
    if len == 0 || coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        let lo128 = _mm_loadu_si128(lo_tbl.as_ptr().cast());
        let hi128 = _mm_loadu_si128(hi_tbl.as_ptr().cast());
        (
            _mm256_broadcastsi128_si256(lo128),
            _mm256_broadcastsi128_si256(hi128),
            _mm256_set1_epi8(0x0F),
        )
    };
    let mut i = 0;
    while i + 32 <= len {
        unsafe {
            let v = _mm256_loadu_si256(buf.as_ptr().add(i).cast());
            let lo = _mm256_and_si256(v, mask_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask_0f);
            let prod =
                _mm256_xor_si256(_mm256_shuffle_epi8(lo_v, lo), _mm256_shuffle_epi8(hi_v, hi));
            _mm256_storeu_si256(buf.as_mut_ptr().add(i).cast(), prod);
        }
        i += 32;
    }
    if i < len {
        unsafe { mul_in_place_ssse3(&mut buf[i..len], coeff) };
    }
}

#[cfg(target_arch = "aarch64")]
fn mul_in_place_neon_entry(buf: &mut [u8], coeff: u8) {
    // SAFETY: Caller only selects this function pointer when `neon` is detected.
    unsafe { mul_in_place_neon(buf, coeff) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn mul_in_place_neon(buf: &mut [u8], coeff: u8) {
    use std::arch::aarch64::*;

    let len = buf.len();
    if len == 0 || coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    let t = tables();
    let lo_tbl = &t.lo_nib[usize::from(coeff)];
    let hi_tbl = &t.hi_nib[usize::from(coeff)];
    let (lo_v, hi_v, mask_0f) = unsafe {
        (
            vld1q_u8(lo_tbl.as_ptr()),
            vld1q_u8(hi_tbl.as_ptr()),
            vdupq_n_u8(0x0F),
        )
    };
    let mut i = 0;
    while i + 16 <= len {
        unsafe {
            let v = vld1q_u8(buf.as_ptr().add(i));
            let lo = vandq_u8(v, mask_0f);
            let hi = vshrq_n_u8(v, 4);
            let prod = veorq_u8(vqtbl1q_u8(lo_v, lo), vqtbl1q_u8(hi_v, hi));
            vst1q_u8(buf.as_mut_ptr().add(i), prod);
        }
        i += 16;
    }
    if i < len {
        mul_slice_in_place_scalar(&mut buf[i..len], coeff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_mul_slice_in_place_matches_scalar() {
        let mut init_full = [0u8; 1500];
        for (i, slot) in init_full.iter_mut().enumerate() {
            *slot = ((i * 97 + 29) & 0xFF) as u8;
        }
        let mut buf_scalar = vec![0u8; 1500];
        let mut buf_simd = vec![0u8; 1500];
        for &len in &[
            0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 1499, 1500,
        ] {
            for coeff in 0u8..=255 {
                buf_scalar[..len].copy_from_slice(&init_full[..len]);
                buf_simd[..len].copy_from_slice(&init_full[..len]);
                mul_slice_in_place_scalar(&mut buf_scalar[..len], coeff);
                mul_slice_in_place(&mut buf_simd[..len], coeff);
                assert_eq!(
                    buf_scalar[..len],
                    buf_simd[..len],
                    "mul_in_place mismatch at len={len}, coeff={coeff}"
                );
            }
        }
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("ssse3") {
            for coeff in 0u8..=255 {
                buf_scalar.copy_from_slice(&init_full);
                buf_simd.copy_from_slice(&init_full);
                mul_slice_in_place_scalar(&mut buf_scalar, coeff);
                mul_in_place_ssse3_entry(&mut buf_simd, coeff);
                assert_eq!(
                    buf_scalar, buf_simd,
                    "ssse3 in_place mismatch coeff={coeff}"
                );
            }
        }
    }

    #[test]
    fn gf256_field_axioms() {
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "a={a} inv={inv}");
            assert_eq!(gf_div(a, a), 1);
        }
        assert_eq!(gf_inv(0), 0);
        // Check reduction against 0x11D: 0x80 * 0x02 == 0x1D
        assert_eq!(gf_mul(0x80, 0x02), 0x1D);
    }

    #[test]
    fn simd_matches_scalar_all_lengths_and_multipliers() {
        let mut src_full = [0u8; 1500];
        let mut init_full = [0u8; 1500];
        for i in 0..1500 {
            src_full[i] = ((i * 131 + 17) & 0xFF) as u8;
            init_full[i] = ((i * 73 + 5) & 0xFF) as u8;
        }

        let simd_fn = select_mul_add_fn(SimdMode::Simd);

        // Exhaustive check on 0..=1500 bytes across representative multipliers,
        // plus exhaustive 0..=255 multipliers on boundary & full MTU lengths.
        let mut dst_scalar = vec![0u8; 1500];
        let mut dst_simd = vec![0u8; 1500];

        // 1) All 256 multipliers at key lengths including odd/unaligned & 1500B.
        for &len in &[
            0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 1024, 1499, 1500,
        ] {
            for coeff in 0u8..=255 {
                dst_scalar[..len].copy_from_slice(&init_full[..len]);
                dst_simd[..len].copy_from_slice(&init_full[..len]);
                mul_add_scalar(&mut dst_scalar[..len], &src_full[..len], coeff);
                simd_fn(&mut dst_simd[..len], &src_full[..len], coeff);
                assert_eq!(
                    dst_scalar[..len],
                    dst_simd[..len],
                    "mismatch at len={len}, coeff={coeff}"
                );
            }
        }

        // 2) Every single length 0..=1500 with rotating multipliers covering 0..=255.
        for len in 0..=1500 {
            let coeff = (len & 0xFF) as u8;
            dst_scalar[..len].copy_from_slice(&init_full[..len]);
            dst_simd[..len].copy_from_slice(&init_full[..len]);
            mul_add_scalar(&mut dst_scalar[..len], &src_full[..len], coeff);
            simd_fn(&mut dst_simd[..len], &src_full[..len], coeff);
            assert_eq!(
                dst_scalar[..len],
                dst_simd[..len],
                "mismatch at len={len}, coeff={coeff}"
            );
        }

        // Also explicitly verify SSSE3 path when available on x86_64.
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("ssse3") {
            for coeff in 0u8..=255 {
                dst_scalar.copy_from_slice(&init_full);
                dst_simd.copy_from_slice(&init_full);
                mul_add_scalar(&mut dst_scalar, &src_full, coeff);
                mul_add_ssse3_entry(&mut dst_simd, &src_full, coeff);
                assert_eq!(dst_scalar, dst_simd, "ssse3 mismatch at coeff={coeff}");
            }
        }
    }
}
