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
    lo_nib: Box<[[u8; 16]; 256]>,
    hi_nib: Box<[[u8; 16]; 256]>,
    /// 8×8 GF(2) multiplication matrices matching `internal/fec/kernel_amd64.go:84-100`
    /// for `GF2P8AFFINEQB` (row for bit `i` of product sits in byte `7 - i`).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    affine: Box<[u64; 256]>,
}

#[derive(Clone, Copy)]
enum SimdLevel {
    Scalar,
    #[cfg(target_arch = "x86_64")]
    Ssse3,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    GfniAvx2,
    #[cfg(target_arch = "x86_64")]
    GfniAvx512,
    #[cfg(target_arch = "aarch64")]
    Neon,
}

fn simd_level() -> SimdLevel {
    static LEVEL: OnceLock<SimdLevel> = OnceLock::new();
    *LEVEL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("gfni")
            {
                return SimdLevel::GfniAvx512;
            }
            if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("gfni")
            {
                return SimdLevel::GfniAvx2;
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return SimdLevel::Avx2;
            }
            if std::arch::is_x86_feature_detected!("ssse3") {
                return SimdLevel::Ssse3;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("neon") {
                return SimdLevel::Neon;
            }
        }
        SimdLevel::Scalar
    })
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
        let mut lo_nib = Box::new([[0u8; 16]; 256]);
        let mut hi_nib = Box::new([[0u8; 16]; 256]);
        let mut affine = Box::new([0u64; 256]);
        for c in 1..256 {
            let lc = log[c] as usize;
            for y in 1..256 {
                mul[c][y] = exp[lc + log[y] as usize];
            }
            for n in 0..16 {
                lo_nib[c][n] = mul[c][n];
                hi_nib[c][n] = mul[c][n << 4];
            }
            let mut m = 0u64;
            for i in 0..8u32 {
                let mut row = 0u64;
                for j in 0..8u32 {
                    if ((mul[c][1usize << j] >> i) & 1) == 1 {
                        row |= 1u64 << j;
                    }
                }
                m |= row << (8 * (7 - i));
            }
            affine[c] = m;
        }
        GfTables {
            exp,
            log,
            mul,
            lo_nib,
            hi_nib,
            affine,
        }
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
    if c == 0 || dst.is_empty() {
        return;
    }
    let src = &src[..dst.len()];
    match simd_level() {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::GfniAvx512 => unsafe { add_mul_gfni_avx512(dst, src, c) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::GfniAvx2 => unsafe { add_mul_gfni_avx2(dst, src, c) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 => unsafe { add_mul_avx2(dst, src, c) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Ssse3 => unsafe { add_mul_ssse3(dst, src, c) },
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => unsafe { add_mul_neon(dst, src, c) },
        SimdLevel::Scalar => add_mul_scalar(dst, src, c),
    }
}

fn add_mul_scalar(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 || dst.is_empty() {
        return;
    }
    let src = &src[..dst.len()];
    if c == 1 {
        let len = dst.len();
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
    let row = &gf_tables().mul[c as usize];
    let len = dst.len();
    let mut i = 0;
    while i + 4 <= len {
        dst[i] ^= row[src[i] as usize];
        dst[i + 1] ^= row[src[i + 1] as usize];
        dst[i + 2] ^= row[src[i + 2] as usize];
        dst[i + 3] ^= row[src[i + 3] as usize];
        i += 4;
    }
    while i < len {
        dst[i] ^= row[src[i] as usize];
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn add_mul_ssse3(dst: &mut [u8], src: &[u8], c: u8) {
    use std::arch::x86_64::*;

    let len = dst.len().min(src.len());
    if c == 0 || len == 0 {
        return;
    }
    if c == 1 {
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
            add_mul_scalar(&mut dst[i..len], &src[i..len], 1);
        }
        return;
    }
    let t = gf_tables();
    let lo_tbl = &t.lo_nib[usize::from(c)];
    let hi_tbl = &t.hi_nib[usize::from(c)];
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
        add_mul_scalar(&mut dst[i..len], &src[i..len], c);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn add_mul_avx2(dst: &mut [u8], src: &[u8], c: u8) {
    use std::arch::x86_64::*;

    let len = dst.len().min(src.len());
    if c == 0 || len == 0 {
        return;
    }
    if c == 1 {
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
            unsafe { add_mul_ssse3(&mut dst[i..len], &src[i..len], 1) };
        }
        return;
    }
    let t = gf_tables();
    let lo_tbl = &t.lo_nib[usize::from(c)];
    let hi_tbl = &t.hi_nib[usize::from(c)];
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
        unsafe { add_mul_ssse3(&mut dst[i..len], &src[i..len], c) };
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn add_mul_neon(dst: &mut [u8], src: &[u8], c: u8) {
    use std::arch::aarch64::*;

    let len = dst.len().min(src.len());
    if c == 0 || len == 0 {
        return;
    }
    if c == 1 {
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
            add_mul_scalar(&mut dst[i..len], &src[i..len], 1);
        }
        return;
    }
    let t = gf_tables();
    let lo_tbl = &t.lo_nib[usize::from(c)];
    let hi_tbl = &t.hi_nib[usize::from(c)];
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
        add_mul_scalar(&mut dst[i..len], &src[i..len], c);
    }
}

fn add_sum_n_scalar<const N: usize>(mut dsts: [&mut [u8]; N], src: &[u8], coeffs: [u8; N]) {
    let mul = &gf_tables().mul;
    let len = src.len();
    for (d, &c) in dsts.iter_mut().zip(coeffs.iter()) {
        if c == 0 {
            continue;
        }
        if c == 1 {
            for (dst_b, &src_b) in d[..len].iter_mut().zip(src.iter()) {
                *dst_b ^= src_b;
            }
            continue;
        }
        let row = &mul[usize::from(c)];
        for (dst_b, &src_b) in d[..len].iter_mut().zip(src.iter()) {
            *dst_b ^= row[usize::from(src_b)];
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn add_sum_n_ssse3<const N: usize>(mut dsts: [&mut [u8]; N], src: &[u8], coeffs: [u8; N]) {
    use std::arch::x86_64::*;

    let len = src.len();
    if len == 0 || coeffs.iter().all(|&c| c == 0) {
        return;
    }
    let t = gf_tables();
    let (zero, mask_0f) = (_mm_setzero_si128(), _mm_set1_epi8(0x0F));
    let mut lo_v = [zero; N];
    let mut hi_v = [zero; N];
    for ((lv, hv), &c) in lo_v.iter_mut().zip(hi_v.iter_mut()).zip(coeffs.iter()) {
        let idx = usize::from(c);
        unsafe {
            *lv = _mm_loadu_si128(t.lo_nib[idx].as_ptr().cast());
            *hv = _mm_loadu_si128(t.hi_nib[idx].as_ptr().cast());
        }
    }
    let mut i = 0;
    while i + 16 <= len {
        unsafe {
            let v = _mm_loadu_si128(src.as_ptr().add(i).cast());
            let lo = _mm_and_si128(v, mask_0f);
            let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
            for (d, (lv, hv)) in dsts.iter_mut().zip(lo_v.iter().zip(hi_v.iter())) {
                let dp = d.as_mut_ptr().add(i);
                let cur = _mm_loadu_si128(dp.cast());
                let prod = _mm_xor_si128(_mm_shuffle_epi8(*lv, lo), _mm_shuffle_epi8(*hv, hi));
                _mm_storeu_si128(dp.cast(), _mm_xor_si128(cur, prod));
            }
        }
        i += 16;
    }
    if i < len {
        let tail = &src[i..len];
        for (d, &c) in dsts.iter_mut().zip(coeffs.iter()) {
            add_mul_scalar(&mut d[i..len], tail, c);
        }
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,gfni")]
unsafe fn add_mul_gfni_avx512(dst: &mut [u8], src: &[u8], c: u8) {
    use std::arch::x86_64::*;

    let len = dst.len();
    let mat = gf_tables().affine[usize::from(c)] as i64;
    let m512 = _mm512_set1_epi64(mat);
    let mut i = 0;
    while i + 64 <= len {
        unsafe {
            let sp = src.as_ptr().add(i);
            let dp = dst.as_mut_ptr().add(i);
            let v = _mm512_loadu_si512(sp.cast());
            let cur = _mm512_loadu_si512(dp.cast());
            let prod = _mm512_gf2p8affine_epi64_epi8::<0>(v, m512);
            _mm512_storeu_si512(dp.cast(), _mm512_xor_si512(cur, prod));
        }
        i += 64;
    }
    if i + 32 <= len {
        unsafe {
            let m256 = _mm256_set1_epi64x(mat);
            let v = _mm256_loadu_si256(src.as_ptr().add(i).cast());
            let cur = _mm256_loadu_si256(dst.as_mut_ptr().add(i).cast());
            let prod = _mm256_gf2p8affine_epi64_epi8::<0>(v, m256);
            _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), _mm256_xor_si256(cur, prod));
        }
        i += 32;
    }
    if i + 16 <= len {
        unsafe {
            let m128 = _mm_set1_epi64x(mat);
            let v = _mm_loadu_si128(src.as_ptr().add(i).cast());
            let cur = _mm_loadu_si128(dst.as_mut_ptr().add(i).cast());
            let prod = _mm_gf2p8affine_epi64_epi8::<0>(v, m128);
            _mm_storeu_si128(dst.as_mut_ptr().add(i).cast(), _mm_xor_si128(cur, prod));
        }
        i += 16;
    }
    if i < len {
        add_mul_scalar(&mut dst[i..len], &src[i..len], c);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,gfni")]
unsafe fn add_mul_gfni_avx2(dst: &mut [u8], src: &[u8], c: u8) {
    use std::arch::x86_64::*;

    let len = dst.len();
    let mat = gf_tables().affine[usize::from(c)] as i64;
    let m256 = _mm256_set1_epi64x(mat);
    let mut i = 0;
    while i + 32 <= len {
        unsafe {
            let v = _mm256_loadu_si256(src.as_ptr().add(i).cast());
            let cur = _mm256_loadu_si256(dst.as_mut_ptr().add(i).cast());
            let prod = _mm256_gf2p8affine_epi64_epi8::<0>(v, m256);
            _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), _mm256_xor_si256(cur, prod));
        }
        i += 32;
    }
    if i + 16 <= len {
        unsafe {
            let m128 = _mm_set1_epi64x(mat);
            let v = _mm_loadu_si128(src.as_ptr().add(i).cast());
            let cur = _mm_loadu_si128(dst.as_mut_ptr().add(i).cast());
            let prod = _mm_gf2p8affine_epi64_epi8::<0>(v, m128);
            _mm_storeu_si128(dst.as_mut_ptr().add(i).cast(), _mm_xor_si128(cur, prod));
        }
        i += 16;
    }
    if i < len {
        add_mul_scalar(&mut dst[i..len], &src[i..len], c);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,gfni")]
unsafe fn add_sum_multi_gfni_avx512<const N: usize>(
    dsts: &mut [&mut [u8]; N],
    srcs: &[&[u8]],
    coeffs: [&[u8]; N],
) {
    use std::arch::x86_64::*;

    let len = dsts[0].len();
    let affine = &gf_tables().affine;
    let mut off = 0usize;
    // Register-resident 64B×2 = 128B tile: load dst accumulators once, stream all srcs once
    // with T0 prefetch on the next source tile, then store dst accumulators once.
    while off + 128 <= len {
        unsafe {
            let mut acc0 = [_mm512_setzero_si512(); N];
            let mut acc1 = [_mm512_setzero_si512(); N];
            for j in 0..N {
                let dp = dsts[j].as_ptr().add(off);
                acc0[j] = _mm512_loadu_si512(dp.cast());
                acc1[j] = _mm512_loadu_si512(dp.add(64).cast());
            }
            for (i, &src) in srcs.iter().enumerate() {
                if i + 1 < srcs.len() {
                    let np = srcs[i + 1].as_ptr().add(off).cast::<i8>();
                    _mm_prefetch(np, _MM_HINT_T0);
                    _mm_prefetch(np.add(64), _MM_HINT_T0);
                }
                let sp = src.as_ptr().add(off);
                let v0 = _mm512_loadu_si512(sp.cast());
                let v1 = _mm512_loadu_si512(sp.add(64).cast());
                for j in 0..N {
                    let c = coeffs[j][i];
                    if c != 0 {
                        let m = _mm512_set1_epi64(affine[usize::from(c)] as i64);
                        acc0[j] =
                            _mm512_xor_si512(acc0[j], _mm512_gf2p8affine_epi64_epi8::<0>(v0, m));
                        acc1[j] =
                            _mm512_xor_si512(acc1[j], _mm512_gf2p8affine_epi64_epi8::<0>(v1, m));
                    }
                }
            }
            for j in 0..N {
                let dp = dsts[j].as_mut_ptr().add(off);
                _mm512_storeu_si512(dp.cast(), acc0[j]);
                _mm512_storeu_si512(dp.add(64).cast(), acc1[j]);
            }
        }
        off += 128;
    }
    if off + 64 <= len {
        unsafe {
            let mut acc0 = [_mm512_setzero_si512(); N];
            for j in 0..N {
                acc0[j] = _mm512_loadu_si512(dsts[j].as_ptr().add(off).cast());
            }
            for (i, &src) in srcs.iter().enumerate() {
                if i + 1 < srcs.len() {
                    _mm_prefetch(srcs[i + 1].as_ptr().add(off).cast::<i8>(), _MM_HINT_T0);
                }
                let v0 = _mm512_loadu_si512(src.as_ptr().add(off).cast());
                for j in 0..N {
                    let c = coeffs[j][i];
                    if c != 0 {
                        let m = _mm512_set1_epi64(affine[usize::from(c)] as i64);
                        acc0[j] =
                            _mm512_xor_si512(acc0[j], _mm512_gf2p8affine_epi64_epi8::<0>(v0, m));
                    }
                }
            }
            for j in 0..N {
                _mm512_storeu_si512(dsts[j].as_mut_ptr().add(off).cast(), acc0[j]);
            }
        }
        off += 64;
    }
    if off < len {
        for (i, &src) in srcs.iter().enumerate() {
            for j in 0..N {
                let c = coeffs[j][i];
                if c != 0 {
                    unsafe {
                        add_mul_gfni_avx512(&mut dsts[j][off..len], &src[off..len], c);
                    }
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,gfni")]
unsafe fn add_sum_multi_gfni_avx2<const N: usize>(
    dsts: &mut [&mut [u8]; N],
    srcs: &[&[u8]],
    coeffs: [&[u8]; N],
) {
    use std::arch::x86_64::*;

    let len = dsts[0].len();
    let affine = &gf_tables().affine;
    let mut off = 0usize;
    // Register-resident 32B×2 = 64B tile with T0 prefetch on the next source tile.
    while off + 64 <= len {
        unsafe {
            let mut acc0 = [_mm256_setzero_si256(); N];
            let mut acc1 = [_mm256_setzero_si256(); N];
            for j in 0..N {
                let dp = dsts[j].as_ptr().add(off);
                acc0[j] = _mm256_loadu_si256(dp.cast());
                acc1[j] = _mm256_loadu_si256(dp.add(32).cast());
            }
            for (i, &src) in srcs.iter().enumerate() {
                if i + 1 < srcs.len() {
                    _mm_prefetch(srcs[i + 1].as_ptr().add(off).cast::<i8>(), _MM_HINT_T0);
                }
                let sp = src.as_ptr().add(off);
                let v0 = _mm256_loadu_si256(sp.cast());
                let v1 = _mm256_loadu_si256(sp.add(32).cast());
                for j in 0..N {
                    let c = coeffs[j][i];
                    if c != 0 {
                        let m = _mm256_set1_epi64x(affine[usize::from(c)] as i64);
                        acc0[j] =
                            _mm256_xor_si256(acc0[j], _mm256_gf2p8affine_epi64_epi8::<0>(v0, m));
                        acc1[j] =
                            _mm256_xor_si256(acc1[j], _mm256_gf2p8affine_epi64_epi8::<0>(v1, m));
                    }
                }
            }
            for j in 0..N {
                let dp = dsts[j].as_mut_ptr().add(off);
                _mm256_storeu_si256(dp.cast(), acc0[j]);
                _mm256_storeu_si256(dp.add(32).cast(), acc1[j]);
            }
        }
        off += 64;
    }
    if off < len {
        for (i, &src) in srcs.iter().enumerate() {
            for j in 0..N {
                let c = coeffs[j][i];
                if c != 0 {
                    unsafe {
                        add_mul_gfni_avx2(&mut dsts[j][off..len], &src[off..len], c);
                    }
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn add_sum_multi_avx2<const N: usize>(
    dsts: &mut [&mut [u8]; N],
    srcs: &[&[u8]],
    coeffs: [&[u8]; N],
) {
    use std::arch::x86_64::*;

    let len = dsts[0].len();
    let t = gf_tables();
    let mask_0f = _mm256_set1_epi8(0x0F);
    let mut off = 0usize;
    while off + 64 <= len {
        unsafe {
            let mut acc0 = [_mm256_setzero_si256(); N];
            let mut acc1 = [_mm256_setzero_si256(); N];
            for j in 0..N {
                let dp = dsts[j].as_ptr().add(off);
                acc0[j] = _mm256_loadu_si256(dp.cast());
                acc1[j] = _mm256_loadu_si256(dp.add(32).cast());
            }
            for (i, &src) in srcs.iter().enumerate() {
                if i + 1 < srcs.len() {
                    _mm_prefetch(srcs[i + 1].as_ptr().add(off).cast::<i8>(), _MM_HINT_T0);
                }
                let sp = src.as_ptr().add(off);
                let v0 = _mm256_loadu_si256(sp.cast());
                let v1 = _mm256_loadu_si256(sp.add(32).cast());
                let lo0 = _mm256_and_si256(v0, mask_0f);
                let hi0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask_0f);
                let lo1 = _mm256_and_si256(v1, mask_0f);
                let hi1 = _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask_0f);
                for j in 0..N {
                    let c = coeffs[j][i];
                    if c != 0 {
                        let idx = usize::from(c);
                        let lv = _mm256_broadcastsi128_si256(_mm_loadu_si128(
                            t.lo_nib[idx].as_ptr().cast(),
                        ));
                        let hv = _mm256_broadcastsi128_si256(_mm_loadu_si128(
                            t.hi_nib[idx].as_ptr().cast(),
                        ));
                        acc0[j] = _mm256_xor_si256(
                            acc0[j],
                            _mm256_xor_si256(
                                _mm256_shuffle_epi8(lv, lo0),
                                _mm256_shuffle_epi8(hv, hi0),
                            ),
                        );
                        acc1[j] = _mm256_xor_si256(
                            acc1[j],
                            _mm256_xor_si256(
                                _mm256_shuffle_epi8(lv, lo1),
                                _mm256_shuffle_epi8(hv, hi1),
                            ),
                        );
                    }
                }
            }
            for j in 0..N {
                let dp = dsts[j].as_mut_ptr().add(off);
                _mm256_storeu_si256(dp.cast(), acc0[j]);
                _mm256_storeu_si256(dp.add(32).cast(), acc1[j]);
            }
        }
        off += 64;
    }
    if off < len {
        for (i, &src) in srcs.iter().enumerate() {
            for j in 0..N {
                let c = coeffs[j][i];
                if c != 0 {
                    unsafe {
                        add_mul_avx2(&mut dsts[j][off..len], &src[off..len], c);
                    }
                }
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn add_sum_multi_neon<const N: usize>(
    dsts: &mut [&mut [u8]; N],
    srcs: &[&[u8]],
    coeffs: [&[u8]; N],
) {
    use std::arch::aarch64::*;

    let len = dsts[0].len();
    let t = gf_tables();
    let mask_0f = vdupq_n_u8(0x0F);
    let mut off = 0usize;
    while off + 32 <= len {
        unsafe {
            let mut acc0 = [vdupq_n_u8(0); N];
            let mut acc1 = [vdupq_n_u8(0); N];
            for j in 0..N {
                let dp = dsts[j].as_ptr().add(off);
                acc0[j] = vld1q_u8(dp);
                acc1[j] = vld1q_u8(dp.add(16));
            }
            for (i, &src) in srcs.iter().enumerate() {
                let sp = src.as_ptr().add(off);
                let v0 = vld1q_u8(sp);
                let v1 = vld1q_u8(sp.add(16));
                let lo0 = vandq_u8(v0, mask_0f);
                let hi0 = vshrq_n_u8(v0, 4);
                let lo1 = vandq_u8(v1, mask_0f);
                let hi1 = vshrq_n_u8(v1, 4);
                for j in 0..N {
                    let c = coeffs[j][i];
                    if c != 0 {
                        let idx = usize::from(c);
                        let lv = vld1q_u8(t.lo_nib[idx].as_ptr());
                        let hv = vld1q_u8(t.hi_nib[idx].as_ptr());
                        acc0[j] =
                            veorq_u8(acc0[j], veorq_u8(vqtbl1q_u8(lv, lo0), vqtbl1q_u8(hv, hi0)));
                        acc1[j] =
                            veorq_u8(acc1[j], veorq_u8(vqtbl1q_u8(lv, lo1), vqtbl1q_u8(hv, hi1)));
                    }
                }
            }
            for j in 0..N {
                let dp = dsts[j].as_mut_ptr().add(off);
                vst1q_u8(dp, acc0[j]);
                vst1q_u8(dp.add(16), acc1[j]);
            }
        }
        off += 32;
    }
    if off < len {
        for (i, &src) in srcs.iter().enumerate() {
            for j in 0..N {
                let c = coeffs[j][i];
                if c != 0 {
                    unsafe {
                        add_mul_neon(&mut dsts[j][off..len], &src[off..len], c);
                    }
                }
            }
        }
    }
}

fn add_sum_n_dispatch<const N: usize>(
    dsts: &mut [&mut [u8]; N],
    srcs: &[&[u8]],
    coeffs: [&[u8]; N],
) {
    if srcs.is_empty() || dsts[0].is_empty() {
        return;
    }
    match simd_level() {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::GfniAvx512 => unsafe { add_sum_multi_gfni_avx512(dsts, srcs, coeffs) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::GfniAvx2 => unsafe { add_sum_multi_gfni_avx2(dsts, srcs, coeffs) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 => unsafe { add_sum_multi_avx2(dsts, srcs, coeffs) },
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Ssse3 => {
            let len = dsts[0].len();
            for (i, &src) in srcs.iter().enumerate() {
                let cs = std::array::from_fn::<u8, N, _>(|j| coeffs[j][i]);
                if cs.iter().any(|&c| c != 0) {
                    let slices = dsts.each_mut().map(|d| &mut d[..len]);
                    unsafe { add_sum_n_ssse3(slices, &src[..len], cs) };
                }
            }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => unsafe { add_sum_multi_neon(dsts, srcs, coeffs) },
        SimdLevel::Scalar => {
            let len = dsts[0].len();
            for (i, &src) in srcs.iter().enumerate() {
                let cs = std::array::from_fn::<u8, N, _>(|j| coeffs[j][i]);
                if cs.iter().any(|&c| c != 0) {
                    let slices = dsts.each_mut().map(|d| &mut d[..len]);
                    add_sum_n_scalar(slices, &src[..len], cs);
                }
            }
        }
    }
}

/// Public alias for the register-resident fused multi-source accumulator [`add_sum`].
#[inline]
pub fn add_sum_multi(dsts: &mut [&mut [u8]], srcs: &[&[u8]], coeffs: &[&[u8]]) {
    add_sum(dsts, srcs, coeffs);
}

/// Computes `dsts[j] ^= coeffs[j][i] * srcs[i]` over GF(2^8), updating up to 4
/// destinations per register-resident pass over `srcs`.
pub fn add_sum(dsts: &mut [&mut [u8]], srcs: &[&[u8]], coeffs: &[&[u8]]) {
    if dsts.is_empty() || srcs.is_empty() {
        return;
    }
    let mut base = 0usize;
    while base < dsts.len() {
        let count = (dsts.len() - base).min(4);
        match count {
            4 => {
                let (d0, rest) = dsts[base..base + 4].split_first_mut().unwrap();
                let (d1, rest) = rest.split_first_mut().unwrap();
                let (d2, rest) = rest.split_first_mut().unwrap();
                let d3 = &mut rest[0];
                let len = d0.len();
                let mut arr = [
                    &mut d0[..len],
                    &mut d1[..len],
                    &mut d2[..len],
                    &mut d3[..len],
                ];
                add_sum_n_dispatch(
                    &mut arr,
                    srcs,
                    [
                        coeffs[base],
                        coeffs[base + 1],
                        coeffs[base + 2],
                        coeffs[base + 3],
                    ],
                );
            }
            3 => {
                let (d0, rest) = dsts[base..base + 3].split_first_mut().unwrap();
                let (d1, rest) = rest.split_first_mut().unwrap();
                let d2 = &mut rest[0];
                let len = d0.len();
                let mut arr = [&mut d0[..len], &mut d1[..len], &mut d2[..len]];
                add_sum_n_dispatch(
                    &mut arr,
                    srcs,
                    [coeffs[base], coeffs[base + 1], coeffs[base + 2]],
                );
            }
            2 => {
                let (d0, rest) = dsts[base..base + 2].split_first_mut().unwrap();
                let d1 = &mut rest[0];
                let len = d0.len();
                let mut arr = [&mut d0[..len], &mut d1[..len]];
                add_sum_n_dispatch(&mut arr, srcs, [coeffs[base], coeffs[base + 1]]);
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

/// Encodes `sources` into `n_repairs` rateless repair symbols starting at index 0
/// using splitmix64 coefficients (`fill_coeffs_mixed`, matching `internal/fec/block.go`).
pub fn encode_symbols(sources: &[&[u8]], n_repairs: usize) -> Vec<Repair> {
    let owned: Vec<Vec<u8>> = sources.iter().map(|s| s.to_vec()).collect();
    Block::new(owned).repairs(0, n_repairs)
}

/// Encodes `sources` into `n_repairs` rateless repair symbols starting at index 0
/// using xorshift coefficients (`fill_coeffs_xorshift`, matching `fec.Encoder` with
/// `Mixed = false` used by `link/pq.go`).
pub fn encode_symbols_xorshift(sources: &[&[u8]], n_repairs: usize) -> Vec<Repair> {
    if sources.is_empty() || n_repairs == 0 {
        return Vec::new();
    }
    let k = sources.len();
    let e = symbol_size(sources);
    let mut padded = vec![0u8; k * e];
    for (i, &src) in sources.iter().enumerate() {
        let off = i * e;
        let len_bytes = (src.len() as u16).to_be_bytes();
        padded[off..off + SYM_LEN_HDR].copy_from_slice(&len_bytes);
        padded[off + SYM_LEN_HDR..off + SYM_LEN_HDR + src.len()].copy_from_slice(src);
    }
    let src_slices: Vec<&[u8]> = (0..k).map(|i| &padded[i * e..(i + 1) * e]).collect();
    let mut coded_bufs: Vec<Vec<u8>> = (0..n_repairs).map(|_| vec![0u8; e]).collect();
    let mut seeds = Vec::with_capacity(n_repairs);
    let mut coeffs_bufs: Vec<Vec<u8>> = (0..n_repairs).map(|_| vec![0u8; k]).collect();
    for (r, coeff_buf) in coeffs_bufs.iter_mut().enumerate() {
        let seed = repair_seed(0, r);
        fill_coeffs_xorshift(coeff_buf, seed);
        seeds.push(seed);
    }
    let coeff_refs: Vec<&[u8]> = coeffs_bufs.iter().map(|c| c.as_slice()).collect();
    let mut dst_refs: Vec<&mut [u8]> = coded_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
    add_sum(&mut dst_refs, &src_slices, &coeff_refs);
    seeds
        .into_iter()
        .zip(coded_bufs)
        .map(|(seed, coded)| Repair { seed, coded })
        .collect()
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
        let mut dst_refs: Vec<&mut [u8]> =
            coded_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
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
    rebuild_with_mode(have, repairs, e, true)
}

/// Same as [`rebuild`], using xorshift coefficients (`Mixed = false` in Go `internal/fec`).
pub fn rebuild_xorshift(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
) -> Option<Vec<(usize, Vec<u8>)>> {
    rebuild_with_mode(have, repairs, e, false)
}

fn rebuild_with_mode(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
    mixed: bool,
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
        if mixed {
            fill_coeffs_mixed(&mut c, rp.seed);
        } else {
            fill_coeffs_xorshift(&mut c, rp.seed);
        }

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
                assert_eq!(
                    payload, src[idx],
                    "mismatch at idx {idx} (loss {loss_pct}%)"
                );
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

    #[test]
    fn simd_add_mul_and_add_sum_match_scalar() {
        let max_len = 4096 + 37;
        let src_full = make_payload(101, max_len + 16);
        let init_full = make_payload(202, max_len + 16);

        // Unaligned, short, odd, boundary, and large (>4096B) lengths.
        let lengths = [
            0usize, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 91, 255, 1024, 1499, 4096,
            4097, 4133,
        ];
        let offsets = [0usize, 1, 3, 7];

        for &len in &lengths {
            for &off in &offsets {
                let src = &src_full[off..off + len];
                for coeff in [0u8, 1, 2, 0x1d, 0x53, 0x80, 0xfe, 0xff] {
                    let mut dst_simd = init_full[off..off + len].to_vec();
                    let mut dst_scalar = dst_simd.clone();
                    add_mul(&mut dst_simd, src, coeff);
                    add_mul_scalar(&mut dst_scalar, src, coeff);
                    assert_eq!(
                        dst_simd, dst_scalar,
                        "add_mul mismatch at len={len}, off={off}, coeff={coeff}"
                    );
                }
            }
        }

        // Check every coeff 0..=255 on odd/unaligned 127B and large 4109B slices.
        for &len in &[127usize, 4109] {
            let src = &src_full[1..1 + len];
            for coeff in 0u8..=255 {
                let mut dst_simd = init_full[3..3 + len].to_vec();
                let mut dst_scalar = dst_simd.clone();
                add_mul(&mut dst_simd, src, coeff);
                add_mul_scalar(&mut dst_scalar, src, coeff);
                assert_eq!(dst_simd, dst_scalar, "add_mul coeff={coeff} len={len}");
            }
        }

        // Verify explicit SSSE3 and GFNI paths when available on x86_64.
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("ssse3") {
                let len = 4109usize;
                let src = &src_full[1..1 + len];
                for coeff in 0u8..=255 {
                    let mut dst_ssse3 = init_full[3..3 + len].to_vec();
                    let mut dst_scalar = dst_ssse3.clone();
                    unsafe { add_mul_ssse3(&mut dst_ssse3, src, coeff) };
                    add_mul_scalar(&mut dst_scalar, src, coeff);
                    assert_eq!(dst_ssse3, dst_scalar, "ssse3 add_mul coeff={coeff}");
                }
            }
            if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("gfni")
            {
                let len = 4109usize;
                let src = &src_full[1..1 + len];
                for coeff in 0u8..=255 {
                    let mut dst_gfni = init_full[3..3 + len].to_vec();
                    let mut dst_scalar = dst_gfni.clone();
                    unsafe { add_mul_gfni_avx2(&mut dst_gfni, src, coeff) };
                    add_mul_scalar(&mut dst_scalar, src, coeff);
                    assert_eq!(dst_gfni, dst_scalar, "gfni-avx2 add_mul coeff={coeff}");
                }
            }
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("gfni")
            {
                let len = 4109usize;
                let src = &src_full[1..1 + len];
                for coeff in 0u8..=255 {
                    let mut dst_gfni = init_full[3..3 + len].to_vec();
                    let mut dst_scalar = dst_gfni.clone();
                    unsafe { add_mul_gfni_avx512(&mut dst_gfni, src, coeff) };
                    add_mul_scalar(&mut dst_scalar, src, coeff);
                    assert_eq!(dst_gfni, dst_scalar, "gfni-avx512 add_mul coeff={coeff}");
                }
            }
        }

        // Verify multi-dest add_sum across 1, 2, 3, 4, 6 destinations (exercises 4+2 split too).
        let srcs_owned: Vec<Vec<u8>> = (0..5).map(|i| make_payload(300 + i, max_len + 8)).collect();
        for &n_dst in &[1usize, 2, 3, 4, 6] {
            for &len in &[0usize, 1, 15, 16, 17, 31, 32, 33, 91, 4096, 4111] {
                let coeffs_owned: Vec<Vec<u8>> = (0..n_dst)
                    .map(|j| {
                        (0..srcs_owned.len())
                            .map(|i| {
                                if (i + j) % 7 == 0 {
                                    0
                                } else if (i + j) % 5 == 0 {
                                    1
                                } else {
                                    ((j * 37 + i * 91 + 13) & 0xFF) as u8
                                }
                            })
                            .collect()
                    })
                    .collect();
                let src_refs: Vec<&[u8]> = srcs_owned.iter().map(|s| &s[1..1 + len]).collect();
                let coeff_refs: Vec<&[u8]> = coeffs_owned.iter().map(|c| c.as_slice()).collect();

                let mut simd_bufs: Vec<Vec<u8>> =
                    (0..n_dst).map(|j| make_payload(400 + j, len)).collect();
                let mut scalar_bufs = simd_bufs.clone();

                let mut simd_dst_refs: Vec<&mut [u8]> =
                    simd_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
                add_sum(&mut simd_dst_refs, &src_refs, &coeff_refs);

                let mul = &gf_tables().mul;
                for (j, buf) in scalar_bufs.iter_mut().enumerate() {
                    for (i, &src) in src_refs.iter().enumerate() {
                        let c = coeff_refs[j][i];
                        if c == 0 {
                            continue;
                        }
                        let row = &mul[usize::from(c)];
                        for (db, &sb) in buf.iter_mut().zip(src.iter()) {
                            *db ^= row[usize::from(sb)];
                        }
                    }
                }
                assert_eq!(
                    simd_bufs, scalar_bufs,
                    "add_sum mismatch at n_dst={n_dst}, len={len}"
                );
            }
        }
    }

    #[test]
    fn gfni_affine_matrix_matches_gf_mul_all_pairs() {
        let t = gf_tables();
        for c in 0..256usize {
            let mat = t.affine[c];
            for x in 0..256usize {
                let mut out = 0u8;
                for i in 0..8u32 {
                    let row = ((mat >> (8 * (7 - i))) & 0xFF) as u8;
                    let parity = (row & (x as u8)).count_ones() & 1;
                    out |= (parity as u8) << i;
                }
                assert_eq!(
                    out, t.mul[c][x],
                    "GFNI affine matrix mismatch for c={c}, x={x}"
                );
            }
        }
    }
}
