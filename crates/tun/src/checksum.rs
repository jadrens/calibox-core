//! RFC 1071 16-bit ones'-complement partial checksum with startup-resolved
//! scalar or SIMD function-pointer dispatch (zero per-packet config branching).

/// Computes the folded RFC 1071 16-bit ones'-complement partial sum (in `0..=0xFFFF`,
/// network byte order, zero-padded on the right for odd lengths) without final bitwise NOT.
pub type ChecksumFn = fn(&[u8]) -> u32;

/// Finalizes a partial sum returned by [`ChecksumFn`] into a 16-bit ones'-complement checksum.
#[inline]
pub fn finalize_checksum(partial: u32) -> u16 {
    !(fold_u32(partial) as u16)
}

#[inline]
fn fold_u32(mut sum: u32) -> u32 {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum
}

#[inline]
fn fold_u64(mut sum: u64) -> u32 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    fold_u32(sum as u32)
}

#[inline]
fn add_carry_u64(acc: u64, word: u64) -> u64 {
    let (sum, carry) = acc.overflowing_add(word);
    sum.wrapping_add(u64::from(carry))
}

#[inline]
fn sum_tail_scalar(tail: &[u8]) -> u64 {
    let mut acc = 0u64;
    let (pairs, rem) = tail.as_chunks::<2>();
    for pair in pairs {
        acc += u64::from(u16::from_be_bytes(*pair));
    }
    if let Some(&last) = rem.first() {
        acc += u64::from(u16::from_be_bytes([last, 0]));
    }
    acc
}

/// 64-bit word accumulation in safe Rust (RFC 1071 partial sum).
pub fn checksum_scalar(data: &[u8]) -> u32 {
    let mut acc = 0u64;
    let (words, tail) = data.as_chunks::<8>();
    for word in words {
        acc = add_carry_u64(acc, u64::from_be_bytes(*word));
    }
    acc = add_carry_u64(acc, sum_tail_scalar(tail));
    fold_u64(acc)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn checksum_avx2(data: &[u8]) -> u32 {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_setr_epi8, _mm256_setzero_si256,
        _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_unpackhi_epi16, _mm256_unpacklo_epi16,
    };

    let zero = _mm256_setzero_si256();
    // Byte-swap each 16-bit lane so big-endian u16 words become little-endian host u16s.
    let bswap16 = _mm256_setr_epi8(
        1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 13, 12, 15, 14, 1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10,
        13, 12, 15, 14,
    );

    let (blocks, tail) = data.as_chunks::<32>();
    let mut acc = 0u64;

    // 1024 blocks * 0xFFFF max per lane = 0x3FFF_FC00 < u32::MAX (overflow-free).
    for chunk in blocks.chunks(1024) {
        let mut sum_lo = zero;
        let mut sum_hi = zero;
        for block in chunk {
            // SAFETY: `block` is 32 bytes, valid for an unaligned 256-bit load.
            let v = unsafe { _mm256_loadu_si256(block.as_ptr().cast::<__m256i>()) };
            let swapped = _mm256_shuffle_epi8(v, bswap16);
            sum_lo = _mm256_add_epi32(sum_lo, _mm256_unpacklo_epi16(swapped, zero));
            sum_hi = _mm256_add_epi32(sum_hi, _mm256_unpackhi_epi16(swapped, zero));
        }
        let mut lanes_lo = [0u32; 8];
        let mut lanes_hi = [0u32; 8];
        // SAFETY: Both arrays are 32 bytes, valid for unaligned 256-bit stores.
        unsafe {
            _mm256_storeu_si256(lanes_lo.as_mut_ptr().cast::<__m256i>(), sum_lo);
            _mm256_storeu_si256(lanes_hi.as_mut_ptr().cast::<__m256i>(), sum_hi);
        }
        for i in 0..8 {
            acc = add_carry_u64(acc, u64::from(lanes_lo[i]) + u64::from(lanes_hi[i]));
        }
    }

    acc = add_carry_u64(acc, sum_tail_scalar(tail));
    fold_u64(acc)
}

#[cfg(target_arch = "x86_64")]
fn checksum_avx2_entry(data: &[u8]) -> u32 {
    // SAFETY: Only selected after `is_x86_feature_detected!("avx2")` succeeds.
    unsafe { checksum_avx2(data) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn checksum_sse2(data: &[u8]) -> u32 {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_loadu_si128, _mm_or_si128, _mm_setzero_si128, _mm_slli_epi16,
        _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi16, _mm_unpacklo_epi16,
    };

    let zero = _mm_setzero_si128();
    let (blocks, tail) = data.as_chunks::<16>();
    let mut acc = 0u64;

    // 1024 blocks * 0xFFFF max per lane = 0x3FFF_FC00 < u32::MAX (overflow-free).
    for chunk in blocks.chunks(1024) {
        let mut sum_lo = zero;
        let mut sum_hi = zero;
        for block in chunk {
            // SAFETY: `block` is 16 bytes, valid for an unaligned 128-bit load.
            let v = unsafe { _mm_loadu_si128(block.as_ptr().cast::<__m128i>()) };
            let swapped = _mm_or_si128(_mm_slli_epi16(v, 8), _mm_srli_epi16(v, 8));
            sum_lo = _mm_add_epi32(sum_lo, _mm_unpacklo_epi16(swapped, zero));
            sum_hi = _mm_add_epi32(sum_hi, _mm_unpackhi_epi16(swapped, zero));
        }
        let mut lanes_lo = [0u32; 4];
        let mut lanes_hi = [0u32; 4];
        // SAFETY: Both arrays are 16 bytes, valid for unaligned 128-bit stores.
        unsafe {
            _mm_storeu_si128(lanes_lo.as_mut_ptr().cast::<__m128i>(), sum_lo);
            _mm_storeu_si128(lanes_hi.as_mut_ptr().cast::<__m128i>(), sum_hi);
        }
        for i in 0..4 {
            acc = add_carry_u64(acc, u64::from(lanes_lo[i]) + u64::from(lanes_hi[i]));
        }
    }

    acc = add_carry_u64(acc, sum_tail_scalar(tail));
    fold_u64(acc)
}

#[cfg(target_arch = "x86_64")]
fn checksum_sse2_entry(data: &[u8]) -> u32 {
    // SAFETY: SSE2 is guaranteed baseline on x86_64.
    unsafe { checksum_sse2(data) }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn checksum_neon(data: &[u8]) -> u32 {
    use std::arch::aarch64::{
        vdupq_n_u32, vld1q_u8, vpadalq_u16, vreinterpretq_u16_u8, vrev16q_u8, vst1q_u32,
    };

    let (blocks, tail) = data.as_chunks::<16>();
    let mut acc = 0u64;

    // 1024 blocks * 2 * 0xFFFF = 0x7FFF_F800 < u32::MAX (overflow-free).
    for chunk in blocks.chunks(1024) {
        let mut vsum = vdupq_n_u32(0);
        for block in chunk {
            // SAFETY: `block` is 16 bytes, valid for a 128-bit NEON load.
            let v = unsafe { vld1q_u8(block.as_ptr()) };
            let words = vreinterpretq_u16_u8(vrev16q_u8(v));
            vsum = vpadalq_u16(vsum, words);
        }
        let mut lanes = [0u32; 4];
        // SAFETY: `lanes` is 16 bytes, valid for a 128-bit NEON store.
        unsafe { vst1q_u32(lanes.as_mut_ptr(), vsum) };
        for lane in lanes {
            acc = add_carry_u64(acc, u64::from(lane));
        }
    }

    acc = add_carry_u64(acc, sum_tail_scalar(tail));
    fold_u64(acc)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
fn checksum_neon_entry(data: &[u8]) -> u32 {
    // SAFETY: Only selected after `is_aarch64_feature_detected!("neon")` succeeds.
    unsafe { checksum_neon(data) }
}

/// Resolves the RFC 1071 partial checksum function pointer once at startup.
pub fn select_checksum_fn(use_simd: bool) -> ChecksumFn {
    if !use_simd {
        return checksum_scalar;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return checksum_avx2_entry;
        }
        checksum_sse2_entry
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return checksum_neon_entry;
        }
        checksum_scalar
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        checksum_scalar
    }
}

/// Convenience wrapper invoking the best available SIMD implementation (or scalar fallback).
pub fn checksum_simd(data: &[u8]) -> u32 {
    select_checksum_fn(true)(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_rfc1071(data: &[u8]) -> u32 {
        let mut sum = 0u64;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u64::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u64::from(u16::from_be_bytes([data[i], 0]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u32
    }

    #[test]
    fn checksum_simd_matches_scalar_across_lengths_0_to_1500() {
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next_byte = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        };

        let mut buf = Vec::with_capacity(1500);
        for len in 0..=1500 {
            buf.clear();
            for _ in 0..len {
                buf.push(next_byte());
            }
            let expected = reference_rfc1071(&buf);
            let scalar = checksum_scalar(&buf);
            let simd = checksum_simd(&buf);
            assert_eq!(scalar, expected, "scalar mismatch at len={len}");
            assert_eq!(simd, scalar, "simd mismatch at len={len}");
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                checksum_sse2_entry(&buf),
                scalar,
                "sse2 mismatch at len={len}"
            );
        }
    }

    #[test]
    fn checksum_handles_edge_buffers_and_rfc1071_vector() {
        // RFC 1071 Section 3 example: 00 01 f2 03 f4 f5 f6 f7 -> sum = 0xddf2.
        let rfc_vec = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum_scalar(&rfc_vec), 0xddf2);
        assert_eq!(checksum_simd(&rfc_vec), 0xddf2);
        assert_eq!(finalize_checksum(checksum_simd(&rfc_vec)), !0xddf2u16);

        // Zero-length, all-zero, and all-0xFF buffers (odd and even).
        assert_eq!(checksum_scalar(&[]), 0);
        assert_eq!(checksum_simd(&[]), 0);
        for len in [1, 2, 7, 15, 16, 31, 32, 33, 63, 64, 1500] {
            let zeros = vec![0u8; len];
            assert_eq!(checksum_scalar(&zeros), 0);
            assert_eq!(checksum_simd(&zeros), 0);

            let ones = vec![0xffu8; len];
            let expected = reference_rfc1071(&ones);
            assert_eq!(checksum_scalar(&ones), expected);
            assert_eq!(checksum_simd(&ones), expected);
        }
    }
}
