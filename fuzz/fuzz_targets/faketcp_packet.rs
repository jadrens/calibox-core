#![no_main]

use calibox_tun::checksum::{checksum_scalar, finalize_checksum, select_checksum_fn};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    calibox_adtp::fuzz::fuzz_faketcp(data);

    // Differential fuzzing: verify SIMD (AVX2/SSE2/NEON) RFC 1071 checksum matches scalar across
    // arbitrary lengths and unaligned slice offsets.
    let simd_fn = select_checksum_fn(true);
    assert_eq!(
        finalize_checksum(checksum_scalar(data)),
        finalize_checksum(simd_fn(data))
    );
    if data.len() > 3 {
        let unaligned = &data[1..data.len() - 1];
        assert_eq!(
            finalize_checksum(checksum_scalar(unaligned)),
            finalize_checksum(simd_fn(unaligned))
        );
    }
});
