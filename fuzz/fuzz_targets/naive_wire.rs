#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    calibox_naive::fuzz::fuzz_wire(data);
});
