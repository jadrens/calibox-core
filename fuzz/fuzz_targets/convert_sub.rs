#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    if let Ok(text) = std::str::from_utf8(data) {
        calibox_convert::fuzz::fuzz_convert(text);
        calibox_route::fuzz::fuzz_rule(text);
    }
});
