#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    calibox_hy2::fuzz::fuzz_wire(data);
    calibox_ss::fuzz::fuzz_wire(data);
    calibox_proxy::fuzz::fuzz_wire(data);
    if let Ok(text) = std::str::from_utf8(data) {
        calibox_link::xhttp::fuzz_url(text);
    }
});
