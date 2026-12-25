//! `tcp-cc-win.sys` from `tools/kernel/windows/tcp-cc`: BBR and Brutal for TCP connections of our
//! choice. `calibox-transport` tells it which.

use std::io;

use crate::driver::{Device, Driver, ioctl};

static DRIVER: Driver = Driver::new("tcp-cc-win.sys", "CaliboxCc");

const ABI_VERSION: u32 = 1;
const GET_STATS: u32 = ioctl(0x807, 0);
const RELEASE_FLOWS: u32 = ioctl(0x809, 0);
/// Enough for `struct cbcc_win_stats`.
const STATS_SIZE: usize = 4096;

/// Loads the driver if it is not loaded yet. The error is `NotFound` if there is no
/// `tcp-cc-win.sys`.
pub fn open() -> io::Result<Device> {
    DRIVER.open(|device| device.check_version(GET_STATS, STATS_SIZE, ABI_VERSION))
}

/// Unloads the driver. It would keep a timer of 1 ms running, which costs power.
pub fn stop() -> io::Result<()> {
    // It holds data that Windows takes for delivered, so let it send that first.
    if let Ok(device) = DRIVER.device() {
        device.control(RELEASE_FLOWS, &[], &mut [])?;
    }
    DRIVER.stop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_codes_match_cbcc_win_ioctl_h() {
        assert_eq!((GET_STATS, RELEASE_FLOWS), (0x0012_201c, 0x0012_2024));
    }
}
