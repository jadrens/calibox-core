//! `ftcp-win.sys` from `tools/kernel/windows/adtp-ftcp`: it turns marked UDP datagrams of the
//! claimed ports into TCP segments, and segments for these ports into datagrams.

use std::io;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_DUP_NAME};

use crate::driver::{Device, Driver, context, ioctl};

static DRIVER: Driver = Driver::new("ftcp-win.sys", "CaliboxFtcp");

const ABI_VERSION: u32 = 1;
const ADD_PORT: u32 = ioctl(0x801, 2);
const GET_STATS: u32 = ioctl(0x803, 1);
const STATS_SIZE: usize = 328;

const IPV4: u16 = 1;
const IPV6: u16 = 2;
const LOOPBACK: u16 = 4;

/// A port that belongs to the driver until this is dropped.
pub struct Claim(#[allow(dead_code)] Device);

impl Claim {
    /// Loads the driver if it is not loaded yet. The error is `NotFound` if there is no
    /// `ftcp-win.sys`.
    pub fn port(port: u16, v4: bool, v6: bool) -> io::Result<Self> {
        let device = open()?;
        let mut flags = LOOPBACK;
        flags |= if v4 { IPV4 } else { 0 };
        flags |= if v6 { IPV6 } else { 0 };
        let mut request = [0; 4];
        request[..2].copy_from_slice(&port.to_ne_bytes());
        request[2..].copy_from_slice(&flags.to_ne_bytes());
        device
            .control(ADD_PORT, &request, &mut [])
            .map_err(|error| {
                let code = error.raw_os_error().unwrap_or_default() as u32;
                if matches!(code, ERROR_ALREADY_EXISTS | ERROR_DUP_NAME) {
                    return io::ErrorKind::AddrInUse.into();
                }
                context("ftcp-win.sys refused the port", error)
            })?;
        Ok(Self(device))
    }
}

pub(crate) fn open() -> io::Result<Device> {
    DRIVER.open(|device| device.check_version(GET_STATS, STATS_SIZE, ABI_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_codes_match_cbftcp_ioctl_h() {
        assert_eq!((ADD_PORT, GET_STATS), (0x0012_a004, 0x0012_600c));
    }

    #[test]
    fn without_the_file_there_is_no_claim() {
        let error = Claim::port(40_000, true, true).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
