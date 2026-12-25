//! `ftcp-win.sys` from `tools/kernel/windows/adtp-ftcp`: it turns marked UDP datagrams of the
//! claimed ports into TCP segments, and segments for these ports into datagrams.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_DRIVER_BLOCKED, ERROR_FILE_NOT_FOUND,
        ERROR_INVALID_IMAGE_HASH, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_EXISTS,
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{CreateFileW, OPEN_EXISTING},
    System::{
        IO::DeviceIoControl,
        Services::{
            ChangeServiceConfigW, CloseServiceHandle, CreateServiceW, OpenSCManagerW, OpenServiceW,
            SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_CHANGE_CONFIG,
            SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE,
            SERVICE_START, StartServiceW,
        },
    },
};

use crate::{program_dir, wide};

const FILE: &str = "ftcp-win.sys";
const SERVICE: &str = "CaliboxFtcp";
const DEVICE: &str = r"\\.\CaliboxFtcp";

const ABI_VERSION: u32 = 1;
const ADD_PORT: u32 = ioctl(0x801, 2);
const GET_STATS: u32 = ioctl(0x803, 1);
const STATS_SIZE: usize = 328;

const IPV4: u16 = 1;
const IPV6: u16 = 2;
const LOOPBACK: u16 = 4;

/// `CTL_CODE(FILE_DEVICE_NETWORK, function, METHOD_BUFFERED, access)`
const fn ioctl(function: u32, access: u32) -> u32 {
    (0x12 << 16) | (access << 14) | (function << 2)
}

/// Set when Windows did not load the driver, which only changes when somebody does something about
/// it. Each attempt takes a second.
static REFUSED: AtomicBool = AtomicBool::new(false);

/// Loads the driver. `false` if there is no usable `ftcp-win.sys` next to the program.
pub fn load() -> bool {
    matches!(connect(), Ok(Some(_)))
}

/// A port that belongs to the driver until this is dropped.
pub struct Claim(HANDLE);

// SAFETY: the handle is only kept open and closed.
unsafe impl Send for Claim {}
unsafe impl Sync for Claim {}

impl Claim {
    /// `None` if there is no usable `ftcp-win.sys` next to the program. Loads the driver if it is not
    /// loaded yet.
    pub fn port(port: u16, v4: bool, v6: bool) -> io::Result<Option<Self>> {
        let Some(claim) = connect()? else {
            return Ok(None);
        };
        let mut flags = LOOPBACK;
        flags |= if v4 { IPV4 } else { 0 };
        flags |= if v6 { IPV6 } else { 0 };
        let mut request = [0; 4];
        request[..2].copy_from_slice(&port.to_ne_bytes());
        request[2..].copy_from_slice(&flags.to_ne_bytes());
        claim
            .control(ADD_PORT, &request, &mut [])
            .map_err(|error| {
                if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
                    return io::ErrorKind::AddrInUse.into();
                }
                context("ftcp-win.sys refused the port", error)
            })?;
        Ok(Some(claim))
    }

    fn check_version(&self) -> io::Result<()> {
        let mut stats = [0; STATS_SIZE];
        self.control(GET_STATS, &[], &mut stats)
            .map_err(|error| context("ftcp-win.sys does not answer", error))?;
        let version = u32::from_ne_bytes([stats[0], stats[1], stats[2], stats[3]]);
        if version != ABI_VERSION {
            return Err(io::Error::other(format!(
                "ftcp-win.sys speaks version {version}, {ABI_VERSION} is needed"
            )));
        }
        Ok(())
    }

    fn control(&self, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<()> {
        let mut returned = 0;
        // SAFETY: both buffers are valid for the lengths given here.
        let done = unsafe {
            DeviceIoControl(
                self.0,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        // SAFETY: the handle is open. The driver gives the port back when it is closed.
        unsafe { CloseHandle(self.0) };
    }
}

fn context(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

fn connect() -> io::Result<Option<Claim>> {
    let path = program_dir()?.join(FILE);
    if REFUSED.load(Ordering::Relaxed) || !path.is_file() {
        return Ok(None);
    }
    match open_or_start(&path) {
        Ok(claim) => Ok(Some(claim)),
        Err(error) => {
            if !REFUSED.swap(true, Ordering::Relaxed) {
                tracing::warn!("cannot use ftcp-win.sys, trying WinDivert: {error}");
            }
            Ok(None)
        }
    }
}

fn open_or_start(path: &Path) -> io::Result<Claim> {
    let claim = match open_device() {
        Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
            start(path)?;
            open_device()
        }
        opened => opened,
    }
    .map_err(|error| context("opening ftcp-win.sys failed", error))?;
    claim.check_version()?;
    Ok(claim)
}

fn open_device() -> io::Result<Claim> {
    let path = wide(DEVICE.as_ref());
    // SAFETY: `path` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Claim(handle))
}

struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: the handle is open.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn scm(handle: SC_HANDLE) -> io::Result<Scm> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Scm(handle))
}

/// Registers the driver in `path` and loads it. It stays loaded until the system restarts or
/// somebody stops the service.
fn start(path: &Path) -> io::Result<()> {
    let (name, path) = (wide(SERVICE.as_ref()), wide(path.as_os_str()));
    let null = std::ptr::null();
    // SAFETY: all strings are NUL-terminated and outlive the calls.
    let started = unsafe {
        let manager = scm(OpenSCManagerW(
            null,
            null,
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        ))
        .map_err(|error| context("loading ftcp-win.sys failed", error))?;
        let access = SERVICE_START | SERVICE_CHANGE_CONFIG;
        let created = scm(CreateServiceW(
            manager.0,
            name.as_ptr(),
            name.as_ptr(),
            access,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            path.as_ptr(),
            null,
            std::ptr::null_mut(),
            null,
            null,
            null,
        ));
        let service = match created {
            Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) => {
                let service = scm(OpenServiceW(manager.0, name.as_ptr(), access))?;
                // The program may have moved since.
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    path.as_ptr(),
                    null,
                    std::ptr::null_mut(),
                    null,
                    null,
                    null,
                    null,
                );
                service
            }
            other => other?,
        };
        match StartServiceW(service.0, 0, null.cast()) {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    };
    let Err(error) = started else {
        return Ok(());
    };
    match error.raw_os_error().unwrap_or_default() as u32 {
        ERROR_SERVICE_ALREADY_RUNNING => Ok(()),
        code @ (ERROR_INVALID_IMAGE_HASH | ERROR_DRIVER_BLOCKED) => Err(io::Error::other(format!(
            "Windows does not accept the signature of ftcp-win.sys (error {code})"
        ))),
        _ => Err(context("loading ftcp-win.sys failed", error)),
    }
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
        assert!(Claim::port(40_000, true, true).unwrap().is_none());
    }
}
