//! Files next to the program that get to run with all rights: drivers, and a DLL.
//!
//! calibox runs as administrator when it loads them, but its directory may be open to others. So
//! it only loads files that it knows by their hash, and keeps them open until they are loaded, so
//! that nobody can replace them in between.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{
        ERROR_DRIVER_BLOCKED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_IMAGE_HASH, ERROR_PATH_NOT_FOUND,
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_EXISTS, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING,
    },
    System::{
        IO::DeviceIoControl,
        Services::{
            ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW,
            OpenSCManagerW, OpenServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
            SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE, SERVICE_START,
            SERVICE_STATUS, SERVICE_STOP, StartServiceW,
        },
    },
};

use crate::wide;

/// Authenticode hashes of our own drivers, from `tools/kernel/windows/update-hashes.py`.
const OWN_DRIVERS: &str = include_str!("../../../tools/kernel/windows/drivers.sha256");
/// Far more than any of these files has.
const MAX_SIZE: u64 = 8 << 20;

/// The directory of the running program.
fn program_dir() -> io::Result<PathBuf> {
    let mut path = std::env::current_exe()?;
    path.pop();
    Ok(path)
}

/// What a file has to be.
#[derive(Clone, Copy)]
pub enum Known {
    /// The SHA-256 of the whole file.
    File(&'static str),
    /// One of [`OWN_DRIVERS`]. Whoever builds them signs them, which changes the file but not this
    /// hash.
    OwnDriver,
}

/// A file with the expected content. Nobody can change, rename or delete it while this exists.
pub struct Trusted {
    pub path: PathBuf,
    _file: File,
}

/// Opens `name` in the directory of the program. The error is `NotFound` if there is none.
pub fn trusted(name: &str, known: Known) -> io::Result<Trusted> {
    trusted_in(&program_dir()?, name, known)
}

/// Opens `name` in `dir` and checks it against `known`.
pub fn trusted_in(dir: &Path, name: &str, known: Known) -> io::Result<Trusted> {
    let path = dir.join(name);
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                error.kind(),
                format!("{name} is missing in {}", dir.display()),
            ),
            _ => context(&format!("opening {name} failed"), error),
        })?;
    let mut data = Vec::new();
    file.by_ref().take(MAX_SIZE).read_to_end(&mut data)?;
    file.rewind()?;
    let accepted = match known {
        Known::File(hash) => hex(Sha256::digest(&data)) == hash,
        Known::OwnDriver => authenticode(&data).is_some_and(|hash| is_own_driver(name, &hash)),
    };
    if !accepted {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{name} is not the file that this version of calibox-core knows, so it is not loaded"
            ),
        ));
    }
    // Load what was checked, wherever links in the path lead by then.
    let path = final_path(&file)?;
    Ok(Trusted { path, _file: file })
}

fn is_own_driver(name: &str, hash: &str) -> bool {
    let known = OWN_DRIVERS.lines().filter_map(|line| line.split_once("  "));
    known
        .into_iter()
        .any(|(known, file)| file == name && known == hash)
}

fn hex(hash: impl AsRef<[u8]>) -> String {
    hash.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The hash that a signature covers: all of a PE file but its checksum and the signature itself.
fn authenticode(data: &[u8]) -> Option<String> {
    let u32_at = |at: usize| {
        let bytes = data.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
    };
    let optional = u32_at(0x3c)?.checked_add(24)?;
    let is_32_bit = data.get(optional..optional.checked_add(2)?)? == [0x0b, 0x01];
    let checksum = optional + 64;
    let certificates = optional + if is_32_bit { 128 } else { 144 };
    let end = match (u32_at(certificates)?, u32_at(certificates + 4)?) {
        (_, 0) => data.len(),
        // Nothing may follow the signature, as the hash would not cover it.
        (start, size) if start.checked_add(size)? == data.len() => start,
        _ => return None,
    };
    let rest = data.get(certificates + 8..end)?;
    let mut hash = Sha256::new();
    hash.update(&data[..checksum]);
    hash.update(&data[checksum + 4..certificates]);
    hash.update(rest);
    hash.update(&[0; 8][..end.next_multiple_of(8) - end]);
    Some(hex(hash.finalize()))
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    // SAFETY: the handle is open, and `buf` is writable for the length given here.
    let len = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
    } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    let path = std::ffi::OsString::from_wide(&buf[..len]);
    // The service manager wants `C:\...` instead of `\\?\C:\...`.
    match path.to_str().and_then(|path| path.strip_prefix(r"\\?\")) {
        Some(plain) if plain.as_bytes().get(1) == Some(&b':') => Ok(plain.into()),
        _ => Ok(path.into()),
    }
}

/// One of our own drivers.
pub(crate) struct Driver {
    pub(crate) file: &'static str,
    pub(crate) service: &'static str,
    /// Set when it could not be loaded, which only changes when somebody does something about it.
    /// Each attempt may take a second.
    refused: AtomicBool,
}

impl Driver {
    pub(crate) const fn new(file: &'static str, service: &'static str) -> Self {
        Self {
            file,
            service,
            refused: AtomicBool::new(false),
        }
    }

    /// Opens the driver, and loads it before if necessary. `check` looks at whether it is the
    /// right version. The error is `NotFound` if there is no such file.
    pub(crate) fn open(&self, check: impl FnOnce(&Device) -> io::Result<()>) -> io::Result<Device> {
        if self.refused.load(Ordering::Relaxed) {
            return Err(io::Error::other(format!(
                "{} was refused before",
                self.file
            )));
        }
        let opened = self.load_and_open().and_then(|device| {
            check(&device)
                .map_err(|error| context(&format!("{} does not fit", self.file), error))?;
            Ok(device)
        });
        if let Err(error) = &opened
            && error.kind() != io::ErrorKind::NotFound
        {
            self.refused.store(true, Ordering::Relaxed);
        }
        opened
    }

    fn load_and_open(&self) -> io::Result<Device> {
        let trusted = trusted(self.file, Known::OwnDriver)?;
        let device = match self.device() {
            Err(error) if is_absent(&error) => {
                self.start(&trusted.path)?;
                self.device()
            }
            opened => opened,
        };
        device.map_err(|error| {
            // `NotFound` would mean that there is no such file.
            io::Error::other(format!("opening {} failed: {error}", self.file))
        })
    }

    pub(crate) fn device(&self) -> io::Result<Device> {
        // Not `\\.\`, where a user can put links of their own.
        let path = wide(format!(r"\\?\GLOBALROOT\Device\{}", self.service).as_ref());
        // SAFETY: `path` is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle is open, and nobody else owns it.
        Ok(Device(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    /// Registers the driver in `path` and loads it.
    fn start(&self, path: &Path) -> io::Result<()> {
        let (name, path) = (wide(self.service.as_ref()), wide(path.as_os_str()));
        let null = std::ptr::null();
        let access = SERVICE_START | SERVICE_CHANGE_CONFIG;
        let failed = |error| context(&format!("loading {} failed", self.file), error);
        // SAFETY: all strings are NUL-terminated and outlive the calls.
        let started = unsafe {
            let manager =
                manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE).map_err(failed)?;
            let created = Scm::new(CreateServiceW(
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
                    let service =
                        Scm::new(OpenServiceW(manager.0, name.as_ptr(), access)).map_err(failed)?;
                    // It may still point to another file, which nobody has checked.
                    let changed = ChangeServiceConfigW(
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
                    if changed == 0 {
                        return Err(failed(io::Error::last_os_error()));
                    }
                    service
                }
                other => other.map_err(failed)?,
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
            code @ (ERROR_INVALID_IMAGE_HASH | ERROR_DRIVER_BLOCKED) => {
                Err(io::Error::other(format!(
                    "Windows does not accept the signature of {} (error {code})",
                    self.file
                )))
            }
            _ => Err(failed(error)),
        }
    }

    /// Unloads the driver, once the last handle to it is closed.
    pub(crate) fn stop(&self) -> io::Result<()> {
        let name = wide(self.service.as_ref());
        let mut status = SERVICE_STATUS::default();
        // SAFETY: `name` is NUL-terminated, and `status` is writable.
        let stopped = unsafe {
            let manager = manager(SC_MANAGER_CONNECT)?;
            let service = Scm::new(OpenServiceW(manager.0, name.as_ptr(), SERVICE_STOP))?;
            ControlService(service.0, SERVICE_CONTROL_STOP, &mut status)
        };
        if stopped == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// An open driver.
#[derive(Debug)]
pub struct Device(OwnedHandle);

impl Device {
    pub fn control(&self, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<()> {
        let mut returned = 0;
        // SAFETY: both buffers are valid for the lengths given here.
        let done = unsafe {
            DeviceIoControl(
                self.0.as_raw_handle(),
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

    /// Both drivers answer their request for statistics with their version first.
    pub(crate) fn check_version(&self, code: u32, size: usize, expected: u32) -> io::Result<()> {
        let mut stats = vec![0; size];
        self.control(code, &[], &mut stats)?;
        let version = u32::from_ne_bytes([stats[0], stats[1], stats[2], stats[3]]);
        if version != expected {
            return Err(io::Error::other(format!(
                "it speaks version {version}, {expected} is needed"
            )));
        }
        Ok(())
    }

    pub fn into_handle(self) -> OwnedHandle {
        self.0
    }
}

/// `CTL_CODE(FILE_DEVICE_NETWORK, function, METHOD_BUFFERED, access)`
pub(crate) const fn ioctl(function: u32, access: u32) -> u32 {
    (0x12 << 16) | (access << 14) | (function << 2)
}

struct Scm(SC_HANDLE);

impl Scm {
    fn new(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: the handle is open.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> io::Result<Scm> {
    // SAFETY: null stands for this computer and its database.
    Scm::new(unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) })
}

pub(crate) fn context(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

fn is_absent(error: &io::Error) -> bool {
    let code = error.raw_os_error().unwrap_or_default() as u32;
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parts of a 64-bit PE file that [`authenticode`] looks at.
    fn pe(body: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut data = vec![0; 0x40 + 24 + 240];
        data[0x3c] = 0x40;
        data[0x40 + 24..][..2].copy_from_slice(&[0x0b, 0x02]);
        data.extend_from_slice(body);
        if !signature.is_empty() {
            data.resize(data.len().next_multiple_of(8), 0);
            let (start, size) = (data.len() as u32, signature.len() as u32);
            let entry = 0x40 + 24 + 144;
            data[entry..][..4].copy_from_slice(&start.to_le_bytes());
            data[entry + 4..][..4].copy_from_slice(&size.to_le_bytes());
            data[0x40 + 24 + 64] = 77;
            data.extend_from_slice(signature);
        }
        data
    }

    #[test]
    fn signing_keeps_the_hash_and_changes_do_not() {
        let plain = authenticode(&pe(b"driver", b"")).unwrap();
        let signed = pe(b"driver", b"signature");
        assert_eq!(authenticode(&signed).unwrap(), plain);
        assert_ne!(authenticode(&pe(b"drivel", b"signature")).unwrap(), plain);

        let mut longer = signed;
        longer.push(0);
        assert_eq!(authenticode(&longer), None);
        for junk in [&b""[..], b"MZ", &[0xff; 200]] {
            assert_eq!(authenticode(junk), None);
        }
    }

    #[test]
    fn both_drivers_have_a_hash() {
        for file in ["ftcp-win.sys", "tcp-cc-win.sys"] {
            let line = OWN_DRIVERS.lines().find(|line| line.ends_with(file));
            let hash = line.and_then(|line| line.split_once("  ")).unwrap().0;
            assert!(hash.len() == 64 && is_own_driver(file, hash));
            assert!(!is_own_driver("other.sys", hash));
        }
    }

    #[test]
    fn only_known_files_are_opened_and_stay_as_they_are() {
        let dir = std::env::temp_dir().join(format!("calibox-trusted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let known = Known::File("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
        let error = |known| trusted_in(&dir, "a.dll", known).err().unwrap().kind();
        assert_eq!(error(known), io::ErrorKind::NotFound);

        let path = dir.join("a.dll");
        std::fs::write(&path, "hello").unwrap();
        assert_eq!(error(Known::OwnDriver), io::ErrorKind::InvalidData);
        let open = trusted_in(&dir, "a.dll", known).unwrap();
        assert!(!open.path.to_str().unwrap().starts_with(r"\\?\"));
        assert!(std::fs::write(&path, "other").is_err());
        assert!(std::fs::rename(&path, dir.join("b.dll")).is_err());
        assert!(std::fs::rename(&dir, dir.with_extension("moved")).is_err());
        drop(open);
        std::fs::write(&path, "other").unwrap();
        assert_eq!(error(known), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
