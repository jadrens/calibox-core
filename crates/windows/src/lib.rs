//! Windows-native process lookup (`iphlpapi`), WinINET system proxy, services and the drivers
//! that `adtp-ftcp` uses.
#![cfg(windows)]

use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::PathBuf};

pub mod ftcp_driver;
mod mtu;
pub mod process;
pub mod proxy;
pub mod service;
mod sockets;
pub mod windivert;

pub use mtu::{never_fragment, path_mtu};
pub use process::{SocketOwner, socket_owner};
pub use proxy::{Guard, recover_stale_system_proxy, set_recovery_dir, system_proxy};

/// Loads the driver that `adtp-ftcp` would use.
pub fn probe_ftcp_driver() -> io::Result<()> {
    if ftcp_driver::load() {
        return Ok(());
    }
    windivert::Sender::shared().map(drop)
}

/// The directory of the running program.
fn program_dir() -> io::Result<PathBuf> {
    let mut path = std::env::current_exe()?;
    path.pop();
    Ok(path)
}

/// NUL-terminated UTF-16.
fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}
