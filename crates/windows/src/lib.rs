//! Windows-native process lookup (`iphlpapi`), WinINET system proxy, services and the drivers
//! that `adtp-ftcp`, `tcp-congestion` and `syn-bait` use.
#![cfg(windows)]

use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt};

pub mod driver;
pub mod ftcp_driver;
mod mtu;
pub mod process;
pub mod proxy;
pub mod service;
mod sockets;
pub mod tcp_cc_driver;
pub mod windivert;

pub use mtu::{never_fragment, path_mtu};
pub use process::{SocketOwner, socket_owner};
pub use proxy::{Guard, recover_stale_system_proxy, set_recovery_dir, system_proxy};

/// Loads the driver that `adtp-ftcp` would use.
pub fn probe_ftcp_driver() -> io::Result<()> {
    let Err(windivert) = windivert::Sender::shared() else {
        return Ok(());
    };
    match ftcp_driver::open() {
        Ok(_) => {
            if windivert.kind() != io::ErrorKind::NotFound {
                tracing::warn!("adtp-ftcp uses ftcp-win.sys instead of WinDivert: {windivert}");
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(windivert),
        Err(error) => Err(io::Error::other(format!("{windivert}; {error}"))),
    }
}

/// Loads WinDivert to verify that this process can open it.
pub fn probe_windivert() -> io::Result<()> {
    windivert::Sender::shared().map(|_| ())
}

/// NUL-terminated UTF-16.
fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}
