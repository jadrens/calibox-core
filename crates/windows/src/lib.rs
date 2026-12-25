//! Windows-native process lookup (`iphlpapi`) and WinINET system proxy integration.
#![cfg(windows)]

pub mod process;
pub mod proxy;
pub mod service;
mod sockets;

pub use process::{SocketOwner, socket_owner};
pub use proxy::{Guard, recover_stale_system_proxy, set_recovery_dir, system_proxy};
