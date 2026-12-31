//! macOS-native `networksetup` system proxy integration and `libproc` socket ownership lookup.
#![cfg(target_os = "macos")]

pub mod process;
pub mod proxy;

pub use process::{SocketOwner, socket_owner, socket_owner_quick};
pub use proxy::{
    Guard, NetworkService, list_active_network_services, recover_stale_system_proxy,
    set_recovery_dir, system_proxy,
};
