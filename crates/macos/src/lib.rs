//! macOS-native `networksetup` system proxy integration and `libproc` socket ownership lookup.

#[cfg(any(target_os = "macos", test))]
pub mod process;
#[cfg(any(target_os = "macos", test))]
pub mod proxy;

#[cfg(target_os = "macos")]
pub use process::{SocketOwner, socket_owner, socket_owner_quick};
#[cfg(target_os = "macos")]
pub use proxy::{
    Guard, NetworkService, list_active_network_services, recover_stale_system_proxy,
    set_recovery_dir, system_proxy,
};
