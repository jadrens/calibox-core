#![doc = include_str!("../README.md")]
#![cfg(any(target_os = "linux", target_os = "android"))]

mod process;
#[cfg(target_os = "linux")]
mod proxy;

pub use process::{SocketOwner, android_package_for_uid, process, socket_owner};
#[cfg(target_os = "linux")]
pub use proxy::{Guard, system_proxy};
