// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Userspace FakeTCP carrier for `calibox-tsubasa` (`PROTOCOL.md` §9).
//!
//! - `wire` and `conn` are portable and syscall-free (IPv4/IPv6 + TCP packet codec,
//!   checksums, SYN options, SYN HMAC token, and the per-connection [`Endpoint`] state machine).
//! - `linux` implements client + server over `SOCK_RAW`/`IPPROTO_TCP` with kernel TCP
//!   listener takeover (`TCP_SAVE_SYN`, `SO_ATTACH_FILTER`, `TCP_REPAIR`) and zero host
//!   firewall rules.
//! - `windows` implements the x86_64 client via `calibox_windows::windivert` (enforcing
//!   SHA-256 verification of `WinDivert.dll` and `WinDivert64.sys`).

pub mod conn;
pub mod wire;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
mod other;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub use conn::{Endpoint, KernelHandover, syn_isn, syn_key, syn_token};
#[cfg(target_os = "linux")]
pub use linux::{ClientConn, ServerListener};
#[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
pub use other::{ClientConn, ServerListener};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use windows::{ClientConn, ServerListener};

/// Hand-off closure yielding the kernel's accepted [`TcpStream`] (with all bytes from byte 0
/// intact in its receive buffer) and a cleanup guard once a connection is confirmed to be a stranger's.
pub type GiveFn = Box<dyn FnOnce() -> Option<(TcpStream, Box<dyn FnOnce() + Send>)> + Send>;

/// Callback invoked when an inbound TCP connection has not authenticated after `100ms` or
/// immediately upon failing authentication (`SegNotOurs` / `FIN`).
pub type DoubtHandler = Arc<dyn Fn(CancellationToken, SocketAddr, GiveFn) + Send + Sync>;

/// Unmaps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) so IPv4 and IPv6 families stay distinct.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}
