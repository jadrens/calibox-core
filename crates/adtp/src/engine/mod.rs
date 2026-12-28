//! ADTP v1 Connection Engine:
//! - Unified 10-byte Base Header + Extension Area Handshake (`Init`, `VersionNeg`, `Retry`)
//! - Strict `cid & 1` dual-mode dispatch:
//!   - **FEC Mode (`cid & 1 == 0`, default)**: zero BBR, driven by 2D `UtilityOptimizer` + `dial ∈ [-100, 100]`,
//!     unified 3-in-1 `FEC_ACK`, `FEC_REPAIR`, `DIAL_UPDATE`, conservative stream ARQ fallback
//!   - **Retransmit Mode (`cid & 1 == 1`, explicit)**: zero FEC memory allocation, zero `T_fec_grace`,
//!     minimal `RETX_ACK`, RACK-TLP + `BBRv3` / `Copa`, rejects FEC-only frames
//! - DPLPMTUD via `PING + PADDING`
//! - `AdtpClientPool`, `AdtpListener`, `AdtpConnection`, `AdtpStream`

mod connection;
mod controller;
mod driver;
mod fec_window;
mod handshake;
mod listener;
mod liveness;
mod opening;
mod pool;
mod trace;
mod types;

pub use connection::AdtpConnection;
pub use listener::AdtpListener;
pub use pool::{AdtpClientPool, CarrierFactory};
pub use types::ConnectionStats;
