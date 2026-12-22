//! Monotonic clock used by the protocol engine.
//!
//! `tokio::time::Instant` is `std::time::Instant` in production builds (`Instant::now()` is a
//! direct call). With tokio's `test-util` feature and a paused runtime it becomes a virtual
//! clock, which lets the deterministic evaluation harness (`examples/adtp_lab.rs`) run the
//! real protocol stack in simulated time with bit-reproducible results.

pub use tokio::time::Instant;
