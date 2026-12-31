// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Stripe-based no-retransmit reliable multiplexed stream layer.
//!
//! Translates `AFK-in-RL/tsubasa`'s `internal/stream` package:
//! - [`wire`]: Go LEB128 varint encoding and packet/frame codecs.
//! - [`tally`]: Idempotent receiver account (`TALLY`) and out-of-order `settled` tracking.
//! - [`stripe`]: Rateless stripe sender/receiver engine, binomial loss changepoint detector, and coverage odds.
//! - [`stream`]: [`TsubasaStream`] (`AsyncRead + AsyncWrite`), chunked `ByteQueue`, and `RangeSet`.
//! - [`datagram`]: Unreliable RFC 9221-style stream datagrams.
//! - [`conn`]: [`StreamConn`] async Tokio driver loop, flow control, pacing, and statistics.

pub mod conn;
pub mod datagram;
#[allow(clippy::module_inception)]
pub mod stream;
pub mod stripe;
pub mod tally;
pub mod wire;

pub use conn::{
    Config, MaxPacketFn, PathFn, PeerReads, PeerReadsFn, ReportingFn, ReserveFn, SendFn, Stats,
    StreamConn,
};
pub use datagram::ERR_DATAGRAM_TOO_LARGE;
pub use stream::TsubasaStream;
