// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! QUIC mimicry carrier for `look: quic` matching `PROTOCOL.md` §8.

pub mod carrier;
pub mod clienthello;
pub mod quic;

pub use carrier::{
    AcceptOutcome, DEFAULT_DATAGRAM_SIZE, MimicAcceptor, MimicDialer, MimicError, MimicOutcome,
    ProbeRelay, Shape,
};
pub use quic::ShortHeader;
