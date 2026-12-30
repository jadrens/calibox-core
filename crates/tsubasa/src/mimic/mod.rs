// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! QUIC and TLS 1.3 mimicry carriers matching `PROTOCOL.md` §§8-9.

pub mod carrier;
pub mod clienthello;
pub mod quic;
pub mod tls;

pub use carrier::{
    AcceptOutcome, DEFAULT_DATAGRAM_SIZE, MimicAcceptor, MimicDialer, MimicError, MimicOutcome,
    PROBE_MAX_FLOWS, ProbeRelay, Shape, peek_initial_sni,
};
pub use quic::ShortHeader;
pub use tls::{
    RECORD_OVERHEAD, RecordShaper, SegAcceptor, SegClient, SegFrom, SegOffered, SegVerdict,
    TLS_SEGMENT, cut_record, tls_alert_record,
};
