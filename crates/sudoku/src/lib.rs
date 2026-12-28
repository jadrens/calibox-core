// SPDX-License-Identifier: GPL-3.0-or-later
// Sudoku v2 (tsudoku, protocol "tsudoku/1") proxy transport for Calibox.
// Ported from github.com/SUDOKU-ASCII/tsudoku and github.com/MetaCubeX/mihomo (GPL-3.0).
// See ../THIRD-PARTY.md for upstream attribution.

pub mod codec;
pub mod config;
pub mod conn;
pub mod crypto;
pub mod handshake;
pub mod httpht;
pub mod inbound;
pub mod keys;
pub mod link;
pub mod mux;
pub mod outbound;
pub mod packet;
pub mod quic;

#[cfg(test)]
mod tests;

pub use config::{
    ClientTls, FallbackTarget, HttpMaskInbound, HttpMaskOutbound, Inbound, Proxy, TableType,
    UdpMode, User,
};
pub use inbound::{prepare, prepare_with_interface, prepare_with_sockets, serve};
pub use keys::{Credential, GeneratedKeys, PrivateKey, PublicKey, Uid, derive_keys, generate_keys};
pub use link::{LinkConfig, format_link, parse_link};
pub use outbound::Outbound;
