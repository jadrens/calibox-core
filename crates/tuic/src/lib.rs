#![deny(unsafe_code)]

//! TUIC v5 proxy protocol client (outbound) and server (inbound).
//!
//! Targets wire-level parity with `github.com/sagernet/sing-quic/tuic`:
//! - Commands: `Authenticate (0x00)`, `Connect (0x01)`, `Packet (0x02)`,
//!   `Dissociate (0x03)`, `Heartbeat (0x04)`.
//! - Auth token via TLS 1.3 `export_keying_material` with raw 16-byte UUID label
//!   and password UTF-8 bytes as context (32 bytes).
//! - All three UDP modes: `native` (QUIC datagrams with fragmentation), `quic`
//!   (unidirectional QUIC streams), and `udp-over-stream` (`sing/common/uot` v1/v2).
//! - Congestion control (`cubic`, `bbr`, `new_reno`), `zero-rtt-handshake`,
//!   pre-auth concurrent stream synchronization, and `Upstream.dialer` UDP
//!   proxy chaining.

pub mod client;
pub mod config;
pub mod protocol;
pub mod server;
pub mod tunnel;
pub mod uot;

#[cfg(test)]
mod tests;

pub use client::Outbound;
pub use config::{ClientTls, CongestionControl, Inbound, Proxy, UdpRelayMode, User};
pub use protocol::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, ATYP_NONE, AUTHENTICATE_LEN, CMD_AUTHENTICATE, CMD_CONNECT,
    CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, ERROR_AUTH_FAILED, ERROR_AUTH_TIMEOUT,
    ERROR_BAD_COMMAND, ERROR_PROTOCOL, VERSION,
};
pub use server::{prepare, prepare_with_interface, serve};
