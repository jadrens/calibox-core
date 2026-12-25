//! What Chrome's QUIC handshake looks like on the wire, for the clients that take its shape:
//! `calibox-hy2`, which makes real handshakes with rustls and quinn, and the `adtp-udp-quic`
//! carrier of `calibox-adtp`, which writes its packets itself.

mod hello;
mod layout;

pub use hello::*;
pub use layout::initial_payloads;
