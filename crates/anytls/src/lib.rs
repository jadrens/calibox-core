#![deny(unsafe_code)]

//! AnyTLS proxy protocol implementation (v1 + v2) matching `sagernet/sing-anytls` and `sing-box`.

pub mod config;
pub mod frame;
pub mod inbound;
pub mod outbound;
pub mod padding;
pub mod session;
pub mod tls;
pub mod uot;

pub use config::{FallbackTarget, Inbound, Proxy, User};
pub use inbound::{
    FIRST_READ_TIMEOUT, prepare, prepare_with_interface, prepare_with_listener, serve,
};
pub use outbound::Outbound;
pub use padding::{CHECK_MARK, DEFAULT_PADDING_SCHEME, PaddingFactory, SharedPadding};

#[cfg(test)]
mod tests;
