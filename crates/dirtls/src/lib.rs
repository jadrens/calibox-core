//! VLESS with dirtls splice and automatic REALITY/Vision fallback.
#![forbid(unsafe_code)]
mod adtp_udp;
mod config;
#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod early_close_tests;
mod encryption;
#[cfg(test)]
mod encryption_tests;
mod fallback;
#[cfg(test)]
mod fallback_tests;
mod flight_recorder;
mod guard;
mod hello;
mod io;
mod mlkem_seed;
mod outbound;
mod probe;
mod proxy_protocol;
mod relay;
mod server;
mod splice;
#[cfg(test)]
mod standard_tests;
#[cfg(test)]
mod tests;
mod tls;
mod tokens;
mod transport;
#[cfg(test)]
mod upgrade_tests;
mod vision;
mod vless;
mod ws;
mod xhttp;
mod xudp;

use std::time::Duration;

pub use config::{Inbound, Proxy};
pub use outbound::Outbound;
pub use server::{BoundListener, Server};
pub use tls::{ServerTls, server_acceptor};

pub(crate) const HANDSHAKE: Duration = Duration::from_secs(8);

pub(crate) use outbound::{
    OutboundMode, RealityOutbound, StandardOutbound, VlessAdtpOutbound,
};
#[cfg(test)]
pub(crate) use probe::record;
pub(crate) use probe::{Guards, TargetTemplateCache};
pub(crate) use relay::{ActivityIo, HalfCloseActivity, join_half_close};
pub(crate) use server::{RealityServer, ServerMode, StandardServer};
