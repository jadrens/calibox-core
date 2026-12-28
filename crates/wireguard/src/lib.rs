//! WireGuard in user space: a server that feeds the TUN stack, and a client with its own
//! TCP/IP stack. Neither needs a network interface or root.
mod config;
mod dns;
mod inbound;
mod outbound;
mod stack;
mod tunnel;

pub use calibox_tun::nat;
pub use config::{InboundConfig, OutboundConfig};
pub use inbound::prepare;
pub use outbound::Outbound;
/// For other tunnels that carry IP packets.
pub use {
    dns::Names,
    outbound::{Target, connect, of_family, ping},
    stack::Stack,
};

/// Message overhead of a data packet: type, receiver, counter and tag.
const DATA_OVERHEAD: usize = 32;
/// The smallest buffer that can hold a handshake message.
const MIN_BUFFER: usize = 148;
/// How often the protocol timers run.
const TICK: std::time::Duration = std::time::Duration::from_millis(250);

/// Peers are a long way off, unlike the programs behind a TUN device, so a connection needs
/// larger buffers to be fast. They only take memory as they fill.
pub fn tcp_buffer(tun_buffer: u32) -> u32 {
    (tun_buffer * 8).clamp(256 << 10, 1 << 20)
}

fn packet_buffer(payload: usize) -> Vec<u8> {
    vec![0; (payload + DATA_OVERHEAD).max(MIN_BUFFER)]
}
