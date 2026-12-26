//! LFP carries IP packets over a reliable stream. The server forwards them with the kernel and
//! never ends a TCP connection itself, so the round trip that a website measures with TCP is the
//! same as the one it measures with TLS.
mod config;
#[cfg(target_os = "linux")]
mod flows;
mod frame;
#[cfg(target_os = "linux")]
mod gateway;
#[cfg(target_os = "linux")]
mod inbound;
mod link;
#[cfg(any(target_os = "linux", test))]
mod nat;
#[cfg(target_os = "linux")]
mod nft;
mod outbound;
#[cfg(target_os = "linux")]
mod sysctl;
mod varint;

pub use config::{InboundConfig, OutboundConfig};
#[cfg(target_os = "linux")]
pub use flows::Buffers;
#[cfg(target_os = "linux")]
pub use inbound::Server;
pub use outbound::Outbound;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// Every client uses these addresses. The server replaces them with some of its own, so nobody
/// has to be given one. The first is set aside for this purpose by RFC 7335.
const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd6c, 0x6670, 0, 0, 0, 0, 0, 2);
const CLIENT: [IpAddr; 2] = [IpAddr::V4(CLIENT_V4), IpAddr::V6(CLIENT_V6)];
const MTU: u16 = 1500;
const HANDSHAKE: Duration = Duration::from_secs(8);
/// How long a tunnel waits for its client after the connection is lost.
const RESUME: Duration = Duration::from_secs(60);
/// What the system may hold back. The rest waits in our queue, where old packets are dropped.
const UNSENT_LIMIT: u32 = 128 * 1024;
