//! A Tailscale client in user space. It logs in to Tailscale or Headscale, and has its own TCP/IP
//! stack, so it needs neither a network interface nor root.
mod config;
mod control;
mod disco;
mod key;
mod map;
mod net;
mod node;
mod noise;
mod outbound;
mod relay;
mod state;
mod view;

pub use config::Config;
pub use outbound::Outbound;
