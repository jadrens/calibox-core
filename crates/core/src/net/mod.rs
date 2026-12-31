//! The binary sets its egress mark once, before constructing any node.

mod bind;
mod io;
mod monitor;
mod options;
mod receive;
mod socket;
mod tcp_cc;
mod tcp_cc_config;
#[cfg(test)]
mod tests;
mod tfo;
mod tfo_config;
mod udp_batch;

/// Held by tests that connect, because one test makes new connections fail for a moment.
#[cfg(test)]
pub(crate) static PRESSURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub use bind::{
    BindOptions, HappyEyeballs, HostResolver, LookupFuture, interleave_addresses, resolve_host,
    validate_interface_name,
};
pub use io::{
    accept, accept_with, bind_udp, bind_udp_with_interface, check_capacity, connect,
    connect_addresses, connect_addresses_with_bind, connect_addresses_with_congestion,
    connect_with_tfo, connect_with_tfo_and_bind, is_transient_udp_error, listen_tcp_with_interface,
    listen_tfo, std_udp_listener_with_interface, tune_udp_socket, udp_socket, udp_socket_with_bind,
};
#[cfg(windows)]
pub(crate) use monitor::address_generation;
pub use monitor::{
    is_local_ip, network_generation, notify_network_changed, subscribe_network_changes,
};
pub use options::{Congestion, HappyEyeballsOptions, IpVersion, deserialize_congestion};
pub use receive::{receive_handle, tunnel_socket};
#[cfg(windows)]
pub use socket::effective_outbound_ifindex;
#[cfg(unix)]
pub use socket::install_protection;
pub use socket::{
    ANDROID_FWMARK_MASK, SocketTuning, android_fwmark, apply_tcp_socket_buffers,
    apply_tcp_stream_options, bind_interface, configure_socket_tuning, limit_unsent, mark,
    mark_with_bind, routing_mark, set_outbound_interface, set_routing_mark, socket_tuning,
};
#[cfg(windows)]
pub(crate) use socket::{outbound_interface_v4, outbound_interface_v6, resolve_interface_index};
#[cfg(windows)]
pub use tcp_cc::windows::set_congestion_driver;
pub use tcp_cc::{
    BRUTAL_GAIN_RANGE, BRUTAL_RATE_RANGE, BbrOverrides, BbrProfile, CcImpl, TcpCongestion,
};
pub use tcp_cc_config::TcpCongestionConfig;
pub use tfo::{Tfo, deserialize_tfo_switch};
pub use tfo_config::WithTfo;
pub use udp_batch::{UdpBatch, configure_udp_batch};
