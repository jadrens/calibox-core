//! Userspace Fake-TCP over raw sockets (`ftcp-mode: raw`).
//!
//! Same wire format as the other modes, without eBPF, a TUN device or
//! NAT. The device builds whole IP packets for a header-included raw socket and reads the
//! peer's segments from a raw TCP socket with a port filter. Three kernel objects belong to a
//! device, all of them tied to its file descriptors:
//!
//! - a bound, non-listening TCP socket that keeps the port reserved;
//! - the raw sockets of each IP family in use;
//! - an nf_tables table with one rule, dropping the RSTs the kernel would send from that port.
//!
//! Received segments have passed the host's INPUT chain like those of any TCP service.

#[cfg(test)]
mod netns_tests;
mod nft;
pub(crate) mod sock;

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;

use calibox_transport::net::BindOptions;

use crate::config::CarrierOptions;

use super::CarrierFuture;
use super::ftcp::canonical;
use super::ftcp::device::{Device, Inbound, Outbound};
use nft::{RstGuard, RstScope};
use sock::RawSockets;

pub(crate) struct RawDevice {
    // Declared first, so the rule goes away before the port is released. Both are missing if a
    // listener of the kernel owns the port.
    _rst_guard: Option<RstGuard>,
    sockets: RawSockets,
    _port: Option<OwnedFd>,
    local_addr: SocketAddr,
    /// The only destination a client may use: the filter and the RST rule cover no other.
    server: Option<SocketAddr>,
    /// Configured source address.
    source: Option<IpAddr>,
    bind: BindOptions,
}

impl RawDevice {
    pub(crate) fn open(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> io::Result<Self> {
        let bind = opts.bind.clone();
        let server = peer_hint.filter(|_| !is_server).map(canonical);
        let bind_ip = Some(bind_addr.ip().to_canonical()).filter(|ip| !ip.is_unspecified());

        // A wildcard IPv6 listener is dual-stack, as with UDP. A client needs its server's
        // family only.
        let (use_v4, use_v6) = match (server, bind_ip) {
            (Some(s), _) => (s.is_ipv4(), s.is_ipv6()),
            (None, Some(ip)) => (ip.is_ipv4(), ip.is_ipv6()),
            (None, None) => (true, bind_addr.is_ipv6()),
        };
        let source = bind_ip.or(match server {
            Some(s) if s.is_ipv4() => bind.ipv4.map(IpAddr::V4),
            Some(_) => bind.ipv6.map(IpAddr::V6),
            None => None,
        });

        let reserve = match (bind_ip, server) {
            (None, Some(s)) if s.is_ipv4() => SocketAddr::from(([0, 0, 0, 0], bind_addr.port())),
            _ => bind_addr,
        };
        let (port_fd, local_addr) = sock::reserve_port(reserve, &bind)?;
        let port = local_addr.port();

        let rst_guard = RstGuard::install(&RstScope {
            v4: use_v4,
            v6: use_v6,
            local_ip: bind_ip,
            local_port: port,
            peer: server,
        })?;
        let sockets = RawSockets::open((use_v4, use_v6), source, port, server, &bind)?;
        tracing::debug!(
            local_addr = %local_addr,
            is_server,
            mtu_v4 = sockets.mtu(false),
            mtu_v6 = sockets.mtu(true),
            "opened raw Fake-TCP device"
        );
        Ok(Self {
            _rst_guard: Some(rst_guard),
            sockets,
            _port: Some(port_fd),
            local_addr,
            server,
            source,
            bind,
        })
    }

    /// For the connections that a listener of the kernel on `local_addr` hands over.
    pub(crate) fn beside_listener(local_addr: SocketAddr, bind: &BindOptions) -> io::Result<Self> {
        let source = Some(local_addr.ip().to_canonical()).filter(|ip| !ip.is_unspecified());
        let families = match source {
            Some(ip) => (ip.is_ipv4(), ip.is_ipv6()),
            None => (true, local_addr.is_ipv6()),
        };
        Ok(Self {
            _rst_guard: None,
            sockets: RawSockets::open(families, source, local_addr.port(), None, bind)?,
            _port: None,
            local_addr,
            server: None,
            source,
            bind: bind.clone(),
        })
    }
}

impl Device for RawDevice {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn mtu(&self, v6: bool) -> u16 {
        self.sockets.mtu(v6)
    }

    fn source_to(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        if self.server.is_some_and(|s| s != dst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "a raw Fake-TCP client serves one server only",
            ));
        }
        sock::probe_route(dst, self.source, &self.bind).map(|(ip, _)| ip)
    }

    fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        self.sockets.try_send(segments)
    }

    fn writable(&self, dst: SocketAddr) -> CarrierFuture<'_, ()> {
        Box::pin(self.sockets.writable(dst))
    }

    fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()> {
        Box::pin(self.sockets.recv(queue))
    }
}
