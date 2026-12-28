// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Stub FakeTCP implementation for platforms without raw-socket / WinDivert FakeTCP support.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use calibox_transport::net::BindOptions;

use super::DoubtHandler;

pub struct ClientConn {
    _priv: (),
}

impl ClientConn {
    pub async fn connect(
        _remote: SocketAddr,
        _bind: &BindOptions,
        _isn: u32,
        _timeout: Duration,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp client is only supported on Linux and Windows x86_64",
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        unreachable!()
    }

    pub fn syn_rtt(&self) -> Duration {
        unreachable!()
    }

    pub fn route_mtu(&self) -> Option<usize> {
        unreachable!()
    }

    pub fn ahead(&self) -> bool {
        unreachable!()
    }

    pub fn send_datagram(&self, _pkt: &[u8]) -> io::Result<()> {
        unreachable!()
    }

    pub fn send_batch(&self, _pkts: &[&[u8]], _joined: bool) -> io::Result<()> {
        unreachable!()
    }

    pub fn say(&self, _slices: &[Vec<u8>]) -> io::Result<()> {
        unreachable!()
    }

    pub fn again(&self, _slices: &[Vec<u8>]) -> io::Result<()> {
        unreachable!()
    }

    pub fn arrived(&self) {}

    pub async fn recv_datagram(&self, _buf: &mut [u8]) -> io::Result<usize> {
        unreachable!()
    }
}

pub struct ServerListener {
    _priv: (),
}

impl ServerListener {
    pub fn bind(
        _listen_ip: IpAddr,
        _ports: &[u16],
        _interface: Option<&str>,
        _on_doubt: Option<DoubtHandler>,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub fn peer_segment(&self, _peer: SocketAddr) -> Option<usize> {
        unreachable!()
    }

    pub fn mine(&self, _peer: SocketAddr) {}

    pub fn strange(&self, _peer: SocketAddr) {}

    pub fn end_alert(&self, _peer: SocketAddr, _alert: &[u8]) {}

    pub fn close_peer(&self, _peer: SocketAddr) {}

    pub fn say(&self, _slices: &[Vec<u8>], _to: SocketAddr) -> io::Result<()> {
        unreachable!()
    }

    pub fn again(&self, _slices: &[Vec<u8>], _to: SocketAddr) -> io::Result<()> {
        unreachable!()
    }

    pub fn send_to(&self, _pkt: &[u8], _to: SocketAddr) -> io::Result<()> {
        unreachable!()
    }

    pub fn send_batch_to(&self, _pkts: &[&[u8]], _to: SocketAddr, _joined: bool) -> io::Result<()> {
        unreachable!()
    }

    pub async fn recv_from(
        &self,
        _buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, isize, usize)> {
        unreachable!()
    }
}
