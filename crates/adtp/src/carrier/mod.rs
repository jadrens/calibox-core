//! Outer packet carriers (`adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic`, `adtp-ftcp`, `adtp-ftcp-tls`)
//! exposing a 100% uniform ADTP inner packet byte stream.

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) mod ftcp;
#[allow(dead_code)]
pub(crate) mod ftcp_tls;
pub mod mimic;
pub mod obfs;
pub mod quic;
#[cfg(target_os = "linux")]
pub mod raw;
mod select;
pub mod tun;
#[cfg(target_os = "linux")]
pub mod tun_nft;
#[cfg(target_os = "linux")]
mod tun_route;
pub mod udp;
#[cfg(windows)]
pub mod windows;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use calibox_transport::ftcp::FtcpMode;

use crate::config::{CarrierKind, CarrierOptions};
use crate::error::{AdtpError, Result};

/// Boxed future type for dyn-compatible `PacketCarrier`.
pub type CarrierFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Unified outer packet carrier interface (ADTP v1 §3.4).
pub trait PacketCarrier: Send + Sync {
    /// Changes when a cached payload limit needs refreshing.
    fn mtu_generation(&self) -> u64 {
        0
    }

    /// Maximum datagram payload size for this carrier (e.g. Chrome uplink cap 1250B).
    fn max_datagram_payload(&self, is_ipv6: bool) -> Option<usize> {
        let _ = is_ipv6;
        None
    }

    /// Maximum datagram payload size for this carrier towards `peer`.
    fn max_datagram_payload_for(&self, peer: SocketAddr) -> Option<usize> {
        self.max_datagram_payload(peer.is_ipv6())
    }

    /// Maximum ADTP inner packet payload size (bytes) for the given link MTU and IP family.
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize;

    /// Maximum ADTP inner packet payload size (bytes) towards `peer`.
    fn max_inner_payload_for(&self, link_mtu: usize, peer: SocketAddr) -> usize {
        self.max_inner_payload(link_mtu, peer.is_ipv6())
    }

    /// Local bound socket address (used for diagnostics and migration tests).
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Opt in to atomic sends of equal-sized packets with an optional short tail.
    fn supports_segments(&self) -> bool {
        false
    }

    /// Errors must mean no segment was sent. The engine retries via send_inner.
    fn try_send_segments(&self, _dst: SocketAddr, _data: &[u8], _segment: u16) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Like `try_send_segments`, returning how many leading segments were accepted by the OS
    /// (allowing `sendmmsg` partial batch progress without resending accepted segments).
    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        self.try_send_segments(dst, data, segment).map(|()| {
            if segment == 0 || data.is_empty() {
                0
            } else {
                data.len().div_ceil(usize::from(segment))
            }
        })
    }

    /// Non-blocking send fast path avoiding `Box::pin` future allocation when the socket is
    /// immediately writable. Returns `None` on `WouldBlock` or when unsupported.
    fn try_send_inner(&self, _dst: SocketAddr, _packet: &[u8]) -> Option<io::Result<()>> {
        None
    }

    /// Count of carrier-internal batch send errors outside `try_send_segments_count`.
    fn aux_batch_errors(&self) -> u64 {
        0
    }

    /// Size limit of packets with early data, which leave right behind a `CLIENT_HELLO` to `dst`.
    /// `None` if the carrier cannot send them.
    fn max_early_payload(&self, link_mtu: usize, dst: SocketAddr) -> Option<usize> {
        Some(self.max_inner_payload(link_mtu, dst.is_ipv6()))
    }

    /// Notify the carrier that `peer` passed ADTP packet authentication (e.g. valid
    /// `ClientHello` or authenticated short packet), allowing fallback peer tables to
    /// promote `peer` out of unauthenticated pending slots.
    fn confirm_authenticated_peer(&self, _peer: SocketAddr) {}

    /// A fresh 1-RTT packet passed authentication, replay and frame checks.
    fn confirm_data(&self, _peer: SocketAddr, _packet: &[u8]) {}

    /// Optional outer-handshake post-quantum hybrid shared secret (`[mlkem768_ss || x25519_ss]`)
    /// to mix into ADTP `SessionKeys` (`adtp-ftcp-tls`).
    fn handshake_secret(&self, _peer: SocketAddr) -> Option<[u8; 64]> {
        None
    }

    /// Notify an outer stateful carrier that the ADTP connection to `peer` is closing so it can
    /// emit any wire-level close frame (e.g. TLS 1.3 `close_notify` + `FIN|ACK`).
    fn notify_close(&self, _peer: SocketAddr) {}

    /// Stop accepting new incoming outer connections when the owning `AdtpListener` is dropped.
    fn close_listener(&self) {}

    /// Send one complete ADTP inner packet (Long/Short header + ciphertext + 16B tag).
    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()>;

    /// How many bytes of packets, plus two for each packet, `send_first` can put into the segment
    /// that opens a connection to `dst`. `None` if it cannot carry any, and nothing is gained by
    /// waiting for more packets.
    fn syn_room(&self, _dst: SocketAddr) -> Option<usize> {
        None
    }

    /// Send the packets that begin a connection. Those that fit into `syn_room` share the first
    /// segment.
    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            for packet in packets {
                self.send_inner(dst, packet).await?;
            }
            Ok(())
        })
    }

    /// Receive one complete ADTP inner packet and its source `SocketAddr`.
    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)>;

    /// Pop an already-buffered received packet from a prior `recvmmsg` batch, if any.
    fn try_recv_packet_bytes(&self) -> Option<(bytes::Bytes, SocketAddr)> {
        None
    }

    /// Receive one complete ADTP inner packet directly as `Bytes`, enabling `recvmmsg` batching.
    fn recv_packet_bytes<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (bytes::Bytes, SocketAddr)> {
        Box::pin(async move {
            let (n, src) = self.recv_inner(buf).await?;
            Ok((bytes::Bytes::copy_from_slice(&buf[..n]), src))
        })
    }
}

/// Bind a carrier with explicit server/client role and optional target peer hint.
pub async fn bind_carrier_with_context(
    kind: CarrierKind,
    bind_addr: SocketAddr,
    is_server: bool,
    peer_hint: Option<SocketAddr>,
    opts: &CarrierOptions,
) -> Result<Arc<dyn PacketCarrier>> {
    match kind {
        CarrierKind::Udp => Ok(Arc::new(
            udp::UdpCarrier::bind_with_options(bind_addr, &opts.bind).await?,
        )),
        CarrierKind::UdpQuic => {
            let udp = udp::UdpCarrier::bind_with_options(bind_addr, &opts.bind).await?;
            Ok(Arc::new(quic::QuicCarrier::new(udp, is_server, opts)?))
        }
        CarrierKind::UdpObfs => Ok(Arc::new(obfs::ObfsCarrier::new(
            udp::UdpCarrier::bind_with_options(bind_addr, &opts.bind).await?,
            opts.obfs_password.as_deref().unwrap_or_default(),
        )?)),
        CarrierKind::Ftcp => {
            select::first_working(opts.ftcp_mode.candidates(), |mode| {
                bind_ftcp(mode, false, bind_addr, is_server, peer_hint, opts)
            })
            .await
        }
        CarrierKind::FtcpTls => {
            let candidates: &[FtcpMode] =
                if is_server && opts.ftcp_mode == calibox_transport::ftcp::FtcpModes::Auto {
                    &[FtcpMode::Raw]
                } else {
                    opts.ftcp_mode.candidates()
                };
            select::first_working(candidates, |mode| {
                bind_ftcp(mode, true, bind_addr, is_server, peer_hint, opts)
            })
            .await
        }
    }
}

async fn bind_ftcp(
    mode: FtcpMode,
    tls: bool,
    bind_addr: SocketAddr,
    is_server: bool,
    peer_hint: Option<SocketAddr>,
    opts: &CarrierOptions,
) -> Result<Arc<dyn PacketCarrier>> {
    let any_interface = mode == FtcpMode::Raw || (cfg!(windows) && mode == FtcpMode::Driver);
    if !any_interface && opts.bind.interface.is_some() {
        return Err(AdtpError::Unsupported(format!(
            "interface-name does not apply to ftcp-mode {mode}"
        )));
    }
    if tls {
        if is_server {
            #[cfg(target_os = "linux")]
            if mode == FtcpMode::Raw {
                return Ok(Arc::new(
                    ftcp_tls::server_linux::FtcpTlsServerCarrier::bind(bind_addr, opts)?,
                ));
            }
            return Err(AdtpError::Unsupported(
                "adtp-ftcp-tls server is only supported on Linux with ftcp-mode: raw".into(),
            ));
        }
        return match mode {
            FtcpMode::Tun => {
                let inner =
                    tun::TunCarrier::bind_with_role(bind_addr, false, peer_hint, opts).await?;
                Ok(Arc::new(ftcp_tls::client::FtcpTlsClientCarrier::new(
                    inner, peer_hint, opts,
                )?))
            }
            #[cfg(windows)]
            FtcpMode::Driver => {
                let inner =
                    windows::WindowsCarrier::bind_with_role(bind_addr, false, peer_hint, opts)?;
                Ok(Arc::new(ftcp_tls::client::FtcpTlsClientCarrier::new(
                    inner, peer_hint, opts,
                )?))
            }
            #[cfg(not(windows))]
            FtcpMode::Driver => {
                let inner =
                    mimic::MimicCarrier::bind_with_role(bind_addr, false, peer_hint, opts).await?;
                Ok(Arc::new(ftcp_tls::client::FtcpTlsClientCarrier::new(
                    inner, peer_hint, opts,
                )?))
            }
            #[cfg(target_os = "linux")]
            FtcpMode::Raw => {
                let inner = raw::RawCarrier::bind_with_role(bind_addr, false, peer_hint, opts)?;
                Ok(Arc::new(ftcp_tls::client::FtcpTlsClientCarrier::new(
                    inner, peer_hint, opts,
                )?))
            }
            #[cfg(not(target_os = "linux"))]
            FtcpMode::Raw => Err(AdtpError::Unsupported(
                "raw Fake-TCP is only supported on Linux".into(),
            )),
        };
    }

    match mode {
        FtcpMode::Tun => Ok(Arc::new(
            tun::TunCarrier::bind_with_role(bind_addr, is_server, peer_hint, opts).await?,
        )),
        #[cfg(windows)]
        FtcpMode::Driver => Ok(Arc::new(windows::WindowsCarrier::bind_with_role(
            bind_addr, is_server, peer_hint, opts,
        )?)),
        #[cfg(not(windows))]
        FtcpMode::Driver => Ok(Arc::new(
            mimic::MimicCarrier::bind_with_role(bind_addr, is_server, peer_hint, opts).await?,
        )),
        #[cfg(target_os = "linux")]
        FtcpMode::Raw => Ok(Arc::new(raw::RawCarrier::bind_with_role(
            bind_addr, is_server, peer_hint, opts,
        )?)),
        #[cfg(not(target_os = "linux"))]
        FtcpMode::Raw => Err(AdtpError::Unsupported(
            "raw Fake-TCP is only supported on Linux".into(),
        )),
    }
}

/// Bind a server-side carrier (`is_server = true`).
pub async fn bind_carrier_for_server(
    kind: CarrierKind,
    listen_addr: SocketAddr,
    opts: &CarrierOptions,
) -> Result<Arc<dyn PacketCarrier>> {
    bind_carrier_with_context(kind, listen_addr, true, None, opts).await
}

/// Bind a client-side carrier (`is_server = false`, with `server_addr` routing hint).
pub async fn bind_carrier_for_client(
    kind: CarrierKind,
    bind_addr: SocketAddr,
    server_addr: SocketAddr,
    opts: &CarrierOptions,
) -> Result<Arc<dyn PacketCarrier>> {
    bind_carrier_with_context(kind, bind_addr, false, Some(server_addr), opts).await
}

/// Carrier binder inferring server vs client from `bind_addr`.
pub async fn bind_carrier(
    kind: CarrierKind,
    bind_addr: SocketAddr,
    opts: &CarrierOptions,
) -> Result<Arc<dyn PacketCarrier>> {
    let is_server = bind_addr.port() != 0 && bind_addr.ip().is_unspecified();
    bind_carrier_with_context(kind, bind_addr, is_server, None, opts).await
}
