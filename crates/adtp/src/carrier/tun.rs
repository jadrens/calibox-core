//! Phantun-style Rust TUN + Conntrack NAT + 20B Fake-TCP `PacketCarrier` backend (ADTP v1 §3.1 - §3.4).
//!
//! - On Linux, automatically provisions a conflict-free point-to-point `/30` TUN subnet and installs
//!   an isolated `NFT_TABLE_F_OWNER` kernel `nf_tables` NAT table via pure-Rust Netlink (`MASQUERADE`
//!   for client, `DNAT` for server) so packets route through physical NICs with 0 kernel `TCP RST`s
//!   and 0 external `nft`/`iptables` binary dependencies.

use std::collections::VecDeque;
use std::io;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU16, Ordering};

use bytes::Bytes;
#[cfg(target_os = "linux")]
use rand::RngCore;

use crate::config::CarrierOptions;
#[cfg(target_os = "linux")]
use crate::config::TunIpCidr;
use crate::error::{AdtpError, Result};

use super::ftcp::Stack;
#[cfg(target_os = "linux")]
use super::ftcp::flow::{Endpoint, Role};
use super::ftcp::flow::{Outgoing, Segment};
use super::ftcp::segment::{next_frame, packet, parse_ip, parse_tcp};
#[cfg(target_os = "linux")]
use super::tun_nft::{TunNatMode, TunNftGuard};
#[cfg(target_os = "linux")]
use super::tun_route::{
    GlobalSysctlGuard, TunSubnetGuard, allocate_point_to_point_v4_subnet, default_nft_table_name,
    default_tun_name, effective_routing_mark, probe_snat_fallback_ip, write_sysctl_checked,
};
use super::{CarrierFuture, PacketCarrier};

#[cfg(target_os = "linux")]
static TUN_INSTANCE_SEQ: AtomicU16 = AtomicU16::new(1);

/// What came in and was not handed out yet.
struct Rx {
    buf: Vec<u8>,
    ready: VecDeque<(Bytes, SocketAddr)>,
}

/// TUN-based Fake-TCP `PacketCarrier`.
pub struct TunCarrier {
    /// Reported bound address (`bind_addr` with resolved port).
    reported_addr: SocketAddr,
    /// Virtual Fake-TCP stack endpoint inside the point-to-point TUN subnet (`.2:<port>`).
    stack_addr: SocketAddr,
    mtu: u16,
    stack: Stack,
    rx: tokio::sync::Mutex<Rx>,
    #[cfg(target_os = "linux")]
    dev: tun_rs::AsyncDevice,
    #[cfg(target_os = "linux")]
    _nft_guard: Option<TunNftGuard>,
    #[cfg(target_os = "linux")]
    _subnet_guard: Option<TunSubnetGuard>,
    #[cfg(target_os = "linux")]
    _sysctl_guard: GlobalSysctlGuard,
}

impl TunCarrier {
    pub async fn bind(bind_addr: SocketAddr, opts: &CarrierOptions) -> Result<Self> {
        let is_server = bind_addr.port() != 0 && bind_addr.ip().is_unspecified();
        Self::bind_with_role(bind_addr, is_server, None, opts).await
    }

    pub async fn bind_with_role(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            if bind_addr.is_ipv6() {
                return Err(AdtpError::Unsupported(
                    "ftcp-mode tun only supports IPv4; use raw or driver for IPv6".into(),
                ));
            }
            if let Some(cidr) = opts.tun_ip
                && cidr.addr.is_ipv6()
            {
                return Err(AdtpError::InvalidConfig(
                    "tun-ip requires an IPv4 CIDR (e.g. '100.127.250.1/30')".into(),
                ));
            }
            let snat_fallback_ip = if !is_server {
                probe_snat_fallback_ip(peer_hint, &opts.bind)
            } else {
                None
            };
            let seq_id = TUN_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let effective_port = if bind_addr.port() != 0 {
                bind_addr.port()
            } else if let Ok(probe) = std::net::TcpListener::bind((bind_addr.ip(), 0))
                && let Ok(addr) = probe.local_addr()
                && addr.port() != 0
            {
                addr.port()
            } else {
                let mut rnd = [0u8; 2];
                rand::rngs::OsRng.fill_bytes(&mut rnd);
                32_768 + (u16::from_ne_bytes(rnd) % 28_000)
            };

            let pid = std::process::id();
            let tun_name = opts
                .tun_name
                .clone()
                .unwrap_or_else(|| default_tun_name(is_server, pid, seq_id));

            let seed = effective_port ^ (pid as u16) ^ seq_id;
            let (tun_host_v4, stack_peer_v4, prefix_len, subnet_guard) =
                if let Some(pair) = opts.tun_ip.and_then(TunIpCidr::ipv4_pair) {
                    (pair.0, pair.1, pair.2, None)
                } else {
                    let guard = allocate_point_to_point_v4_subnet(seed).map_err(AdtpError::Io)?;
                    let tuple = (guard.tun_host, guard.fake_peer, guard.prefix_len);
                    (tuple.0, tuple.1, tuple.2, Some(guard))
                };

            let dev = tun_rs::DeviceBuilder::new()
                .name(&tun_name)
                .mtu(1500)
                .ipv4(tun_host_v4, prefix_len, None)
                .build_async()
                .map_err(AdtpError::Io)?;

            // Enable IPv4 forwarding, disable strict rp_filter on the dedicated TUN & all (loose mode 2),
            // and allow liberal conntrack window checks under heavy cross-border packet reordering.
            // Host-global values are restored when the last carrier needing them is dropped;
            // per-TUN values disappear together with the device.
            let mut sysctl_guard = GlobalSysctlGuard::default();
            sysctl_guard.set("/proc/sys/net/ipv4/ip_forward", "1\n");
            write_sysctl_checked(
                &format!("/proc/sys/net/ipv4/conf/{tun_name}/forwarding"),
                "1\n",
            );
            write_sysctl_checked(
                &format!("/proc/sys/net/ipv4/conf/{tun_name}/rp_filter"),
                "0\n",
            );
            if let Ok(cur_rp) = std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")
                && cur_rp.trim() == "1"
            {
                sysctl_guard.set("/proc/sys/net/ipv4/conf/all/rp_filter", "2\n");
            }

            let table_name = default_nft_table_name(is_server, pid, effective_port, seq_id);

            let routing_mark = effective_routing_mark(&opts.bind);
            let listen_ip = match bind_addr.ip() {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                _ => None,
            };
            let nat_mode = if is_server {
                TunNatMode::ServerDnat {
                    peer_ip: stack_peer_v4,
                    listen_ip,
                    listen_port: effective_port,
                    routing_mark,
                }
            } else {
                TunNatMode::ClientMasquerade {
                    peer_ip: stack_peer_v4,
                    routing_mark,
                    snat_fallback_ip,
                }
            };

            let nft_guard =
                TunNftGuard::install(&table_name, &tun_name, nat_mode).map_err(AdtpError::Io)?;

            // Once nf_nat/nf_conntrack is loaded by the NAT rule, enable liberal out-of-window acceptance
            // so cross-border paths with 180..300 packet reordering never suffer conntrack INVALID drops.
            sysctl_guard.set("/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal", "1\n");

            let stack_addr = SocketAddr::new(IpAddr::V4(stack_peer_v4), effective_port);
            let reported_addr = SocketAddr::new(bind_addr.ip(), effective_port);

            tracing::debug!(
                tun = %tun_name,
                tun_host = %tun_host_v4,
                stack_addr = %stack_addr,
                is_server,
                table = %table_name,
                "attached TUN Fake-TCP carrier with kernel nf_tables NAT"
            );

            Ok(Self {
                reported_addr,
                stack_addr,
                mtu: 1500,
                stack: stack(is_server, stack_addr.port(), 1500, opts.tfo),
                rx: rx(),
                dev,
                _nft_guard: Some(nft_guard),
                _subnet_guard: subnet_guard,
                _sysctl_guard: sysctl_guard,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bind_addr, is_server, peer_hint, opts);
            Err(AdtpError::Unsupported(
                "ftcp-mode tun is only supported on Linux".into(),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
impl TunCarrier {
    async fn device_send(&self, pkt: &[u8]) -> io::Result<()> {
        self.dev.send(pkt).await.map(drop)
    }

    async fn device_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.recv(buf).await
    }
}

#[cfg(not(target_os = "linux"))]
impl TunCarrier {
    async fn device_send(&self, _pkt: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn device_recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl TunCarrier {
    /// Send a packet, or several that shall share the SYN of a new connection.
    async fn send_packets(&self, dst: SocketAddr, mut packets: &[&[u8]]) -> io::Result<()> {
        if packets
            .iter()
            .any(|p| p.is_empty() || p.len() > usize::from(u16::MAX))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid adtp-ftcp inner packet length",
            ));
        }
        while let [first, rest @ ..] = packets {
            match self.stack.send(self.stack_addr.ip(), dst, packets) {
                Outgoing::Data(h) => self.device_send(&packet(&h, first)).await?,
                Outgoing::Syn(h, payload) => {
                    return self.device_send(&packet(&h, &payload)).await;
                }
                Outgoing::Queued => return Ok(()),
            }
            packets = rest;
        }
        Ok(())
    }
}

impl PacketCarrier for TunCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        // IPv4(20) + Fake-TCP(20) + 2B length prefix = 42; IPv6(40) + Fake-TCP(20) + 2B = 62.
        let outer = if is_ipv6 { 62 } else { 42 };
        link_mtu.min(self.mtu as usize).saturating_sub(outer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.reported_addr)
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        self.stack.peers().trust(&peer);
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move { self.send_packets(dst, &[packet]).await })
    }

    fn syn_room(&self, dst: SocketAddr) -> Option<usize> {
        self.stack.syn_room(dst)
    }

    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        Box::pin(self.send_packets(dst, packets))
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let rx = &mut *rx;
            loop {
                if let Some((inner, src)) = rx.ready.pop_front() {
                    let n = inner.len().min(buf.len());
                    buf[..n].copy_from_slice(&inner[..n]);
                    return Ok((n, src));
                }
                let n = tokio::select! {
                    received = self.device_recv(&mut rx.buf) => received?,
                    due = self.stack.due_syns() => {
                        for (h, payload) in &due {
                            let _ = self.device_send(&packet(h, payload)).await;
                        }
                        continue;
                    }
                };
                let Some((src, dst, tcp_segment)) = parse_ip(&rx.buf[..n]) else {
                    continue;
                };
                let Some(tcp) = parse_tcp(tcp_segment) else {
                    continue;
                };
                if SocketAddr::new(dst, tcp.dst_port) != self.stack_addr {
                    continue;
                }
                let src = SocketAddr::new(src, tcp.src_port);
                let mut payload = &tcp_segment[tcp.header_len..];
                let reaction = self
                    .stack
                    .on_segment(&Segment::new(src, dst, &tcp, payload));
                for (h, inner) in &reaction.segments {
                    let _ = self.device_send(&packet(h, inner)).await;
                }
                while reaction.deliver
                    && let Some((inner, rest)) = next_frame(payload)
                {
                    rx.ready.push_back((Bytes::copy_from_slice(inner), src));
                    payload = rest;
                }
            }
        })
    }
}

impl super::ftcp_tls::client::RawTcpTransport for TunCarrier {
    fn reported_local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.reported_addr)
    }

    fn tcp_local_port(&self) -> u16 {
        self.stack_addr.port()
    }

    fn route_source_ip(&self, _dst: SocketAddr) -> io::Result<std::net::IpAddr> {
        Ok(self.stack_addr.ip())
    }

    fn max_tcp_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.max_inner_payload(link_mtu, is_ipv6) + 2
    }

    fn supports_batch(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn try_send_raw_segments(
        &self,
        segments: &[(super::ftcp::segment::Header, u16, &[u8])],
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let mut sent = 0usize;
            for (h, w, payload) in segments {
                let pkt = super::ftcp::segment::packet_raw(h, *w, payload);
                loop {
                    match self.dev.try_send(&pkt) {
                        Ok(_) => {
                            sent += 1;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if sent == 0 => return Err(e),
                        Err(_) => return Ok(sent),
                    }
                }
            }
            Ok(sent)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = segments;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn send_raw_segment<'a>(
        &'a self,
        header: &'a super::ftcp::segment::Header,
        window: u16,
        payload: &'a [u8],
    ) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let pkt = super::ftcp::segment::packet_raw(header, window, payload);
            self.device_send(&pkt).await
        })
    }

    fn recv_raw_segment<'a>(&'a self) -> CarrierFuture<'a, super::ftcp_tls::client::RawTcpSegment> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            loop {
                let n = self.device_recv(&mut rx.buf).await?;
                let Some((src, dst, tcp_segment)) = parse_ip(&rx.buf[..n]) else {
                    continue;
                };
                let Some(tcp) = parse_tcp(tcp_segment) else {
                    continue;
                };
                if SocketAddr::new(dst, tcp.dst_port) != self.stack_addr {
                    continue;
                }
                let payload = Bytes::copy_from_slice(&tcp_segment[tcp.header_len..]);
                return Ok(super::ftcp_tls::client::RawTcpSegment {
                    src: SocketAddr::new(src, tcp.src_port),
                    dst_ip: dst,
                    tcp,
                    payload,
                });
            }
        })
    }
}

#[cfg(target_os = "linux")]
fn stack(is_server: bool, port: u16, mtu: u16, fast_open: bool) -> Stack {
    Stack::new(
        Endpoint {
            role: if is_server {
                Role::Server
            } else {
                Role::Client
            },
            port,
            mtu_v4: mtu,
            mtu_v6: mtu,
        },
        fast_open,
    )
}

#[cfg(target_os = "linux")]
fn rx() -> tokio::sync::Mutex<Rx> {
    tokio::sync::Mutex::new(Rx {
        buf: vec![0; 65_536],
        ready: VecDeque::with_capacity(64),
    })
}
