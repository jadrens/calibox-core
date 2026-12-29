//! Phantun-style Rust TUN + Conntrack NAT + 20B Fake-TCP [`Device`] (ADTP v1 §3.1 - §3.4).
//!
//! - Automatically provisions a conflict-free point-to-point `/30` TUN subnet and installs
//!   an isolated `NFT_TABLE_F_OWNER` kernel `nf_tables` NAT table via pure-Rust Netlink (`MASQUERADE`
//!   for client, `DNAT` for server) so packets route through physical NICs with 0 kernel `TCP RST`s
//!   and 0 external `nft`/`iptables` binary dependencies.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};

use bytes::Bytes;
use rand::RngCore;

use crate::config::{CarrierOptions, TunIpCidr};
use crate::error::{AdtpError, Result};

use super::CarrierFuture;
use super::ftcp::device::{Device, Inbound, Outbound, in_batches};
use super::ftcp::segment::{append_packet, parse_ip, parse_tcp};
use super::tun_nft::{TunNatMode, TunNftGuard};
use super::tun_route::{
    GlobalSysctlGuard, TunSubnetGuard, allocate_point_to_point_v4_subnet, default_nft_table_name,
    default_tun_name, effective_routing_mark, probe_snat_fallback_ip, write_sysctl_checked,
};

static TUN_INSTANCE_SEQ: AtomicU16 = AtomicU16::new(1);
const MTU: u16 = 1500;
/// Packets taken from the device in one go.
const BATCH: usize = 32;

pub(crate) struct TunDevice {
    /// Reported bound address (`bind_addr` with resolved port).
    reported_addr: SocketAddr,
    /// Virtual Fake-TCP stack endpoint inside the point-to-point TUN subnet (`.2:<port>`).
    stack_addr: SocketAddr,
    buf: Mutex<Vec<u8>>,
    dev: tun_rs::AsyncDevice,
    _nft_guard: TunNftGuard,
    _subnet_guard: Option<TunSubnetGuard>,
    _sysctl_guard: GlobalSysctlGuard,
}

impl TunDevice {
    pub(crate) fn open(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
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
            .mtu(MTU)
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
            "opened TUN Fake-TCP device with kernel nf_tables NAT"
        );

        Ok(Self {
            reported_addr,
            stack_addr,
            buf: Mutex::new(vec![0; 65_536]),
            dev,
            _nft_guard: nft_guard,
            _subnet_guard: subnet_guard,
            _sysctl_guard: sysctl_guard,
        })
    }

    fn try_recv(&self, queue: &mut VecDeque<Inbound>) -> io::Result<()> {
        let mut buf = self.buf.lock().unwrap();
        for taken in 0..BATCH {
            let n = match self.dev.try_recv(&mut buf) {
                Ok(n) => n,
                Err(e) if taken == 0 => return Err(e),
                // An error that is not over comes back with the next call.
                Err(_) => break,
            };
            if let Some((src, dst_ip, segment)) = parse_ip(&buf[..n])
                && let Some(tcp) = parse_tcp(segment)
                && SocketAddr::new(dst_ip, tcp.dst_port) == self.stack_addr
            {
                queue.push_back(Inbound {
                    src: SocketAddr::new(src, tcp.src_port),
                    dst_ip,
                    payload: Bytes::copy_from_slice(&segment[tcp.header_len..]),
                    tcp: Some(tcp),
                });
            }
        }
        Ok(())
    }
}

impl Device for TunDevice {
    fn local_addr(&self) -> SocketAddr {
        self.reported_addr
    }

    fn mtu(&self, _v6: bool) -> u16 {
        MTU
    }

    fn source_to(&self, _dst: SocketAddr) -> io::Result<IpAddr> {
        Ok(self.stack_addr.ip())
    }

    fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        let mut packet = Vec::new();
        in_batches(segments, 1, |segment| {
            packet.clear();
            append_packet(&mut packet, &segment[0]);
            self.dev.try_send(&packet).map(|_| 1)
        })
    }

    fn writable(&self, _dst: SocketAddr) -> CarrierFuture<'_, ()> {
        Box::pin(self.dev.writable())
    }

    fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            loop {
                self.dev.readable().await?;
                match self.try_recv(queue) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    done => return done,
                }
            }
        })
    }
}
