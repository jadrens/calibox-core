//! Native internal `mimic` eBPF Fake-TCP `PacketCarrier` backend.
//!
//! Architecture:
//! - Embeds compiled architecture-independent BPF ELF (`bpf/adtp_mimic.o`) directly into the binary.
//! - Patches the bound UDP port into the BPF `.text` `LD_IMM64` constant in memory and loads
//!   `tc/egress`, `tc/ingress`, and best-effort pre-GRO `xdp` directly via Linux `SYS_bpf`
//!   (`BPF_PROG_LOAD` + `BPF_LINK_CREATE` `BPF_TCX_EGRESS`/`BPF_TCX_INGRESS`/`BPF_XDP`), holding
//!   kernel `OwnedFd` links so normal `Drop` and even `SIGKILL` leave zero orphan hooks.
//!   Includes automatic fallback to `tc filter replace ... bpf da` on pre-6.6 Linux kernels.
//! - Disables kernel TX UDP `CHECKSUM_PARTIAL` (`SO_NO_CHECK` / `UDP_NO_CHECK6_TX` + `RX`) so NIC
//!   hardware never writes at UDP `csum_offset = 6` (`tcph.seq`), while `tc/egress` overwrites
//!   `[8B udphdr + 12B mimic_hdr]` -> `20B tcphdr` (or `32B` on `SYN` / `SYN+ACK`) in place with
//!   zero `bpf_skb_adjust_room` and exact RFC 793 / RFC 8200 TCP checksums.
//! - Performs full non-blocking 3-way TCP handshake (`SYN` -> `SYN+ACK` -> `PSH|ACK` piggybacking
//!   initial `CLIENT_HELLO`) to traverse stateful NAT / carrier firewalls with zero kernel `RST`s,
//!   and prefixes inner ADTP packets with `[u16 be_len]` to survive GRO segment coalescing without
//!   head-of-line blocking.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use bytes::Bytes;
#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(target_os = "linux")]
use tokio::net::UdpSocket;

use crate::config::{CarrierOptions, EbpfObject};
use crate::error::{AdtpError, Result};

use super::tun::{
    DEFAULT_WSCALE_SHIFT, FakeTcpPeerState, FakeTcpPhase, build_handshake_tcp_options,
};
#[cfg(target_os = "linux")]
use super::tun::{MAX_FAKETCP_PEERS, admit_faketcp_peer};
use super::{CarrierFuture, PacketCarrier};

#[cfg(target_os = "linux")]
const MIMIC_BPF_ELF: &[u8] = include_bytes!("../../bpf/adtp_mimic.o");

#[cfg(target_os = "linux")]
const SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_PENDING_HANDSHAKE_PKTS: usize = 32;
#[cfg(target_os = "linux")]
const BARE_ACK_THRESHOLD_BYTES: usize = 32 * 1024;

#[cfg(target_os = "linux")]
const TCP_FLAG_SYN: u8 = 0x02;
#[cfg(target_os = "linux")]
const TCP_FLAG_RST: u8 = 0x04;
#[cfg(target_os = "linux")]
const TCP_FLAG_PSH: u8 = 0x08;
#[cfg(target_os = "linux")]
const TCP_FLAG_ACK: u8 = 0x10;

// Linux UAPI BPF constants (architecture-neutral except SYS_bpf number from libc).
#[cfg(target_os = "linux")]
const BPF_PROG_LOAD: libc::c_long = 5;
#[cfg(target_os = "linux")]
const BPF_LINK_CREATE: libc::c_long = 28;
#[cfg(target_os = "linux")]
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
#[cfg(target_os = "linux")]
const BPF_PROG_TYPE_XDP: u32 = 6;
#[cfg(target_os = "linux")]
const BPF_XDP: u32 = 37;
#[cfg(target_os = "linux")]
const BPF_TCX_INGRESS: u32 = 46;
#[cfg(target_os = "linux")]
const BPF_TCX_EGRESS: u32 = 47;

// Socket options for disabling UDP TX/RX checksum offload (`CHECKSUM_PARTIAL`).
#[cfg(target_os = "linux")]
const UDP_NO_CHECK6_TX: libc::c_int = 101;
#[cfg(target_os = "linux")]
const UDP_NO_CHECK6_RX: libc::c_int = 102;

#[cfg(target_os = "linux")]
struct MimicPeerEntry {
    state: FakeTcpPeerState,
    pending_tx: VecDeque<Bytes>,
    unacked_rx_bytes: usize,
}

#[cfg(target_os = "linux")]
impl MimicPeerEntry {
    fn new_client() -> Self {
        Self {
            state: FakeTcpPeerState::new_client(),
            pending_tx: VecDeque::with_capacity(4),
            unacked_rx_bytes: 0,
        }
    }

    fn new_server_from_syn(client_isn: u32) -> Self {
        Self {
            state: FakeTcpPeerState::new_server_from_syn(client_isn),
            pending_tx: VecDeque::new(),
            unacked_rx_bytes: 0,
        }
    }
}

#[cfg(target_os = "linux")]
enum BpfAttachment {
    /// Linux 6.6+ `OwnedFd` BPF links (TCX egress + TCX ingress + optional pre-GRO XDP).
    /// Kernel automatically detaches on FD close / process exit (`SIGKILL`-proof).
    TcxLinks { _fds: Vec<OwnedFd> },
    /// Legacy Linux 5.10..6.5 `tc filter` fallback.
    LegacyTc {
        iface: String,
        prio: u32,
        temp_obj: PathBuf,
    },
}

#[cfg(target_os = "linux")]
impl Drop for BpfAttachment {
    fn drop(&mut self) {
        if let Self::LegacyTc {
            iface,
            prio,
            temp_obj,
        } = self
        {
            let prio_s = prio.to_string();
            let _ = std::process::Command::new("tc")
                .args(["filter", "del", "dev", iface, "egress", "prio", &prio_s])
                .output();
            let _ = std::process::Command::new("tc")
                .args(["filter", "del", "dev", iface, "ingress", "prio", &prio_s])
                .output();
            let _ = std::fs::remove_file(&temp_obj);
        }
    }
}

#[cfg(target_os = "linux")]
struct RawUdpFallbackPeers {
    authenticated: HashMap<SocketAddr, u64>,
    pending: HashMap<SocketAddr, u64>,
    tick: u64,
    cap: usize,
}

#[cfg(target_os = "linux")]
impl RawUdpFallbackPeers {
    fn new(cap: usize) -> Self {
        Self {
            authenticated: HashMap::new(),
            pending: HashMap::new(),
            tick: 0,
            cap,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn contains(&self, addr: &SocketAddr) -> bool {
        self.authenticated.contains_key(addr) || self.pending.contains_key(addr)
    }

    fn record_pending(&mut self, addr: SocketAddr) {
        let t = self.next_tick();
        if let Some(slot) = self.authenticated.get_mut(&addr) {
            *slot = t;
            return;
        }
        if let Some(slot) = self.pending.get_mut(&addr) {
            *slot = t;
            return;
        }
        if self.cap == 0 {
            return;
        }
        if self.pending.len() >= self.cap
            && let Some(&oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k)
        {
            self.pending.remove(&oldest);
        }
        self.pending.insert(addr, t);
    }

    fn confirm(&mut self, addr: SocketAddr) -> bool {
        let t = self.next_tick();
        if let Some(slot) = self.authenticated.get_mut(&addr) {
            *slot = t;
            self.pending.remove(&addr);
            return true;
        }
        if self.pending.remove(&addr).is_none() || self.cap == 0 {
            return false;
        }
        if self.authenticated.len() >= self.cap
            && let Some(&oldest) = self
                .authenticated
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k)
        {
            self.authenticated.remove(&oldest);
        }
        self.authenticated.insert(addr, t);
        true
    }

    fn remove(&mut self, addr: &SocketAddr) {
        self.authenticated.remove(addr);
        self.pending.remove(addr);
    }
}

/// Native in-kernel eBPF Mimic Fake-TCP `PacketCarrier`.
pub struct MimicCarrier {
    #[cfg(target_os = "linux")]
    socket: UdpSocket,
    #[cfg(target_os = "linux")]
    local_addr: SocketAddr,
    #[cfg(target_os = "linux")]
    iface: String,
    #[cfg(target_os = "linux")]
    iface_mtu: u16,
    #[cfg(target_os = "linux")]
    peers: Mutex<HashMap<SocketAddr, MimicPeerEntry>>,
    #[cfg(target_os = "linux")]
    allow_udp_fallback: bool,
    #[cfg(target_os = "linux")]
    raw_udp_peers: Mutex<RawUdpFallbackPeers>,
    #[cfg(target_os = "linux")]
    ready_rx: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    #[cfg(target_os = "linux")]
    rx_scratch: tokio::sync::Mutex<Vec<u8>>,
    #[cfg(target_os = "linux")]
    _attachment: BpfAttachment,
}

impl MimicCarrier {
    pub fn elf_file_is_mimic_compatible(path: &std::path::Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Ok(bytes) = std::fs::read(path) else {
                return false;
            };
            let Ok(eg) = extract_elf_section(&bytes, "tc/egress") else {
                return false;
            };
            let Ok(ing) = extract_elf_section(&bytes, "tc/ingress") else {
                return false;
            };
            count_port_patch_sites(eg) == 1 && count_port_patch_sites(ing) == 1
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            false
        }
    }

    pub async fn bind(
        bind_addr: SocketAddr,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        Self::bind_with_role(bind_addr, false, peer_hint, opts).await
    }

    pub async fn bind_with_role(
        bind_addr: SocketAddr,
        is_server: bool,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let domain = if bind_addr.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            };
            let sock =
                Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(AdtpError::Io)?;
            sock.set_nonblocking(true).map_err(AdtpError::Io)?;
            let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
            let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
            if bind_addr.is_ipv6() {
                let _ = sock.set_only_v6(false);
            }
            let mark = opts
                .bind
                .routing_mark
                .filter(|&m| m != 0)
                .unwrap_or_else(calibox_transport::net::routing_mark);
            if mark != 0 {
                let _ = sock.set_mark(mark);
            }
            let iface = resolve_mimic_interface(bind_addr, peer_hint, opts)?;
            let iface_mtu = std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .map(|m| m.clamp(1280, u16::MAX as u32) as u16)
                .unwrap_or(1500);
            if opts.driver_iface.is_some() && iface != "lo" {
                let _ = sock.bind_device(Some(iface.as_bytes()));
            }
            disable_udp_checksum_offload(sock.as_raw_fd(), bind_addr.is_ipv6())?;
            enable_pmtudisc_probe(sock.as_raw_fd(), bind_addr.is_ipv6());

            sock.bind(&bind_addr.into()).map_err(AdtpError::Io)?;
            let std_sock: std::net::UdpSocket = sock.into();
            let local_addr = std_sock.local_addr().map_err(AdtpError::Io)?;
            let local_port = local_addr.port();
            let socket = UdpSocket::from_std(std_sock).map_err(AdtpError::Io)?;

            let attachment = attach_mimic_bpf(&iface, local_port, &opts.ebpf_object)?;

            tracing::info!(
                iface = %iface,
                iface_mtu = iface_mtu,
                local_addr = %local_addr,
                "attached native mimic eBPF Fake-TCP carrier"
            );

            Ok(Self {
                socket,
                local_addr,
                iface,
                iface_mtu,
                peers: Mutex::new(HashMap::new()),
                allow_udp_fallback: is_server && opts.allow_udp_fallback,
                raw_udp_peers: Mutex::new(RawUdpFallbackPeers::new(MAX_FAKETCP_PEERS)),
                ready_rx: Mutex::new(VecDeque::with_capacity(64)),
                rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65_536]),
                _attachment: attachment,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bind_addr, is_server, peer_hint, opts);
            Err(AdtpError::Unsupported(
                "mimic eBPF backend is only supported on Linux".into(),
            ))
        }
    }

    #[cfg(target_os = "linux")]
    pub fn interface_name(&self) -> &str {
        &self.iface
    }
}

#[cfg(target_os = "linux")]
fn disable_udp_checksum_offload(fd: libc::c_int, is_ipv6: bool) -> Result<()> {
    let one: libc::c_int = 1;
    // Always set SO_NO_CHECK (also covers IPv4-mapped IPv6 sockets).
    let rc4 = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if !is_ipv6 && rc4 < 0 {
        return Err(AdtpError::Io(io::Error::last_os_error()));
    }
    if is_ipv6 {
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_UDP,
                UDP_NO_CHECK6_TX,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_UDP,
                UDP_NO_CHECK6_RX,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn enable_pmtudisc_probe(fd: libc::c_int, is_ipv6: bool) {
    // RFC 8899 DPLPMTUD mode: set DF=1 on every outgoing packet so PPPoE / tunnel gateways
    // never split Fake-TCP frames into IP fragments (which pre-defrag XDP ingress cannot parse),
    // without letting kernel route-PMTU exceptions block shared server sockets with EMSGSIZE.
    let probe: libc::c_int = libc::IP_PMTUDISC_PROBE;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&probe as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if is_ipv6 {
            let probe6: libc::c_int = libc::IPV6_PMTUDISC_PROBE;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                (&probe6 as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_mimic_interface(
    bind_addr: SocketAddr,
    peer_hint: Option<SocketAddr>,
    opts: &CarrierOptions,
) -> Result<String> {
    if let Some(ref explicit) = opts.driver_iface
        && !explicit.trim().is_empty()
    {
        return Ok(explicit.trim().to_owned());
    }
    if bind_addr.ip().is_loopback() || peer_hint.is_some_and(|p| p.ip().is_loopback()) {
        return Ok("lo".to_owned());
    }
    // 1. If we know the target server address, ask the kernel routing table via a connected UDP socket.
    if let Some(peer) = peer_hint {
        let probe_bind = if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        if let Ok(s) = std::net::UdpSocket::bind(probe_bind) {
            let mark = calibox_transport::net::routing_mark();
            if mark != 0 {
                let one_mark = mark as libc::c_uint;
                unsafe {
                    let _ = libc::setsockopt(
                        s.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        (&one_mark as *const libc::c_uint).cast(),
                        std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                    );
                }
            }
            if s.connect(peer).is_ok()
                && let Ok(local) = s.local_addr()
                && let Some(ifname) = find_iface_by_ip(local.ip())
            {
                return Ok(ifname);
            }
        }
    }
    // 2. If bound to a specific non-unspecified IP, match its interface.
    if !bind_addr.ip().is_unspecified()
        && let Some(ifname) = find_iface_by_ip(bind_addr.ip())
    {
        return Ok(ifname);
    }
    // 3. Parse `/proc/net/route` default route (or first non-loopback routed Ethernet interface).
    if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
        let mut fallback_iface: Option<String> = None;
        for line in routes.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(iface) = cols.next() else { continue };
            let Some(dest_hex) = cols.next() else {
                continue;
            };
            if iface == "lo"
                || iface.starts_with("utun")
                || iface.starts_with("tun")
                || iface.starts_with("adtp")
            {
                continue;
            }
            if dest_hex == "00000000" {
                return Ok(iface.to_owned());
            }
            if fallback_iface.is_none() {
                fallback_iface = Some(iface.to_owned());
            }
        }
        if let Some(fb) = fallback_iface {
            return Ok(fb);
        }
    }
    Err(AdtpError::InvalidConfig(
        "unable to auto-detect egress network interface for adtp-ftcp-driver; set transport.config.driver-iface".into(),
    ))
}

#[cfg(target_os = "linux")]
fn find_iface_by_ip(target: std::net::IpAddr) -> Option<String> {
    let target = match target {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return None;
    }
    let mut cur = ifap;
    let mut found = None;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
            let fam = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
            let ip_match = match (fam, target) {
                (libc::AF_INET, std::net::IpAddr::V4(v4)) => {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    sin.sin_addr.s_addr == u32::from_ne_bytes(v4.octets())
                }
                (libc::AF_INET6, std::net::IpAddr::V6(v6)) => {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    sin6.sin6_addr.s6_addr == v6.octets()
                }
                _ => false,
            };
            if ip_match {
                let cstr = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
                if let Ok(s) = cstr.to_str() {
                    found = Some(s.to_owned());
                    break;
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    found
}

#[cfg(target_os = "linux")]
fn extract_elf_section<'a>(elf: &'a [u8], target_sec: &str) -> Result<&'a [u8]> {
    // Every offset/size comes from the (possibly user-supplied) file: all arithmetic is
    // checked and all slicing goes through `get`, so a crafted ELF yields an error, never a
    // panic or a wrapped-around range.
    fn bad(msg: &str) -> AdtpError {
        AdtpError::Unsupported(msg.into())
    }
    fn field<const N: usize>(elf: &[u8], base: usize, off: usize) -> Option<[u8; N]> {
        let start = base.checked_add(off)?;
        elf.get(start..start.checked_add(N)?)?.try_into().ok()
    }
    fn u64_at(elf: &[u8], base: usize, off: usize) -> Option<usize> {
        usize::try_from(u64::from_le_bytes(field(elf, base, off)?)).ok()
    }

    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err(bad("invalid embedded 64-bit LE BPF ELF"));
    }
    let e_shoff = u64_at(elf, 0, 40).ok_or_else(|| bad("ELF overflow"))?;
    let e_shentsize = u16::from_le_bytes(elf[58..60].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(elf[60..62].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(elf[62..64].try_into().unwrap()) as usize;

    let shstr_hdr = e_shstrndx
        .checked_mul(e_shentsize)
        .and_then(|v| e_shoff.checked_add(v))
        .ok_or_else(|| bad("ELF overflow"))?;
    let str_off = u64_at(elf, shstr_hdr, 24).ok_or_else(|| bad("truncated BPF ELF shstrtab"))?;
    let str_sz = u64_at(elf, shstr_hdr, 32).ok_or_else(|| bad("truncated BPF ELF shstrtab"))?;
    let str_tab = str_off
        .checked_add(str_sz)
        .and_then(|end| elf.get(str_off..end))
        .ok_or_else(|| bad("truncated BPF ELF string table"))?;

    for idx in 0..e_shnum {
        let Some(sh) = idx
            .checked_mul(e_shentsize)
            .and_then(|v| e_shoff.checked_add(v))
        else {
            break;
        };
        let Some(name) = field::<4>(elf, sh, 0) else {
            break;
        };
        let name_off = u32::from_le_bytes(name) as usize;
        let Some(rem) = str_tab.get(name_off..) else {
            continue;
        };
        if rem.is_empty() {
            continue;
        }
        let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
        if &rem[..nul] == target_sec.as_bytes() {
            let off = u64_at(elf, sh, 24).ok_or_else(|| bad("invalid BPF section bounds"))?;
            let sz = u64_at(elf, sh, 32).ok_or_else(|| bad("invalid BPF section bounds"))?;
            if sz == 0 || sz % 8 != 0 {
                return Err(bad("invalid BPF section bounds"));
            }
            return off
                .checked_add(sz)
                .and_then(|end| elf.get(off..end))
                .ok_or_else(|| bad("invalid BPF section bounds"));
        }
    }
    Err(AdtpError::Unsupported(format!(
        "BPF section {target_sec} not found"
    )))
}

#[cfg(target_os = "linux")]
fn count_port_patch_sites(buf: &[u8]) -> usize {
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 16 <= buf.len() {
        if buf[i + 6..i + 8] == [0xfe, 0xca] && &buf[i + 12..i + 16] == b"CMIM" {
            hits += 1;
        }
        i += 2;
    }
    hits
}

#[cfg(target_os = "linux")]
fn patch_port_in_bytes(buf: &mut [u8], port_host: u16, expected_sites: usize) -> Result<()> {
    let port_be_u16 = port_host.to_be();
    let patch_le = port_be_u16.to_le_bytes();
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 16 <= buf.len() {
        if buf[i + 6..i + 8] == [0xfe, 0xca] && &buf[i + 12..i + 16] == b"CMIM" {
            buf[i + 4..i + 6].copy_from_slice(&patch_le);
            hits += 1;
        }
        i += 2;
    }
    if hits != expected_sites {
        return Err(AdtpError::Unsupported(format!(
            "BPF port constant patch mismatch: expected {expected_sites}, found {hits}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn bpf_load_prog(prog_type: u32, expected_attach_type: u32, insns: &[u8]) -> io::Result<OwnedFd> {
    const LICENSE: &[u8] = b"Dual MIT/GPL\0";
    #[repr(C)]
    struct BpfLoadAttr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }
    let mut name = [0u8; 16];
    name[..10].copy_from_slice(b"adtp_mimic");
    let attr = BpfLoadAttr {
        prog_type,
        insn_cnt: (insns.len() / 8) as u32,
        insns: insns.as_ptr() as usize as u64,
        license: LICENSE.as_ptr() as usize as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: name,
        prog_ifindex: 0,
        expected_attach_type,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            (&attr as *const BpfLoadAttr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfLoadAttr>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

#[cfg(target_os = "linux")]
fn bpf_link_create(prog_fd: libc::c_int, ifindex: u32, attach_type: u32) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct BpfLinkCreateAttr {
        prog_fd: u32,
        target_ifindex: u32,
        attach_type: u32,
        flags: u32,
        _pad: [u8; 48],
    }
    let attr = BpfLinkCreateAttr {
        prog_fd: prog_fd as u32,
        target_ifindex: ifindex,
        attach_type,
        flags: 0,
        _pad: [0u8; 48],
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_LINK_CREATE,
            (&attr as *const BpfLinkCreateAttr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfLinkCreateAttr>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

#[cfg(target_os = "linux")]
fn attach_mimic_bpf(
    iface: &str,
    local_port: u16,
    ebpf_object: &EbpfObject,
) -> Result<BpfAttachment> {
    let c_iface = std::ffi::CString::new(iface)
        .map_err(|_| AdtpError::InvalidConfig("invalid interface name".into()))?;
    let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if ifindex == 0 {
        return Err(AdtpError::InvalidConfig(format!(
            "network interface {iface} does not exist"
        )));
    }

    let custom_elf_storage: Option<Vec<u8>> = match ebpf_object {
        EbpfObject::BuiltIn => None,
        EbpfObject::Path(path) => Some(std::fs::read(path).map_err(|e| {
            AdtpError::Unsupported(format!(
                "failed to read custom ebpf-object {}: {e}",
                path.display()
            ))
        })?),
    };
    let elf_bytes: &[u8] = custom_elf_storage.as_deref().unwrap_or(MIMIC_BPF_ELF);

    // Fast path: Linux 6.6+ pure-syscall TCX (`BPF_TCX_EGRESS` + `BPF_TCX_INGRESS`) + best-effort XDP.
    let mut eg_insns = extract_elf_section(elf_bytes, "tc/egress")?.to_vec();
    let mut in_insns = extract_elf_section(elf_bytes, "tc/ingress")?.to_vec();
    patch_port_in_bytes(&mut eg_insns, local_port, 1)?;
    patch_port_in_bytes(&mut in_insns, local_port, 1)?;

    let tcx_attempt = (|| -> io::Result<Vec<OwnedFd>> {
        let mut fds = Vec::with_capacity(6);
        let p_eg = bpf_load_prog(BPF_PROG_TYPE_SCHED_CLS, 0, &eg_insns)?;
        let l_eg = bpf_link_create(p_eg.as_raw_fd(), ifindex, BPF_TCX_EGRESS)?;
        let p_in = bpf_load_prog(BPF_PROG_TYPE_SCHED_CLS, 0, &in_insns)?;
        let l_in = bpf_link_create(p_in.as_raw_fd(), ifindex, BPF_TCX_INGRESS)?;
        fds.push(l_eg);
        fds.push(l_in);
        fds.push(p_eg);
        fds.push(p_in);

        // Best-effort attach native driver XDP (runs before GRO on real NICs); if another XDP
        // program is already attached or the virtual interface lacks native XDP, TCX ingress
        // handles all packets seamlessly.
        if iface != "lo"
            && let Ok(xdp_sec) = extract_elf_section(elf_bytes, "xdp")
        {
            let mut xdp_insns = xdp_sec.to_vec();
            if patch_port_in_bytes(&mut xdp_insns, local_port, 1).is_ok()
                && let Ok(p_xdp) = bpf_load_prog(BPF_PROG_TYPE_XDP, BPF_XDP, &xdp_insns)
                && let Ok(l_xdp) = bpf_link_create(p_xdp.as_raw_fd(), ifindex, BPF_XDP)
            {
                fds.push(l_xdp);
                fds.push(p_xdp);
            }
        }
        Ok(fds)
    })();

    match tcx_attempt {
        Ok(fds) => Ok(BpfAttachment::TcxLinks { _fds: fds }),
        Err(tcx_err) => {
            // Fallback for pre-6.6 kernels: load `sch_ingress` and attach via `tc filter replace`.
            let _ = std::process::Command::new("modprobe")
                .args(["sch_ingress"])
                .output();
            let mut patched_elf = elf_bytes.to_vec();
            let expected_sites = count_port_patch_sites(&patched_elf).max(2);
            patch_port_in_bytes(&mut patched_elf, local_port, expected_sites)?;
            let temp_obj = std::env::temp_dir().join(format!(
                "calibox_adtp_mimic_{}_{}.o",
                std::process::id(),
                local_port
            ));
            std::fs::write(&temp_obj, &patched_elf).map_err(AdtpError::Io)?;
            let prio = 20_000u32 + u32::from(local_port % 25_000);
            let prio_s = prio.to_string();

            let _ = std::process::Command::new("tc")
                .args(["qdisc", "add", "dev", iface, "clsact"])
                .output();

            let eg = std::process::Command::new("tc")
                .args([
                    "filter",
                    "replace",
                    "dev",
                    iface,
                    "egress",
                    "prio",
                    &prio_s,
                    "handle",
                    "1",
                    "bpf",
                    "da",
                    "obj",
                    &temp_obj.to_string_lossy(),
                    "sec",
                    "tc/egress",
                ])
                .output()
                .map_err(AdtpError::Io)?;
            if !eg.status.success() {
                let _ = std::fs::remove_file(&temp_obj);
                return Err(AdtpError::Unsupported(format!(
                    "mimic BPF attach failed on {iface} (TCX err: {tcx_err}; tc egress err: {})",
                    String::from_utf8_lossy(&eg.stderr).trim()
                )));
            }
            let ing = std::process::Command::new("tc")
                .args([
                    "filter",
                    "replace",
                    "dev",
                    iface,
                    "ingress",
                    "prio",
                    &prio_s,
                    "handle",
                    "1",
                    "bpf",
                    "da",
                    "obj",
                    &temp_obj.to_string_lossy(),
                    "sec",
                    "tc/ingress",
                ])
                .output()
                .map_err(AdtpError::Io)?;
            if !ing.status.success() {
                let _ = std::process::Command::new("tc")
                    .args(["filter", "del", "dev", iface, "egress", "prio", &prio_s])
                    .output();
                let _ = std::fs::remove_file(&temp_obj);
                return Err(AdtpError::Unsupported(format!(
                    "mimic tc ingress BPF attach failed on {iface}: {}",
                    String::from_utf8_lossy(&ing.stderr).trim()
                )));
            }
            Ok(BpfAttachment::LegacyTc {
                iface: iface.to_owned(),
                prio,
                temp_obj,
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn build_mimic_syn_packet(flags: u8, seq: u32, ack: u32, is_ipv6: bool) -> [u8; 24] {
    let mss = if is_ipv6 { 1440 } else { 1460 };
    let opts = build_handshake_tcp_options(mss, DEFAULT_WSCALE_SHIFT);
    let mut out = [0u8; 24];
    out[0..3].copy_from_slice(b"MMC");
    out[3] = flags;
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&ack.to_be_bytes());
    out[12..24].copy_from_slice(&opts);
    out
}

#[cfg(target_os = "linux")]
fn build_mimic_data_packet(flags: u8, seq: u32, ack: u32, inner_pkt: &[u8]) -> Vec<u8> {
    let framed_len = if inner_pkt.is_empty() {
        0
    } else {
        2 + inner_pkt.len()
    };
    let mut out = Vec::with_capacity(12 + framed_len);
    out.extend_from_slice(b"MMC");
    out.push(flags);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    if !inner_pkt.is_empty() {
        out.extend_from_slice(&(inner_pkt.len() as u16).to_be_bytes());
        out.extend_from_slice(inner_pkt);
    }
    out
}

#[cfg(target_os = "linux")]
fn single_frame(payload: &[u8]) -> Option<&[u8]> {
    let (prefix, inner) = payload.split_first_chunk::<2>()?;
    (!inner.is_empty() && usize::from(u16::from_be_bytes(*prefix)) == inner.len()).then_some(inner)
}

#[cfg(target_os = "linux")]
fn unpack_length_framed_packets(
    tcp_payload: &[u8],
    src: SocketAddr,
    out: &mut VecDeque<(Bytes, SocketAddr)>,
) {
    let mut off = 0usize;
    while off + 2 <= tcp_payload.len() {
        let frame_len = u16::from_be_bytes([tcp_payload[off], tcp_payload[off + 1]]) as usize;
        off += 2;
        if frame_len == 0 || off + frame_len > tcp_payload.len() {
            break;
        }
        out.push_back((
            Bytes::copy_from_slice(&tcp_payload[off..off + frame_len]),
            src,
        ));
        off += frame_len;
    }
}

impl PacketCarrier for MimicCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        // Wire carries IP(20/40) + 20B Fake-TCP + 2B length prefix.
        let outer = if is_ipv6 { 62 } else { 42 };
        #[cfg(target_os = "linux")]
        {
            let cap = if self.iface == "lo" {
                link_mtu
            } else {
                link_mtu.min(self.iface_mtu as usize)
            };
            cap.saturating_sub(outer)
        }
        #[cfg(not(target_os = "linux"))]
        {
            link_mtu.saturating_sub(outer)
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        #[cfg(target_os = "linux")]
        {
            Ok(self.local_addr)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mimic unsupported",
            ))
        }
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        #[cfg(target_os = "linux")]
        {
            if !self.allow_udp_fallback {
                return;
            }
            let peers = self.peers.lock().unwrap();
            if peers.contains_key(&peer) {
                return;
            }
            self.raw_udp_peers.lock().unwrap().confirm(peer);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = peer;
        }
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            #[cfg(target_os = "linux")]
            {
                if packet.is_empty() || packet.len() > u16::MAX as usize {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid mimic inner packet length",
                    ));
                }
                let use_raw_udp = self.allow_udp_fallback && {
                    let peers = self.peers.lock().unwrap();
                    !peers.contains_key(&dst) && self.raw_udp_peers.lock().unwrap().contains(&dst)
                };
                if use_raw_udp {
                    self.socket.send_to(packet, dst).await?;
                    return Ok(());
                }
                let action: io::Result<Option<Vec<u8>>> = {
                    let mut peers = self.peers.lock().unwrap();
                    let entry = peers.entry(dst).or_insert_with(MimicPeerEntry::new_client);
                    let now = Instant::now();
                    match entry.state.phase {
                        FakeTcpPhase::Init => {
                            entry.state.phase = FakeTcpPhase::SynSent;
                            let isn = entry.state.local_seq;
                            entry.state.syn_isn = isn;
                            entry.state.local_seq = isn.wrapping_add(1);
                            entry.state.last_syn_sent = Some(now);
                            if entry.pending_tx.len() >= MAX_PENDING_HANDSHAKE_PKTS {
                                entry.pending_tx.pop_front();
                            }
                            entry.pending_tx.push_back(Bytes::copy_from_slice(packet));
                            Ok(Some(
                                build_mimic_syn_packet(TCP_FLAG_SYN, isn, 0, dst.is_ipv6())
                                    .to_vec(),
                            ))
                        }
                        FakeTcpPhase::SynSent => {
                            if entry.pending_tx.len() >= MAX_PENDING_HANDSHAKE_PKTS {
                                entry.pending_tx.pop_front();
                            }
                            entry.pending_tx.push_back(Bytes::copy_from_slice(packet));
                            let should_retx = entry.state.last_syn_sent.is_none_or(|t| {
                                now.saturating_duration_since(t) >= Duration::from_millis(120)
                            });
                            if should_retx {
                                entry.state.last_syn_sent = Some(now);
                                Ok(Some(
                                    build_mimic_syn_packet(
                                        TCP_FLAG_SYN,
                                        entry.state.syn_isn,
                                        0,
                                        dst.is_ipv6(),
                                    )
                                    .to_vec(),
                                ))
                            } else {
                                Ok(None)
                            }
                        }
                        FakeTcpPhase::SynReceived | FakeTcpPhase::Established => {
                            entry.state.phase = FakeTcpPhase::Established;
                            entry.unacked_rx_bytes = 0;
                            let wire_payload_len = 2 + packet.len();
                            let seq = entry.state.advance_local_seq(wire_payload_len);
                            let ack = entry.state.peer_max_seq_end;
                            Ok(Some(build_mimic_data_packet(
                                TCP_FLAG_PSH | TCP_FLAG_ACK,
                                seq,
                                ack,
                                packet,
                            )))
                        }
                    }
                };
                if let Some(wire_buf) = action? {
                    self.socket.send_to(&wire_buf, dst).await?;
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (dst, packet);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "mimic unsupported",
                ))
            }
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            #[cfg(target_os = "linux")]
            {
                if let Some((pkt, src)) = self.ready_rx.lock().unwrap().pop_front() {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    return Ok((n, src));
                }

                let mut rx_guard = self.rx_scratch.lock().await;
                loop {
                    if let Some((pkt, src)) = self.ready_rx.lock().unwrap().pop_front() {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        return Ok((n, src));
                    }

                    let (n, src) = self.socket.recv_from(&mut rx_guard).await?;
                    if n < 12 || &rx_guard[0..2] != b"MM" {
                        if self.allow_udp_fallback && n > 0 {
                            let is_active_mimic = {
                                let peers = self.peers.lock().unwrap();
                                if peers.contains_key(&src) {
                                    true
                                } else {
                                    self.raw_udp_peers.lock().unwrap().record_pending(src);
                                    false
                                }
                            };
                            if is_active_mimic {
                                continue;
                            }
                            let copy_len = n.min(buf.len());
                            buf[..copy_len].copy_from_slice(&rx_guard[..copy_len]);
                            return Ok((copy_len, src));
                        }
                        continue;
                    }
                    let doff_bytes = (rx_guard[2] as usize).max(20);
                    let flags = rx_guard[3];
                    let seq = u32::from_be_bytes(rx_guard[4..8].try_into().unwrap());
                    let _ack = u32::from_be_bytes(rx_guard[8..12].try_into().unwrap());
                    let payload_off = 12 + (doff_bytes - 20);
                    if payload_off > n {
                        continue;
                    }
                    let tcp_payload = &rx_guard[payload_off..n];

                    let is_syn = (flags & TCP_FLAG_SYN) != 0;
                    let is_ack = (flags & TCP_FLAG_ACK) != 0;
                    let is_rst = (flags & TCP_FLAG_RST) != 0;

                    if is_rst {
                        continue;
                    }

                    if is_syn && !is_ack {
                        // Server received client SYN -> reply SYN|ACK.
                        let (s_isn, s_ack) = {
                            let mut peers = self.peers.lock().unwrap();
                            if !admit_faketcp_peer(
                                &mut peers,
                                &src,
                                MAX_FAKETCP_PEERS,
                                Instant::now(),
                                |p| &p.state,
                            ) {
                                continue;
                            }
                            let expected_ack = seq.wrapping_add(1);
                            if self.allow_udp_fallback {
                                self.raw_udp_peers.lock().unwrap().remove(&src);
                            }
                            if let Some(existing) = peers.get_mut(&src)
                                && existing.state.phase == FakeTcpPhase::SynReceived
                                && existing.state.peer_max_seq_end == expected_ack
                            {
                                existing.state.last_activity = Instant::now();
                                (existing.state.syn_isn, existing.state.peer_max_seq_end)
                            } else {
                                let entry = MimicPeerEntry::new_server_from_syn(seq);
                                let pair = (entry.state.syn_isn, entry.state.peer_max_seq_end);
                                peers.insert(src, entry);
                                pair
                            }
                        };
                        let syn_ack = build_mimic_syn_packet(
                            TCP_FLAG_SYN | TCP_FLAG_ACK,
                            s_isn,
                            s_ack,
                            src.is_ipv6(),
                        );
                        let _ = self.socket.send_to(&syn_ack, src).await;
                        continue;
                    }

                    if is_syn && is_ack {
                        // Client received server SYN+ACK -> transition Established and flush queued ClientHello!
                        let mut to_flush: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut peers = self.peers.lock().unwrap();
                            // Only a peer we sent a SYN to can answer with SYN+ACK; an
                            // unsolicited one must not create state.
                            let Some(entry) = peers.get_mut(&src) else {
                                continue;
                            };
                            entry.state.observe_peer_segment(seq, 1);
                            entry.state.phase = FakeTcpPhase::Established;
                            entry.unacked_rx_bytes = 0;
                            if entry.pending_tx.is_empty() {
                                to_flush.push(build_mimic_data_packet(
                                    TCP_FLAG_ACK,
                                    entry.state.local_seq,
                                    entry.state.peer_max_seq_end,
                                    &[],
                                ));
                            } else {
                                while let Some(queued) = entry.pending_tx.pop_front() {
                                    let wire_len = 2 + queued.len();
                                    let c_seq = entry.state.advance_local_seq(wire_len);
                                    let c_ack = entry.state.peer_max_seq_end;
                                    to_flush.push(build_mimic_data_packet(
                                        TCP_FLAG_PSH | TCP_FLAG_ACK,
                                        c_seq,
                                        c_ack,
                                        &queued,
                                    ));
                                }
                            }
                        }
                        for pkt in to_flush {
                            let _ = self.socket.send_to(&pkt, src).await;
                        }
                        continue;
                    }

                    if tcp_payload.is_empty() {
                        continue;
                    }

                    let bare_ack_to_send = {
                        let mut peers = self.peers.lock().unwrap();
                        // Mid-stream pickup (no SYN seen, e.g. after a NAT rebind) is kept,
                        // but is subject to the same hard cap as SYN-created entries.
                        if !admit_faketcp_peer(
                            &mut peers,
                            &src,
                            MAX_FAKETCP_PEERS,
                            Instant::now(),
                            |p| &p.state,
                        ) {
                            continue;
                        }
                        let entry = peers
                            .entry(src)
                            .or_insert_with(|| MimicPeerEntry::new_server_from_syn(seq));
                        if self.allow_udp_fallback {
                            self.raw_udp_peers.lock().unwrap().remove(&src);
                        }
                        entry.state.observe_peer_segment(seq, tcp_payload.len());
                        entry.state.phase = FakeTcpPhase::Established;
                        entry.unacked_rx_bytes =
                            entry.unacked_rx_bytes.saturating_add(tcp_payload.len());
                        if entry.unacked_rx_bytes >= BARE_ACK_THRESHOLD_BYTES {
                            entry.unacked_rx_bytes = 0;
                            Some(build_mimic_data_packet(
                                TCP_FLAG_ACK,
                                entry.state.local_seq,
                                entry.state.peer_max_seq_end,
                                &[],
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some(ack_pkt) = bare_ack_to_send {
                        let _ = self.socket.send_to(&ack_pkt, src).await;
                    }

                    // The common case is one complete frame. Avoid allocating a
                    // Bytes and pushing it through ready_rx just to copy it back.
                    if let Some(inner) = single_frame(tcp_payload) {
                        let n = inner.len().min(buf.len());
                        buf[..n].copy_from_slice(&inner[..n]);
                        return Ok((n, src));
                    }

                    let first = {
                        let mut q = self.ready_rx.lock().unwrap();
                        unpack_length_framed_packets(tcp_payload, src, &mut q);
                        q.pop_front()
                    };
                    if let Some((pkt, pkt_src)) = first {
                        let copy_len = pkt.len().min(buf.len());
                        buf[..copy_len].copy_from_slice(&pkt[..copy_len]);
                        return Ok((copy_len, pkt_src));
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = buf;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "mimic unsupported",
                ))
            }
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Minimal 64-bit LE ELF: header, `.shstrtab` data, 8 bytes of "code", 3 section headers.
    fn tiny_elf() -> Vec<u8> {
        let strtab = b"\0.shstrtab\0tc/egress\0";
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        let str_off = elf.len();
        elf.extend_from_slice(strtab);
        let code_off = elf.len();
        elf.extend_from_slice(&[0xAA; 8]);
        let shoff = elf.len();
        let mut sh = |name: u32, off: usize, sz: usize| {
            let mut h = [0u8; 64];
            h[0..4].copy_from_slice(&name.to_le_bytes());
            h[24..32].copy_from_slice(&(off as u64).to_le_bytes());
            h[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
            elf.extend_from_slice(&h);
        };
        sh(0, 0, 0);
        sh(1, str_off, strtab.len());
        sh(11, code_off, 8);
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());
        elf
    }

    #[test]
    fn elf_section_extraction_accepts_valid_object() {
        let elf = tiny_elf();
        assert_eq!(extract_elf_section(&elf, "tc/egress").unwrap(), &[0xAA; 8]);
        assert!(extract_elf_section(&elf, "tc/ingress").is_err());
    }

    #[test]
    fn elf_section_extraction_rejects_overflowing_offsets_without_panicking() {
        let shoff = u64::from_le_bytes(tiny_elf()[40..48].try_into().unwrap()) as usize;
        let huge = (u64::MAX - 7).to_le_bytes();

        // Section header table offset near usize::MAX: `shstr_hdr + 40` used to wrap.
        let mut elf = tiny_elf();
        elf[40..48].copy_from_slice(&(u64::MAX - 64 - 30).to_le_bytes());
        assert!(extract_elf_section(&elf, "tc/egress").is_err());

        // String table offset/size whose sum wraps.
        let mut elf = tiny_elf();
        elf[shoff + 64 + 24..shoff + 64 + 32].copy_from_slice(&huge);
        elf[shoff + 64 + 32..shoff + 64 + 40].copy_from_slice(&16u64.to_le_bytes());
        assert!(extract_elf_section(&elf, "tc/egress").is_err());

        // Target section offset/size whose sum wraps.
        let mut elf = tiny_elf();
        elf[shoff + 128 + 24..shoff + 128 + 32].copy_from_slice(&huge);
        elf[shoff + 128 + 32..shoff + 128 + 40].copy_from_slice(&16u64.to_le_bytes());
        assert!(extract_elf_section(&elf, "tc/egress").is_err());

        // Target section pointing past the end of the file.
        let mut elf = tiny_elf();
        elf[shoff + 128 + 32..shoff + 128 + 40].copy_from_slice(&4096u64.to_le_bytes());
        assert!(extract_elf_section(&elf, "tc/egress").is_err());
    }

    fn make_test_mimic_carrier(socket: UdpSocket, allow_udp_fallback: bool) -> MimicCarrier {
        let local_addr = socket.local_addr().unwrap();
        MimicCarrier {
            socket,
            local_addr,
            iface: "lo".into(),
            iface_mtu: 65535,
            peers: Mutex::new(HashMap::new()),
            allow_udp_fallback,
            raw_udp_peers: Mutex::new(RawUdpFallbackPeers::new(MAX_FAKETCP_PEERS)),
            ready_rx: Mutex::new(VecDeque::with_capacity(16)),
            rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65_536]),
            _attachment: BpfAttachment::TcxLinks { _fds: Vec::new() },
        }
    }

    #[test]
    fn fallback_peers_dual_lru_isolates_authenticated_from_unauth_flood() {
        let mut table = RawUdpFallbackPeers::new(4);
        let auth_peer: SocketAddr = "198.51.100.1:40000".parse().unwrap();
        table.record_pending(auth_peer);
        assert!(table.pending.contains_key(&auth_peer));
        assert!(!table.authenticated.contains_key(&auth_peer));

        assert!(table.confirm(auth_peer));
        assert!(table.authenticated.contains_key(&auth_peer));
        assert!(!table.pending.contains_key(&auth_peer));

        // Flood pending with 100 unauthenticated peers -> authenticated peer is NEVER evicted.
        for i in 10..110u16 {
            let p: SocketAddr = format!("203.0.113.1:{i}").parse().unwrap();
            table.record_pending(p);
        }
        assert_eq!(table.pending.len(), 4);
        assert!(table.authenticated.contains_key(&auth_peer));
        assert!(table.contains(&auth_peer));

        // Authenticated table itself enforces LRU when > cap authenticated peers arrive.
        for i in 2..=6u8 {
            let p: SocketAddr = format!("198.51.100.{i}:40000").parse().unwrap();
            table.record_pending(p);
            assert!(table.confirm(p));
        }
        assert_eq!(table.authenticated.len(), 4);
        assert!(!table.authenticated.contains_key(&auth_peer));
    }

    #[tokio::test]
    async fn forged_non_mm_packet_cannot_hijack_established_mimic_peer() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let carrier = make_test_mimic_carrier(server_sock, true);

        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        // 1) Client establishes a valid Mimic Fake-TCP session via SYN + DATA.
        //    (eBPF ingress writes TCP header data-offset in bytes at offset 2: 32B for SYN, 20B for DATA.)
        let mut syn = build_mimic_syn_packet(TCP_FLAG_SYN, 100, 0, false);
        syn[2] = 32;
        client_sock.send_to(&syn, server_addr).await.unwrap();
        let mut data = build_mimic_data_packet(TCP_FLAG_PSH | TCP_FLAG_ACK, 101, 0, b"mimic-hello");
        data[2] = 20;
        client_sock.send_to(&data, server_addr).await.unwrap();

        let mut buf = [0u8; 256];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, client_addr);
        assert_eq!(&buf[..n], b"mimic-hello");
        assert!(carrier.peers.lock().unwrap().contains_key(&client_addr));

        // Drain the SYN+ACK sent back to client_sock.
        let mut tmp = [0u8; 256];
        let _ =
            tokio::time::timeout(Duration::from_millis(200), client_sock.recv_from(&mut tmp)).await;

        // 2) Forged non-"MM" packet from client_addr arrives, followed by a valid Mimic DATA packet.
        //    recv_inner MUST drop the stray non-"MM" packet and deliver only the valid Mimic packet.
        client_sock
            .send_to(b"FORGED_RAW_UDP", server_addr)
            .await
            .unwrap();
        let mut data2 =
            build_mimic_data_packet(TCP_FLAG_PSH | TCP_FLAG_ACK, 114, 0, b"mimic-second");
        data2[2] = 20;
        client_sock.send_to(&data2, server_addr).await.unwrap();

        let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, client_addr);
        assert_eq!(&buf[..n2], b"mimic-second");
        assert!(!carrier.raw_udp_peers.lock().unwrap().contains(&client_addr));

        // Even calling confirm_authenticated_peer for an active Mimic peer is a no-op.
        carrier.confirm_authenticated_peer(client_addr);
        assert!(!carrier.raw_udp_peers.lock().unwrap().contains(&client_addr));

        // 3) Replies to client_addr still use Mimic framing ("MMC"), NOT raw UDP.
        carrier.send_inner(client_addr, b"reply").await.unwrap();
        let (rn, _) = client_sock.recv_from(&mut tmp).await.unwrap();
        assert!(rn >= 12 && &tmp[0..3] == b"MMC");
    }

    #[tokio::test]
    async fn confirm_authenticated_peer_promotes_pending_to_authenticated_and_mimic_clears_it() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let carrier = make_test_mimic_carrier(server_sock, true);

        let raw_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_addr = raw_client.local_addr().unwrap();

        raw_client
            .send_to(b"raw-client-hello", server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = carrier.recv_inner(&mut buf).await.unwrap();
        assert_eq!(src, raw_addr);
        assert_eq!(&buf[..n], b"raw-client-hello");
        {
            let guard = carrier.raw_udp_peers.lock().unwrap();
            assert!(guard.pending.contains_key(&raw_addr));
            assert!(!guard.authenticated.contains_key(&raw_addr));
        }

        carrier.confirm_authenticated_peer(raw_addr);
        {
            let guard = carrier.raw_udp_peers.lock().unwrap();
            assert!(!guard.pending.contains_key(&raw_addr));
            assert!(guard.authenticated.contains_key(&raw_addr));
        }

        // Valid Mimic SYN from raw_addr transitions it back to Mimic and clears fallback tables.
        let mut syn = build_mimic_syn_packet(TCP_FLAG_SYN, 500, 0, false);
        syn[2] = 32;
        raw_client.send_to(&syn, server_addr).await.unwrap();
        let mut data = build_mimic_data_packet(TCP_FLAG_PSH | TCP_FLAG_ACK, 501, 0, b"upgraded");
        data[2] = 20;
        raw_client.send_to(&data, server_addr).await.unwrap();
        let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, raw_addr);
        assert_eq!(&buf[..n2], b"upgraded");
        assert!(!carrier.raw_udp_peers.lock().unwrap().contains(&raw_addr));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn single_frame_requires_exact_nonempty_length() {
    assert_eq!(single_frame(&[0, 1, 42]), Some(&[42][..]));
    for data in [&[0][..], &[0, 0], &[0, 2, 1], &[0, 1, 42, 0, 1, 43]] {
        assert_eq!(single_frame(data), None);
    }
}
